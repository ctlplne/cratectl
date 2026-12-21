// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

// A private gallery claims the entire extension ID in its first owning
// member before visibility, build or search filtering. The same ownership
// rule applies to discovery and to direct requests for a known version.
type editorGallery[T any] struct {
	format, prefix, event string
	metadataLimit         int64
	validate              func(Artifact) (T, error)
	id                    func(T) string
	checkTarget           func(context.Context, pgx.Tx, string, T) error
}

func (g editorGallery[T]) publish(s *Store, ctx context.Context, i Identity, repo, key, fingerprint string, a Artifact) error {
	p, err := g.validate(a)
	if err != nil {
		return err
	}
	_, err = s.mutateIntentChecked(ctx, i, key, fingerprint, g.event, true, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return err
		}
		if r.Format != g.format || r.Mode != "hosted" || r.Settings.Replication != nil {
			return ErrDenied
		}
		return nil
	}, func(tx pgx.Tx) (any, int, error) {
		if g.checkTarget != nil {
			if err := g.checkTarget(ctx, tx, repo, p); err != nil {
				return nil, 0, err
			}
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

func (g editorGallery[T]) sources(ctx context.Context, tx pgx.Tx, i Identity, repo Repository) (Repository, map[string]Repository, error) {
	if repo.Mode == "group" {
		return groupInTx(ctx, tx, i, repo.Name, g.format, repo.SourceRevision, false)
	}
	r, err := repositoryInTx(ctx, tx, i, repo.Name, "read")
	if err != nil {
		return Repository{}, nil, err
	}
	if r.Format != g.format || r.Mode != "hosted" || r.SourceRevision != repo.SourceRevision {
		return Repository{}, nil, ErrSourceChanged
	}
	return r, map[string]Repository{r.Name: r}, nil
}

// visit inspects one database snapshot with a shared row and byte budget
// across members. Invisible records count against both limits.
func (g editorGallery[T]) visit(s *Store, ctx context.Context, i Identity, repo Repository, limit int, budget int64, accept func(T, Artifact)) error {
	if limit < 1 || budget < 1 {
		return ErrMetadataLimit
	}
	limit = min(limit, 10000)
	owners := map[string]string{}
	return s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, sources, err := g.sources(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		for _, member := range MembersForPath(r, "") {
			source := sources[member]
			rows, err := tx.Query(ctx, `SELECT left(a.path,300),left(a.digest,65),a.size,a.created_at,left(a.media_type,64),
 CASE WHEN octet_length(a.metadata::text)<=$3 THEN a.metadata ELSE NULL END,
 NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'
 AND (NOT $2::boolean OR COALESCE(d.decision,a.decision)='allowed')
 FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+` WHERE a.repository=$1
 ORDER BY a.path COLLATE "C" LIMIT $4`, member, r.RequireReview || source.RequireReview, g.metadataLimit, limit+1)
			if err != nil {
				return err
			}
			for rows.Next() {
				var a Artifact
				var visible bool
				if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.Created, &a.MediaType, &a.Metadata, &visible); err != nil {
					rows.Close()
					return err
				}
				limit--
				budget -= int64(len(a.Metadata) + len(a.Path) + len(a.Digest) + len(a.MediaType))
				if limit < 0 || budget < 0 {
					rows.Close()
					return ErrMetadataLimit
				}
				p, err := g.validate(a)
				if err != nil {
					rows.Close()
					return err
				}
				id := g.id(p)
				if !slices.Contains(MembersForPath(r, id+"/"), member) {
					continue
				}
				if owners[id] == "" {
					owners[id] = member
				}
				if owners[id] == member && visible {
					accept(p, a)
				}
			}
			if err := rows.Err(); err != nil {
				return err
			}
		}
		return nil
	})
}

func (g editorGallery[T]) artifact(s *Store, ctx context.Context, i Identity, repo Repository, path, id string) (Artifact, Repository, error) {
	var a Artifact
	var selected Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, sources, err := g.sources(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		for _, member := range MembersForPath(r, id+"/") {
			if r.Mode == "group" {
				var holds bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND starts_with(path,$2))`, member, g.prefix+id+"/").Scan(&holds); err != nil {
					return err
				}
				if !holds {
					continue
				}
			}
			selected = sources[member]
			b := repositoryReadBudget(selected)
			b.sqlMetadataBytes = g.metadataLimit
			a, err = readArtifact(ctx, tx, member, path, r.RequireReview || selected.RequireReview, b)
			if err != nil {
				return err
			}
			_, err = g.validate(a)
			return err
		}
		return ErrNotFound
	})
	return a, selected, err
}
