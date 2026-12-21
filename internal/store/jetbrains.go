// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"maps"
	"slices"

	"ctlplne.dev/cratectl/internal/jetbrains"
	"github.com/jackc/pgx/v5"
)

const JetBrainsFormat = "jetbrains"
const jetBrainsMetadataLimit = 24 << 10

type JetBrainsVersion struct {
	jetbrains.Plugin
	Validated bool `json:"jetbrains_validated"`
}

type JetBrainsEntry struct {
	jetbrains.Plugin
	Digest string
}

func JetBrainsMedia(c jetbrains.Coordinate) string {
	if c.Extension == ".jar" {
		return "application/java-archive"
	}
	return "application/zip"
}

func ValidateJetBrainsArtifact(a Artifact) (jetbrains.Plugin, error) {
	var v JetBrainsVersion
	if len(a.Metadata) > jetBrainsMetadataLimit || json.Unmarshal(a.Metadata, &v) != nil || !v.Validated || !v.Valid() || v.Path() != a.Path ||
		a.MediaType != JetBrainsMedia(v.Coordinate) || !uploadDigest.MatchString(a.Digest) || a.Size < 22 || a.Size > jetbrains.UploadBytes {
		return jetbrains.Plugin{}, ErrConflict
	}
	return v.Plugin, nil
}

// A version is immutable across both packaging styles. Check the other
// spelling under the same tenant lock as publication or promotion.
func jetBrainsTarget(ctx context.Context, tx pgx.Tx, repo string, c jetbrains.Coordinate) error {
	if c.Extension == ".zip" {
		c.Extension = ".jar"
	} else {
		c.Extension = ".zip"
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND path=$2)`, repo, c.Path()).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return ErrConflict
	}
	return nil
}

func (s *Store) PublishJetBrains(ctx context.Context, i Identity, repo, key, fingerprint string, a Artifact) error {
	p, err := ValidateJetBrainsArtifact(a)
	if err != nil {
		return err
	}
	_, err = s.mutateIntentChecked(ctx, i, key, fingerprint, "jetbrains.plugin.published", true, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return err
		}
		if r.Format != JetBrainsFormat || r.Mode != "hosted" || r.Settings.Replication != nil {
			return ErrDenied
		}
		return nil
	}, func(tx pgx.Tx) (any, int, error) {
		if err := jetBrainsTarget(ctx, tx, repo, p.Coordinate); err != nil {
			return nil, 0, err
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

func jetBrainsSources(ctx context.Context, tx pgx.Tx, i Identity, repo Repository) (Repository, map[string]Repository, error) {
	if repo.Mode == "group" {
		return groupInTx(ctx, tx, i, repo.Name, JetBrainsFormat, repo.SourceRevision, false)
	}
	r, err := repositoryInTx(ctx, tx, i, repo.Name, "read")
	if err != nil {
		return Repository{}, nil, err
	}
	if r.Format != JetBrainsFormat || r.Mode != "hosted" || r.SourceRevision != repo.SourceRevision {
		return Repository{}, nil, ErrSourceChanged
	}
	return r, map[string]Repository{r.Name: r}, nil
}

// JetBrainsGallery chooses one compatible release per ID, in one database
// snapshot. Visit members in order and claim IDs before filtering on
// retirement, review, denial or IDE build. A blocked owner still owns the ID.
func (s *Store) JetBrainsGallery(ctx context.Context, i Identity, repo Repository, build string, limit int, budget int64) ([]JetBrainsEntry, error) {
	if limit < 1 || budget < 1 {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 10000)
	best := map[string]JetBrainsEntry{}
	owners := map[string]string{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, sources, err := jetBrainsSources(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		for _, member := range MembersForPath(r, "") {
			source := sources[member]
			rows, err := tx.Query(ctx, `SELECT left(a.path,300),left(a.digest,65),a.size,left(a.media_type,64),
 CASE WHEN octet_length(a.metadata::text)<=$3 THEN a.metadata ELSE NULL END,
 NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'
 AND (NOT $2::boolean OR COALESCE(d.decision,a.decision)='allowed')
 FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+` WHERE a.repository=$1
 ORDER BY a.path COLLATE "C" LIMIT $4`, member, r.RequireReview || source.RequireReview, jetBrainsMetadataLimit, limit+1)
			if err != nil {
				return err
			}
			for rows.Next() {
				var a Artifact
				var visible bool
				if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Metadata, &visible); err != nil {
					rows.Close()
					return err
				}
				limit--
				budget -= int64(len(a.Metadata) + len(a.Path) + len(a.Digest) + len(a.MediaType))
				if limit < 0 || budget < 0 {
					rows.Close()
					return ErrMetadataLimit
				}
				p, err := ValidateJetBrainsArtifact(a)
				if err != nil {
					rows.Close()
					return err
				}
				if !slices.Contains(MembersForPath(r, p.ID+"/"), member) {
					continue
				}
				if owners[p.ID] == "" {
					owners[p.ID] = member
				}
				if owners[p.ID] != member || !visible || !p.Supports(build) {
					continue
				}
				old, ok := best[p.ID]
				if !ok || jetbrains.Compare(p.Version, old.Version) > 0 {
					best[p.ID] = JetBrainsEntry{Plugin: p, Digest: a.Digest}
				}
			}
			if err := rows.Err(); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(best) == 0 {
		return nil, ErrNotFound
	}
	out := make([]JetBrainsEntry, 0, len(best))
	for _, id := range slices.Sorted(maps.Keys(best)) {
		out = append(out, best[id])
	}
	return out, nil
}

// JetBrainsArtifact re-evaluates whole-ID ownership for a pinned URL,
// including when an earlier member acquired the ID after XML generation.
func (s *Store) JetBrainsArtifact(ctx context.Context, i Identity, repo Repository, path string) (Artifact, Repository, error) {
	c, ok := jetbrains.ParsePath(path)
	if !ok {
		return Artifact{}, Repository{}, ErrNotFound
	}
	var a Artifact
	var selected Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, sources, err := jetBrainsSources(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		for _, member := range MembersForPath(r, c.ID+"/") {
			if r.Mode == "group" {
				var holds bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts WHERE repository=$1 AND starts_with(path,$2))`, member, "plugins/"+c.ID+"/").Scan(&holds); err != nil {
					return err
				}
				if !holds {
					continue
				}
			}
			selected = sources[member]
			b := repositoryReadBudget(selected)
			b.sqlMetadataBytes = jetBrainsMetadataLimit
			a, err = readArtifact(ctx, tx, member, path, r.RequireReview || selected.RequireReview, b)
			if err != nil {
				return err
			}
			_, err = ValidateJetBrainsArtifact(a)
			return err
		}
		return ErrNotFound
	})
	return a, selected, err
}
