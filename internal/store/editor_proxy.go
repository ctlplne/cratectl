// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

func (s *Store) EditorProxyArtifact(ctx context.Context, i Identity, repo Repository, path string, plan *EditorAdmission, admissions []NativeAdmission) (Artifact, error) {
	switch repo.Format {
	case VSIXFormat:
		return extensionMirror.artifact(s, ctx, i, repo, path, plan, admissions)
	case JetBrainsFormat:
		return pluginMirror.artifact(s, ctx, i, repo, path, plan, admissions)
	case AgentPluginsFormat:
		return agentMirror.artifact(s, ctx, i, repo, path, plan, admissions)
	default:
		return Artifact{}, ErrConflict
	}
}

// EditorProxyFormat reports whether a proxy of the format binds each file to
// one admitted catalog generation and its digest.
func EditorProxyFormat(format string) bool {
	return format == VSIXFormat || format == JetBrainsFormat || format == AgentPluginsFormat
}

type EditorAdmission struct {
	CatalogPath, CatalogDigest string
	Generations                []NativeAdmission
}

// T is a bounded remote catalog entry. Both editor protocols bind serving
// and cache publication to the same source revision, catalog and digest.
type editorProxy[T any] struct {
	format, media, validated    string
	metadataLimit, catalogLimit int64
	maxEntries                  int
	alternatePackaging          bool
	catalogName                 func(string) (string, bool)
	decode                      func(Artifact, int) (map[string]T, error)
	digest                      func(T) string
	validEntry                  func(T, string, string) bool
	binds                       func(T, Artifact) bool
	checkTarget                 func(context.Context, pgx.Tx, string, T) error
}

func (g editorProxy[T]) current(ctx context.Context, tx pgx.Tx, i Identity, repo Repository) (Repository, error) {
	current, err := repositoryInTx(ctx, tx, i, repo.Name, "read")
	if err != nil {
		return current, err
	}
	if current.Format != g.format || current.Mode != "proxy" || current.SourceRevision != repo.SourceRevision {
		return current, ErrSourceChanged
	}
	return current, nil
}

func (g editorProxy[T]) catalog(ctx context.Context, tx pgx.Tx, r Repository, plan EditorAdmission, limit int) (map[string]T, error) {
	if _, ok := g.catalogName(plan.CatalogPath); !ok || !uploadDigest.MatchString(plan.CatalogDigest) {
		return nil, ErrConflict
	}
	if err := checkEditorGeneration(ctx, tx, r, plan.CatalogPath, plan.Generations); err != nil {
		return nil, err
	}
	b := repositoryReadBudget(r)
	b.sqlMetadataBytes = g.catalogLimit
	a, err := readArtifact(ctx, tx, r.Name, plan.CatalogPath, false, b)
	if err != nil {
		return nil, err
	}
	if a.Digest != plan.CatalogDigest {
		return nil, ErrSourceChanged
	}
	return g.decode(a, limit)
}

// index enforces both the current catalog binding and
// local digest decisions in one read snapshot. Never reveal an unapproved
// file under review.
func (g editorProxy[T]) index(s *Store, ctx context.Context, i Identity, repo Repository, plan EditorAdmission, limit int) ([]T, error) {
	var out []T
	err := s.editorRead(ctx, i, func(tx pgx.Tx) error {
		r, err := g.current(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		entries, err := g.catalog(ctx, tx, r, plan, limit)
		if err != nil {
			return err
		}
		paths := slices.Sorted(maps.Keys(entries))
		digests := make([]string, len(paths))
		for n, path := range paths {
			digests[n] = g.digest(entries[path])
		}
		rows, err := tx.Query(ctx, `SELECT requested.position
 FROM unnest($1::text[],$2::text[]) WITH ORDINALITY AS requested(path,digest,position)
 LEFT JOIN cratectl.artifacts a ON (a.tenant,a.repository,a.path,a.source_revision)=($3,$4,requested.path,$5)
 LEFT JOIN cratectl.content_decisions d ON (d.tenant,d.repository,d.digest)=($3,$4,requested.digest)
 LEFT JOIN cratectl.artifact_lifecycle l ON (l.tenant,l.repository,l.path)=($3,$4,requested.path)
 LEFT JOIN cratectl.retrievals cache ON (cache.tenant,cache.repository,cache.path,cache.source_revision)=($3,$4,requested.path,$5)
 WHERE NOT COALESCE(l.deleted,false) AND COALESCE(d.decision,a.decision,'unassessed')<>'denied'
 AND NOT COALESCE(cache.state IN ('negative','failed') AND cache.fresh_until>clock_timestamp(),false)
 AND (a.path IS NULL OR (a.digest=requested.digest AND a.metadata->>($7::text)='true'))
 AND (NOT $8::boolean OR NOT EXISTS (SELECT 1 FROM cratectl.artifacts other WHERE (other.tenant,other.repository,other.path)=
 ($3,$4,left(requested.path,-4)||CASE WHEN right(requested.path,4)='.jar' THEN '.zip' ELSE '.jar' END)))
 AND (NOT $6::boolean OR (a.path IS NOT NULL AND COALESCE(d.decision,a.decision)='allowed'))
 ORDER BY requested.position`, paths, digests, i.Tenant, r.Name, r.SourceRevision, r.RequireReview, g.validated, g.alternatePackaging)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var pos int
			if err := rows.Scan(&pos); err != nil {
				return err
			}
			if pos < 1 || pos > len(paths) {
				return ErrConflict
			}
			remote := entries[paths[pos-1]]
			out = append(out, remote)
		}
		return rows.Err()
	})
	return out, err
}

func (g editorProxy[T]) binding(ctx context.Context, tx pgx.Tx, r Repository, path string, plan EditorAdmission) (T, error) {
	// Fetch only the requested entry at each checkpoint. Re-reading a
	// multi-megabyte index for every file would multiply the parser budget.
	var zero T
	key, ok := g.catalogName(plan.CatalogPath)
	if !ok || !uploadDigest.MatchString(plan.CatalogDigest) {
		return zero, ErrConflict
	}
	if err := checkEditorGeneration(ctx, tx, r, plan.CatalogPath, plan.Generations); err != nil {
		return zero, err
	}
	var raw []byte
	var current string
	err := tx.QueryRow(ctx, `SELECT a.digest,
 CASE WHEN octet_length((a.metadata->$4::text)::text)<=$5 THEN a.metadata->$4::text ELSE NULL END
 FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
 WHERE a.repository=$1 AND a.path=$2 AND a.source_revision=$3 AND a.media_type=$6
 AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'`,
		r.Name, plan.CatalogPath, r.SourceRevision, path, g.metadataLimit, g.media).Scan(&current, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrSourceChanged
	}
	if err != nil {
		return zero, err
	}
	if current != plan.CatalogDigest {
		return zero, ErrSourceChanged
	}
	if len(raw) == 0 {
		return zero, ErrNotFound
	}
	var e T
	if json.Unmarshal(raw, &e) != nil || !g.validEntry(e, key, path) {
		return zero, ErrConflict
	}
	if err := notDeletedInTx(ctx, tx, r.Name, path); err != nil {
		return zero, err
	}
	var denied bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.content_decisions WHERE repository=$1 AND digest=$2 AND decision='denied')`, r.Name, g.digest(e)).Scan(&denied); err != nil {
		return zero, err
	}
	if denied {
		return zero, ErrDenied
	}
	if g.checkTarget != nil {
		if err := g.checkTarget(ctx, tx, r.Name, e); err != nil {
			return zero, err
		}
	}
	var existing string
	err = tx.QueryRow(ctx, `SELECT left(digest,65) FROM cratectl.artifacts WHERE repository=$1 AND path=$2 AND source_revision=$3`, r.Name, path, r.SourceRevision).Scan(&existing)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return zero, err
	}
	if err == nil && existing != g.digest(e) {
		return zero, ErrConflict
	}
	return e, nil
}

func (g editorProxy[T]) resolve(s *Store, ctx context.Context, i Identity, repo Repository, path string, plan EditorAdmission) (T, error) {
	var e T
	err := s.editorRead(ctx, i, func(tx pgx.Tx) error {
		r, err := g.current(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		e, err = g.binding(ctx, tx, r, path, plan)
		return err
	})
	return e, err
}

func (g editorProxy[T]) artifact(s *Store, ctx context.Context, i Identity, repo Repository, path string, plan *EditorAdmission, admissions []NativeAdmission) (Artifact, error) {
	var a Artifact
	err := s.editorRead(ctx, i, func(tx pgx.Tx) error {
		r, err := g.current(ctx, tx, i, repo)
		if err != nil {
			return err
		}
		if err := checkEditorGeneration(ctx, tx, r, path, admissions); err != nil {
			return err
		}
		b := repositoryReadBudget(r)
		b.sqlMetadataBytes = g.metadataLimit
		a, err = readArtifact(ctx, tx, r.Name, path, r.RequireReview, b)
		if err != nil {
			return err
		}
		if plan == nil {
			return ErrConflict
		}
		e, err := g.binding(ctx, tx, r, path, *plan)
		if err != nil {
			return err
		}
		if g.digest(e) != a.Digest || !g.binds(e, a) {
			return ErrConflict
		}
		return nil
	})
	return a, err
}

func (g editorProxy[T]) validateRetrieval(ctx context.Context, tx pgx.Tx, r Repository, lease Retrieval, result RetrievalResult) error {
	if result.Failure != "" || result.Status != 200 && result.Status != 304 {
		return nil
	}
	if _, catalog := g.catalogName(lease.Path); catalog {
		if result.Status == 304 {
			return nil
		}
		if result.Object == nil || result.Object.Size != int64(len(result.Metadata)) || crypt.Digest(result.Metadata) != result.Object.Digest {
			return ErrConflict
		}
		_, err := g.decode(Artifact{Path: lease.Path, Digest: result.Object.Digest, MediaType: result.MediaType, Metadata: result.Metadata}, g.maxEntries)
		return err
	}
	if result.EditorProxy == nil {
		return ErrConflict
	}
	e, err := g.binding(ctx, tx, r, lease.Path, *result.EditorProxy)
	if err != nil {
		return err
	}
	if result.Status == 304 {
		return nil
	}
	if result.Object == nil || result.Object.Digest != g.digest(e) {
		return ErrConflict
	}
	a := Artifact{Path: lease.Path, Digest: result.Object.Digest, Size: result.Object.Size, MediaType: result.MediaType, Metadata: result.Metadata}
	if !g.binds(e, a) {
		return ErrConflict
	}
	return nil
}
