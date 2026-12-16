// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

// MaxSearchLimit bounds one tenant-wide search page.
const MaxSearchLimit = 500

// SearchKey orders tenant-wide results by repository, then path.
func SearchKey(a Artifact) string { return a.Repository + "\x00" + a.Path }

// SearchArtifacts finds artifacts whose repository, path or digest contains
// query (case-insensitively) across every hosted and proxy repository the
// caller can read, after the key, under the same rules as each repository's
// own listing: current grants, decisions, review, current proxy source and
// lifecycle deletion. Metadata is omitted. next is the key to resume after,
// or "" when the search is complete.
//
// A property selector (key and value) narrows results to artifacts carrying
// that property; with a selector the query may be empty.
func (s *Store) SearchArtifacts(ctx context.Context, i Identity, query, propertyKey, propertyValue, after string, limit int) ([]Artifact, string, error) {
	out := []Artifact{}
	next := ""
	query = strings.TrimSpace(query)
	if query == "" && propertyKey == "" || propertyKey != "" && !ValidLabelKey(propertyKey) || len(query) > 256 || limit < 1 || limit > MaxSearchLimit || len(after) > 4200 || strings.ContainsRune(query, 0) {
		return out, "", ErrConflict
	}
	afterRepo, afterPath, _ := strings.Cut(after, "\x00")
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT a.repository,a.path,a.digest,a.size,a.media_type,COALESCE(d.decision,a.decision),a.created_at FROM cratectl.artifacts a
 JOIN cratectl.repositories r ON (r.tenant,r.name)=(a.tenant,a.repository) `+decisionJoin+nativeLifecycleJoin+`
 WHERE ($1 OR r.access='tenant' OR EXISTS(SELECT 1 FROM cratectl.repository_grants g WHERE (g.tenant,g.repository,g.actor)=(r.tenant,r.name,$2) AND g.can_read))
 AND r.mode IN ('hosted','proxy') AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'
 AND (NOT r.require_review OR COALESCE(d.decision,a.decision)='allowed') AND (r.mode<>'proxy' OR a.source_revision=r.source_revision)
 AND (a.repository COLLATE "C",a.path COLLATE "C") > ($3 COLLATE "C",$4 COLLATE "C")
 AND (a.repository||' '||a.path||' '||a.digest||' '||COALESCE(a.metadata->>'store_path','')) COLLATE "C" ~ $5
 AND ($7='' OR EXISTS(SELECT 1 FROM cratectl.artifact_properties ap WHERE (ap.tenant,ap.repository,ap.path)=(a.tenant,a.repository,a.path) AND ap.key=$7 AND ap.value=$8))
 ORDER BY a.repository COLLATE "C",a.path COLLATE "C" LIMIT $6`, i.Role == "admin", i.Actor, afterRepo, afterPath, literalSearch(query), limit+1, propertyKey, propertyValue)
		if err != nil {
			return err
		}
		var candidates []Artifact
		for rows.Next() {
			var a Artifact
			if err := rows.Scan(&a.Repository, &a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Decision, &a.Created); err != nil {
				rows.Close()
				return err
			}
			candidates = append(candidates, a)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(candidates) > limit {
			candidates = candidates[:limit]
			next = SearchKey(candidates[len(candidates)-1])
		}
		// Each repository is admitted once more with its full read rules:
		// suspended or removed repositories and revoked grants hide results.
		admitted := map[string]*Repository{}
		for _, a := range candidates {
			r, seen := admitted[a.Repository]
			if !seen {
				repo, err := repositoryInTx(ctx, tx, i, a.Repository, "read")
				switch {
				case err == nil:
					r = &repo
				case errors.Is(err, ErrDenied) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrRepositorySuspended) || errors.Is(err, ErrRepositoryRemoved):
				default:
					return err
				}
				admitted[a.Repository] = r
			}
			if r == nil {
				continue
			}
			if isManifest(a.MediaType) {
				if _, err := readArtifact(ctx, tx, a.Repository, a.Path, r.RequireReview, repositoryReadBudget(*r)); err != nil {
					if errors.Is(err, ErrDenied) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrOCIUnvalidated) || errors.Is(err, ErrDeleted) || errors.Is(err, ErrSourceChanged) {
						continue
					}
					return err
				}
			}
			a.MetadataOmitted = true
			out = append(out, a)
		}
		return nil
	})
	return out, next, err
}
