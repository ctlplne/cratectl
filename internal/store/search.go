// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
)

// MaxSearchLimit bounds one tenant-wide search page.
const MaxSearchLimit = 500

// SearchKey orders tenant-wide results by repository, then path.
func SearchKey(a Artifact) string { return a.Repository + "\x00" + a.Path }

// searchAccess admits a row the caller may read: $1 is an administrator, $2
// the actor. searchSelected adds the paths that the actor's path selectors
// name, where a stored path is the one a request names (ADR 0237). An
// expression selector cannot be evaluated here and admits nothing: filtering
// its rows afterwards would let a page's cursor tell that hidden artifacts
// match.
const (
	searchAccess = `$1 OR r.access='tenant' OR EXISTS(SELECT 1 FROM cratectl.repository_grants g WHERE (g.tenant,g.repository,g.actor)=(r.tenant,r.name,$2) AND g.can_read)`

	searchSelected = searchAccess + ` OR (r.format IN ('generic','maven') OR r.format='npm' AND r.mode='hosted') AND EXISTS(SELECT 1 FROM cratectl.repository_path_grants p
 WHERE (p.tenant,p.repository,p.actor)=(r.tenant,r.name,$2) AND NOT starts_with(p.selector,'csel:')
 AND CASE WHEN right(p.selector,1)='/' THEN starts_with(a.path,p.selector) ELSE a.path=p.selector END)`
)

// searchAccessInTx picks the condition the caller needs, so that a search by
// anyone without a path selector stays the simpler query.
func searchAccessInTx(ctx context.Context, tx pgx.Tx, i Identity) (string, error) {
	var selected bool
	if i.Role != "admin" {
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.repository_path_grants WHERE actor=$1 AND NOT starts_with(selector,'csel:'))`, i.Actor).Scan(&selected); err != nil {
			return "", err
		}
	}
	if selected {
		return searchSelected, nil
	}
	return searchAccess, nil
}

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
		access, err := searchAccessInTx(ctx, tx, i)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT a.repository,a.path,a.digest,a.size,a.media_type,COALESCE(d.decision,a.decision),a.created_at FROM cratectl.artifacts a
 JOIN cratectl.repositories r ON (r.tenant,r.name)=(a.tenant,a.repository) `+decisionJoin+nativeLifecycleJoin+`
 WHERE (`+access+`)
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
		out, err = admitSearchResults(ctx, tx, i, candidates)
		return err
	})
	return out, next, err
}
