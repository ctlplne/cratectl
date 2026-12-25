// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Classify before limiting so a run of partial retirements or held
// versions cannot keep later eligible versions out of every preview.
// The SQL result contains three counts and at most 334 version prefixes.
func selectGoPurge(ctx context.Context, tx pgx.Tx, r PurgeRequest, out *PurgePlan) error {
	query := `WITH ` + releasedEver + `,versions AS (
 SELECT regexp_replace(l.path,'[.](info|mod|zip)$','') AS prefix, count(*) AS paths,
 CASE WHEN count(*)<>3 THEN 'incomplete'
      WHEN bool_or((` + legacyHoldActive + `) OR ` + caseHoldActive + ` OR ` + matterHoldActive + `) THEN 'held'
      WHEN bool_or(` + releasedFile("l") + `) THEN 'referenced'
      WHEN max(l.changed_at)>statement_timestamp()-make_interval(secs=>$2) THEN 'recent'
      ELSE 'eligible' END AS reason
 FROM cratectl.artifact_lifecycle l
 WHERE l.repository=$1 AND l.deleted AND l.purged_at IS NULL
 GROUP BY 1
)
SELECT ARRAY(SELECT prefix FROM versions WHERE reason='eligible' ORDER BY prefix COLLATE "C" LIMIT $3),
 COALESCE(sum(paths) FILTER(WHERE reason='incomplete'),0)::bigint,
 COALESCE(sum(paths) FILTER(WHERE reason='held'),0)::bigint,
 COALESCE(sum(paths) FILTER(WHERE reason='referenced'),0)::bigint,
 COALESCE(sum(paths) FILTER(WHERE reason='recent'),0)::bigint
FROM versions`
	limit := r.MaxTargets / 3
	var prefixes []string
	var incomplete, held, referenced, recent int
	if err := tx.QueryRow(ctx, query, out.Repository, float64(r.RetiredSeconds), limit+1).Scan(&prefixes, &incomplete, &held, &referenced, &recent); err != nil {
		return err
	}
	for reason, n := range map[string]int{"incomplete": incomplete, "held": held, "referenced": referenced, "recent": recent} {
		if n > 0 {
			out.Skipped[reason] = n
		}
	}
	if len(prefixes) > limit {
		out.More = true
		prefixes = prefixes[:limit]
	}
	if len(prefixes) == 0 {
		return nil
	}
	// Fetch only selected paths. Require agreement between the lifecycle
	// digests, immutable artifacts and all three publication records.
	paths := make([]string, 0, len(prefixes)*3)
	for _, prefix := range prefixes {
		paths = append(paths, prefix+".info", prefix+".mod", prefix+".zip")
	}
	rows, err := tx.Query(ctx, `SELECT a.path,a.digest,a.size,left(a.media_type,257),
 CASE WHEN octet_length(a.metadata::text)<=$3 THEN a.metadata END,l.revision,l.changed_at
 FROM unnest($2::text[]) WITH ORDINALITY AS p(path,n)
 JOIN cratectl.artifact_lifecycle l ON l.repository=$1 AND l.path=p.path AND l.deleted AND l.purged_at IS NULL
 JOIN cratectl.artifacts a ON (a.tenant,a.repository,a.path,a.digest)=(l.tenant,l.repository,l.path,l.digest)
 ORDER BY p.n LIMIT $4`, out.Repository, paths, MaxGoModuleMetadata, len(paths))
	if err != nil {
		return err
	}
	defer rows.Close()
	var bundle [3]Artifact
	for rows.Next() {
		n := len(out.Items)
		var item PurgeItem
		a := &bundle[n%3]
		if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Metadata, &item.Revision, &item.RetiredAt); err != nil {
			return err
		}
		if a.Path != paths[n] {
			return ErrPurgeChanged
		}
		if n%3 == 2 {
			if _, err := validateGoModuleBundle(bundle[:]); err != nil {
				return err
			}
		}
		item.Path, item.Digest, item.Size, item.RetiredAt = a.Path, a.Digest, a.Size, item.RetiredAt.UTC()
		out.Items = append(out.Items, item)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(out.Items) != len(paths) {
		return ErrPurgeChanged
	}
	return nil
}
