// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Objects whose bucket copies are audited and repaired (ADR 0189): those an
// artifact version or a release's VCS closure references, which record
// their sizes.

// referencedObjects selects each referenced object once, with its size.
const referencedObjects = `SELECT digest,max(size) FROM (SELECT digest,size FROM cratectl.artifacts UNION ALL SELECT digest,size FROM cratectl.release_closure_objects) r`

// ReferencedObjects pages through the tenant's referenced objects in digest
// order after after. Administrators only.
func (s *Store) ReferencedObjects(ctx context.Context, i Identity, after string, limit int) ([]TierDigest, error) {
	if i.Role != "admin" {
		return nil, ErrDenied
	}
	if limit < 1 || limit > 10000 || len(after) > 64 {
		return nil, ErrMetadataLimit
	}
	var out []TierDigest
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, referencedObjects+` WHERE digest>$1 GROUP BY digest ORDER BY digest LIMIT $2`, after, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (TierDigest, error) {
			var d TierDigest
			return d, row.Scan(&d.Digest, &d.Size)
		})
		return err
	})
	return out, err
}

// ReferencedObjectSizes answers the size of each digest the tenant
// references; unreferenced digests are absent. Administrators only.
func (s *Store) ReferencedObjectSizes(ctx context.Context, i Identity, digests []string) (map[string]int64, error) {
	if i.Role != "admin" {
		return nil, ErrDenied
	}
	if len(digests) > 1000 {
		return nil, ErrMetadataLimit
	}
	out := map[string]int64{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, referencedObjects+` WHERE digest=ANY($1) GROUP BY digest`, digests)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d TierDigest
			if err := rows.Scan(&d.Digest, &d.Size); err != nil {
				return err
			}
			out[d.Digest] = d.Size
		}
		return rows.Err()
	})
	return out, err
}

// RecordBucketRepair journals an applied bucket repair; administrators only
// (ADR 0189).
func (s *Store) RecordBucketRepair(ctx context.Context, i Identity, key, fingerprint string, summary map[string]any) (Result, error) {
	if i.Role != "admin" {
		return Result{}, ErrDenied
	}
	return s.mutateIntent(ctx, i, key, fingerprint, "storage.bucket.repaired", false, func(pgx.Tx) (any, int, error) {
		return summary, 200, nil
	})
}
