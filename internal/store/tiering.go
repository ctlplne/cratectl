// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// RecordTiering journals an applied local-tier eviction; administrators
// only (ADR 0136).
func (s *Store) RecordTiering(ctx context.Context, i Identity, key, fingerprint string, summary map[string]any) (Result, error) {
	if i.Role != "admin" {
		return Result{}, ErrDenied
	}
	return s.mutateIntent(ctx, i, key, fingerprint, "storage.tier.evicted", false, func(pgx.Tx) (any, int, error) {
		return summary, 200, nil
	})
}
