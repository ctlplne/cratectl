// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// ErrRepositoryNotArchived refuses moving a repository's bytes out of the
// local tier while the repository is not archived.
var ErrRepositoryNotArchived = errors.New("repository is not archived")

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

// TierDigest is one object an archived repository's artifacts reference.
type TierDigest struct {
	Digest string
	Size   int64
}

// ArchivedRepositoryDigests pages through the objects an archived
// repository's artifacts reference that no artifact of an unarchived
// repository also references, in digest order after after (ADR 0187).
// Those bytes are cold: only archived content needs them.
func (s *Store) ArchivedRepositoryDigests(ctx context.Context, i Identity, repo, after string, limit int) ([]TierDigest, error) {
	if i.Role != "admin" {
		return nil, ErrDenied
	}
	if limit < 1 || limit > 10000 {
		return nil, ErrMetadataLimit
	}
	var out []TierDigest
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if _, err := repositoryInTx(ctx, tx, i, repo, "read"); err != nil {
			return err
		}
		state, err := repositoryStateInTx(ctx, tx, repo)
		if err != nil {
			return err
		}
		if state.State != "archived" {
			return fmt.Errorf("%w: only an archived repository's bytes move by repository", ErrRepositoryNotArchived)
		}
		rows, err := tx.Query(ctx, `SELECT a.digest,max(a.size) FROM cratectl.artifacts a
 WHERE a.repository=$1 AND a.digest>$2
 AND NOT EXISTS (SELECT 1 FROM cratectl.artifacts b LEFT JOIN cratectl.repository_lifecycle l ON l.repository=b.repository
  WHERE b.digest=a.digest AND b.repository<>$1 AND l.state IS DISTINCT FROM 'archived')
 GROUP BY a.digest ORDER BY a.digest LIMIT $3`, repo, after, limit)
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
