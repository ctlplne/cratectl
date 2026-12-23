// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ErrQuotaExceeded reports that a write would take a repository past its
// operator-configured quota. Quotas are safety controls an operator sets for
// their infrastructure, never edition limits (GOAL section 3).
var ErrQuotaExceeded = errors.New("repository quota exceeded")

// MaxQuotaValue bounds a configured quota.
const MaxQuotaValue = int64(1) << 60

// RepositoryQuota limits a hosted repository's stored references and bytes,
// or a proxy's cached ones. Zero means unlimited.
type RepositoryQuota struct {
	MaxBytes     int64 `json:"max_bytes,omitempty"`
	MaxArtifacts int64 `json:"max_artifacts,omitempty"`
}

func (q RepositoryQuota) valid() bool {
	return q.MaxBytes >= 0 && q.MaxBytes <= MaxQuotaValue && q.MaxArtifacts >= 0 && q.MaxArtifacts <= MaxQuotaValue
}

// RepositoryUsage is a repository's stored references and bytes, including
// retained lifecycle-deleted references, against its quota.
type RepositoryUsage struct {
	Repository string           `json:"repository"`
	Artifacts  int64            `json:"artifacts"`
	Bytes      int64            `json:"bytes"`
	Quota      *RepositoryQuota `json:"quota,omitempty"`
}

// quotaInTx locks the repository row, so concurrent writes to it serialize,
// and refuses writes that would exceed its quota. A path already stored only
// changes the byte total by its size difference.
func quotaInTx(ctx context.Context, tx pgx.Tx, repo string, as []Artifact) error {
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT settings FROM cratectl.repositories WHERE name=$1 FOR UPDATE`, repo).Scan(&raw); err != nil {
		return err
	}
	var settings RepositorySettings
	if err := json.Unmarshal(raw, &settings); err != nil {
		return err
	}
	q := settings.Quota
	if q == nil || q.MaxBytes == 0 && q.MaxArtifacts == 0 {
		return nil
	}
	var count, total int64
	if err := tx.QueryRow(ctx, `SELECT count(*),COALESCE(sum(a.size),0) FROM cratectl.artifacts a WHERE a.repository=$1`+artifactHasBytes, repo).Scan(&count, &total); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, a := range as {
		if seen[a.Path] {
			continue
		}
		seen[a.Path] = true
		var old int64
		err := tx.QueryRow(ctx, `SELECT size FROM cratectl.artifacts WHERE repository=$1 AND path=$2`, repo, a.Path).Scan(&old)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			count++
			total += a.Size
		case err != nil:
			return err
		default:
			total += a.Size - old
		}
	}
	if q.MaxArtifacts > 0 && count > q.MaxArtifacts || q.MaxBytes > 0 && total > q.MaxBytes {
		return ErrQuotaExceeded
	}
	return nil
}

// RepositoryUsageOf reads a repository's usage for a reader of it.
func (s *Store) RepositoryUsageOf(ctx context.Context, i Identity, repo string) (RepositoryUsage, error) {
	u := RepositoryUsage{Repository: repo}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		u.Quota = r.Settings.Quota
		return tx.QueryRow(ctx, `SELECT count(*),COALESCE(sum(a.size),0) FROM cratectl.artifacts a WHERE a.repository=$1`+artifactHasBytes, repo).Scan(&u.Artifacts, &u.Bytes)
	})
	return u, err
}

// SetRepositoryQuota records an administrator's quota for a hosted repository
// or a proxy cache, journaled. A zero quota removes the limit. Lowering a
// quota below current usage refuses further growth and removes nothing.
func (s *Store) SetRepositoryQuota(ctx context.Context, i Identity, repo string, q RepositoryQuota) (RepositoryUsage, error) {
	if i.Role != "admin" {
		return RepositoryUsage{}, ErrDenied
	}
	if !q.valid() {
		return RepositoryUsage{}, ErrConflict
	}
	usage := RepositoryUsage{Repository: repo}
	_, err := s.Mutate(ctx, i, "", "", "repository.quota.changed", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return nil, 0, err
		}
		// Hosted repositories and proxy caches hold content; a group holds
		// none. A hosted repository also needs write authority.
		switch r.Mode {
		case "hosted":
			if _, err := repositoryInTx(ctx, tx, i, repo, "write"); err != nil {
				return nil, 0, err
			}
		case "proxy":
		default:
			return nil, 0, ErrConflict
		}
		value := []byte("null")
		if q.MaxBytes != 0 || q.MaxArtifacts != 0 {
			var err error
			if value, err = json.Marshal(q); err != nil {
				return nil, 0, err
			}
			usage.Quota = &q
		}
		if _, err := tx.Exec(ctx, `UPDATE cratectl.repositories SET settings=CASE WHEN $2::jsonb='null'::jsonb THEN settings-'quota' ELSE jsonb_set(settings,'{quota}',$2::jsonb,true) END WHERE name=$1`, repo, value); err != nil {
			return nil, 0, err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*),COALESCE(sum(a.size),0) FROM cratectl.artifacts a WHERE a.repository=$1`+artifactHasBytes, repo).Scan(&usage.Artifacts, &usage.Bytes); err != nil {
			return nil, 0, err
		}
		return usage, 200, nil
	})
	return usage, err
}
