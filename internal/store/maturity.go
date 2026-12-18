// SPDX-License-Identifier: BUSL-1.1
package store

// Scheduled maturity release (ADR 0164). A vulnerability policy's maturity
// period holds otherwise clean content unassessed until its bytes have been
// stored for min_age_seconds, or, with maturity_clock "published", until
// that long after the upstream published them (ADR 0173). Nothing else re-evaluates a scan once its
// period ends, so the worker does: each held scan is evaluated again, under
// the repository's current policy, as soon as its period has elapsed.

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// maturityHoldSuffix ends the reason an evaluation records when the
// maturity period holds content, and only that reason.
const maturityHoldSuffix = "-second maturity period; evaluate again later"

// nextMaturedSQL selects the oldest-evaluated scan that an evaluation held
// for its repository's maturity period, once that period has ended by the
// database clock. Evaluating it again at or after that time cannot hold it
// for maturity, so a scan is selected once per hold, whichever clock the
// holding evaluation used; scans unassessed for other reasons never are.
const nextMaturedSQL = `SELECT s.repository,s.path,s.feed,clock_timestamp() FROM cratectl.artifact_scans s
JOIN cratectl.repositories r ON r.tenant=s.tenant AND r.name=s.repository
JOIN cratectl.artifacts a ON a.tenant=s.tenant AND a.repository=s.repository AND a.path=s.path
WHERE s.decision='unassessed' AND r.settings->'vulnerability_policy'->>'feed'=s.feed
AND (r.settings->'vulnerability_policy'->>'min_age_seconds')::bigint>0
AND CASE WHEN r.settings->'vulnerability_policy'->>'maturity_clock'='published' THEN LEAST(a.published_at,a.created_at) ELSE a.created_at END
 +make_interval(secs=>(r.settings->'vulnerability_policy'->>'min_age_seconds')::double precision)<=clock_timestamp()
AND EXISTS (SELECT 1 FROM jsonb_array_elements_text(s.reasons) reason WHERE reason LIKE '%'||$1)
ORDER BY s.evaluated_at,s.repository,s.path,s.feed LIMIT 1 FOR UPDATE OF s SKIP LOCKED`

// MaturedScan is one scan the worker evaluated again.
type MaturedScan struct {
	Repository string `json:"repository"`
	Path       string `json:"path"`
	Feed       string `json:"feed"`
	Previous   string `json:"previous_decision"`
	Decision   string `json:"decision"`
}

// ReleaseNextMatured evaluates again the next scan whose maturity period has
// elapsed, as the worker, and journals the result. The repository's policy
// is applied as written; the worker reads only that policy and the scan, so
// no actor's grants are involved. ErrNotFound means no scan is due.
func (s *Store) ReleaseNextMatured(ctx context.Context, wi WorkerIdentity) (MaturedScan, error) {
	var out MaturedScan
	err := s.workerTx(ctx, wi, func(tx pgx.Tx) error {
		var repo, path, feed string
		var now time.Time
		err := tx.QueryRow(ctx, nextMaturedSQL, maturityHoldSuffix).Scan(&repo, &path, &feed, &now)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		r, err := repositoryRowInTx(ctx, tx, repo)
		if err != nil {
			return err
		}
		scan, err := scanInTx(ctx, tx, repo, path, feed)
		if err != nil {
			return err
		}
		evaluated, err := evaluateScanInTx(ctx, tx, wi.Tenant, r, scan, path, feed, now)
		if err != nil {
			return err
		}
		out = MaturedScan{Repository: repo, Path: path, Feed: feed, Previous: scan.Decision, Decision: evaluated.Decision}
		return appendEventIntent(ctx, tx, Identity{Tenant: wi.Tenant, Actor: wi.Actor, Role: "worker"}, "artifact.scan.matured", out, true)
	})
	return out, err
}
