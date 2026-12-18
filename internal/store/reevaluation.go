// SPDX-License-Identifier: BUSL-1.1
package store

// Scheduled re-evaluation of expired waivers and stale intelligence
// (ADR 0164). An evaluation applies the waivers and intelligence age current
// at that moment; when a waiver expires, or a feed's current snapshot ages
// beyond the feed's limit, the decisions that relied on them would otherwise
// stand until the next scan or policy change. The worker evaluates those
// scans again, in bounded batches, as soon as the time has passed.

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// reevaluationBatch bounds the scans one worker transaction evaluates.
const reevaluationBatch = 100

// Reevaluation reports one batch of scans the worker evaluated again.
type Reevaluation struct {
	Kind       string `json:"kind"`
	Repository string `json:"repository,omitempty"`
	Waiver     string `json:"waiver,omitempty"`
	Feed       string `json:"feed,omitempty"`
	Version    int64  `json:"snapshot_version,omitempty"`
	Evaluated  int    `json:"evaluated"`
	Complete   bool   `json:"complete"`
}

// reevaluateInTx evaluates the named scans again as the worker; each scan's
// repository is read once and its policy applied as written.
func reevaluateInTx(ctx context.Context, tx pgx.Tx, tenant string, scans [][3]string, now time.Time) error {
	repositories := map[string]Repository{}
	for _, s := range scans {
		r, ok := repositories[s[0]]
		if !ok {
			var err error
			if r, err = repositoryRowInTx(ctx, tx, s[0]); err != nil {
				return err
			}
			repositories[s[0]] = r
		}
		scan, err := scanInTx(ctx, tx, s[0], s[1], s[2])
		if err != nil {
			return err
		}
		if _, err = evaluateScanInTx(ctx, tx, tenant, r, scan, s[1], s[2], now); err != nil {
			return err
		}
	}
	return nil
}

func collectScans(rows pgx.Rows) ([][3]string, error) {
	defer rows.Close()
	var out [][3]string
	for rows.Next() {
		var s [3]string
		if err := rows.Scan(&s[0], &s[1], &s[2]); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ApplyNextWaiverExpiry evaluates again the next batch of scans in which
// an expired waiver suppressed a finding, and marks the waiver applied once
// none remain. Their decisions then count the finding. ErrNotFound means no
// waiver has expired unapplied.
func (s *Store) ApplyNextWaiverExpiry(ctx context.Context, wi WorkerIdentity) (Reevaluation, error) {
	out := Reevaluation{Kind: "waiver_expired"}
	err := s.workerTx(ctx, wi, func(tx pgx.Tx) error {
		var expires, now time.Time
		err := tx.QueryRow(ctx, `SELECT id,repository,expires_at,clock_timestamp() FROM cratectl.vulnerability_waivers
WHERE NOT expiry_applied AND expires_at<=clock_timestamp() ORDER BY expires_at,id LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&out.Waiver, &out.Repository, &expires, &now)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		// Reasons evaluated before the expiry name the waiver that suppressed
		// each finding; an evaluation after it cannot, so none repeats.
		rows, err := tx.Query(ctx, `SELECT repository,path,feed FROM cratectl.artifact_scans WHERE repository=$1 AND evaluated_at<$2
AND EXISTS (SELECT 1 FROM jsonb_array_elements_text(reasons) reason WHERE reason LIKE '% waived by '||$3) ORDER BY path,feed LIMIT $4 FOR UPDATE`, out.Repository, expires, out.Waiver, reevaluationBatch)
		if err != nil {
			return err
		}
		scans, err := collectScans(rows)
		if err != nil {
			return err
		}
		if err = reevaluateInTx(ctx, tx, wi.Tenant, scans, now); err != nil {
			return err
		}
		out.Evaluated, out.Complete = len(scans), len(scans) < reevaluationBatch
		if out.Complete {
			if _, err = tx.Exec(ctx, `UPDATE cratectl.vulnerability_waivers SET expiry_applied=true WHERE id=$1`, out.Waiver); err != nil {
				return err
			}
		}
		return appendEventIntent(ctx, tx, Identity{Tenant: wi.Tenant, Actor: wi.Actor, Role: "worker"}, "vulnerability.waiver.expired", out, true)
	})
	return out, err
}

// ApplyNextStaleness evaluates again the next batch of scans allowed against
// a feed before its current snapshot aged beyond the feed's limit. They
// become unassessed until a newer snapshot is imported and they are
// rescanned. ErrNotFound means no such scan remains.
func (s *Store) ApplyNextStaleness(ctx context.Context, wi WorkerIdentity) (Reevaluation, error) {
	out := Reevaluation{Kind: "intelligence_stale"}
	err := s.workerTx(ctx, wi, func(tx pgx.Tx) error {
		var stale, now time.Time
		err := tx.QueryRow(ctx, `SELECT f.name,sn.version,sn.published_at+make_interval(secs=>f.max_age_seconds),clock_timestamp() FROM cratectl.intelligence_feeds f
CROSS JOIN LATERAL (SELECT version,published_at FROM cratectl.intelligence_snapshots WHERE tenant=f.tenant AND feed=f.name ORDER BY version DESC LIMIT 1) sn
WHERE sn.published_at+make_interval(secs=>f.max_age_seconds)<=clock_timestamp() AND EXISTS (SELECT 1 FROM cratectl.artifact_scans s
WHERE s.tenant=f.tenant AND s.feed=f.name AND s.decision='allowed' AND s.evaluated_at<sn.published_at+make_interval(secs=>f.max_age_seconds))
ORDER BY 3,f.name LIMIT 1`).Scan(&out.Feed, &out.Version, &stale, &now)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT repository,path,feed FROM cratectl.artifact_scans WHERE feed=$1 AND decision='allowed' AND evaluated_at<$2
ORDER BY evaluated_at,repository,path LIMIT $3 FOR UPDATE SKIP LOCKED`, out.Feed, stale, reevaluationBatch)
		if err != nil {
			return err
		}
		scans, err := collectScans(rows)
		if err != nil {
			return err
		}
		if len(scans) == 0 {
			return ErrNotFound
		}
		if err = reevaluateInTx(ctx, tx, wi.Tenant, scans, now); err != nil {
			return err
		}
		out.Evaluated, out.Complete = len(scans), len(scans) < reevaluationBatch
		return appendEventIntent(ctx, tx, Identity{Tenant: wi.Tenant, Actor: wi.Actor, Role: "worker"}, "intelligence.snapshot.stale", out, true)
	})
	return out, err
}
