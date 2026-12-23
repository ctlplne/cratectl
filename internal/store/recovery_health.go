// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
)

// recoverySchema is the second part of migration 23 (ADR 0241): what the
// metrics endpoint reads about storage integrity and unfinished recovery,
// across tenants and naming none. Missing or corrupt bytes are one damaged
// object however many of the tenant's repositories list them, because a tenant
// stores a digest once; an inconsistent reference belongs to its repository. A
// finding ends when a later check verifies the object, as after a repair, or
// when nothing lists it any more. An unreadable or timed-out check decides
// nothing. The partial indexes keep both reads small on a healthy
// installation, where almost nothing is damaged or failed.
const recoverySchema = `
CREATE INDEX integrity_damage ON cratectl.integrity_observations(tenant,digest,repository) WHERE status IN ('missing','corrupt','inconsistent');
CREATE INDEX integrity_object ON cratectl.integrity_observations(tenant,digest,observed_at DESC);
CREATE INDEX jobs_failed ON cratectl.jobs(queue) WHERE state IN ('failed','uncertain');
CREATE FUNCTION cratectl.recovery_health() RETURNS TABLE(damaged jsonb, schedules_blocked bigint, schedules_overdue bigint,
 failed jsonb, jobs_abandoned bigint, retrievals_abandoned bigint, uploads_abandoned bigint)
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT
  (SELECT COALESCE(jsonb_object_agg(s.status, s.objects),'{}'::jsonb) FROM (SELECT u.status, count(*) AS objects FROM (
    SELECT c.status FROM (SELECT DISTINCT o.tenant, o.digest FROM cratectl.integrity_observations o WHERE o.status IN ('missing','corrupt')) d
    CROSS JOIN LATERAL (SELECT o.status FROM cratectl.integrity_observations o WHERE o.tenant=d.tenant AND o.digest=d.digest
     AND o.status IN ('verified','missing','corrupt') ORDER BY o.observed_at DESC, o.sequence DESC, o.generation DESC LIMIT 1) c
    WHERE c.status <> 'verified' AND EXISTS (SELECT 1 FROM cratectl.artifacts a WHERE a.tenant=d.tenant AND a.digest=d.digest
     AND NOT EXISTS (SELECT 1 FROM cratectl.artifact_lifecycle l WHERE l.tenant=a.tenant AND l.repository=a.repository AND l.path=a.path AND l.deleted))
    UNION ALL
    SELECT c.status FROM (SELECT DISTINCT o.tenant, o.repository, o.digest FROM cratectl.integrity_observations o WHERE o.status='inconsistent') d
    CROSS JOIN LATERAL (SELECT o.status FROM cratectl.integrity_observations o WHERE o.tenant=d.tenant AND o.repository=d.repository AND o.digest=d.digest
     AND o.status IN ('verified','inconsistent') ORDER BY o.observed_at DESC, o.sequence DESC, o.generation DESC LIMIT 1) c
    WHERE c.status <> 'verified' AND EXISTS (SELECT 1 FROM cratectl.artifacts a WHERE a.tenant=d.tenant AND a.repository=d.repository AND a.digest=d.digest
     AND NOT EXISTS (SELECT 1 FROM cratectl.artifact_lifecycle l WHERE l.tenant=a.tenant AND l.repository=a.repository AND l.path=a.path AND l.deleted))
   ) u GROUP BY u.status) s),
  (SELECT count(*) FROM cratectl.integrity_schedules i WHERE i.enabled AND i.blocked),
  (SELECT count(*) FROM cratectl.integrity_schedules i WHERE i.enabled AND NOT i.blocked
   AND i.next_due_at + make_interval(secs => i.interval_seconds) < clock_timestamp()),
  (SELECT COALESCE(jsonb_object_agg(q.queue, q.failed),'{}'::jsonb) FROM (SELECT j.queue, count(*) AS failed FROM cratectl.jobs j
   WHERE j.state IN ('failed','uncertain') GROUP BY j.queue) q),
  (SELECT count(*) FROM cratectl.jobs j WHERE j.state IN ('running','cancel_requested') AND j.lease_until < clock_timestamp()),
  (SELECT count(*) FROM cratectl.retrievals r WHERE r.state='fetching' AND r.lease_until < clock_timestamp()),
  (SELECT count(*) FROM cratectl.uploads u WHERE u.state='active' AND (u.expires_at < clock_timestamp()
   OR u.operation_token <> '' AND u.operation_until < clock_timestamp()))
$$;
`

const recoveryHealthFunction = "cratectl.recovery_health()"

func recoveryGrants() string {
	return `REVOKE ALL ON FUNCTION ` + recoveryHealthFunction + ` FROM PUBLIC; GRANT EXECUTE ON FUNCTION ` + recoveryHealthFunction + ` TO cratectl_app;`
}

// RecoveryHealth counts damage and unfinished recovery across tenants.
type RecoveryHealth struct {
	// Damaged counts listed objects by the finding of their latest check.
	Damaged map[string]int64
	// SchedulesBlocked and SchedulesOverdue count enabled recurring integrity
	// checks that stopped, or are more than an interval late.
	SchedulesBlocked, SchedulesOverdue int64
	// Failed counts jobs by queue that ended without success.
	Failed map[string]int64
	// JobsAbandoned, RetrievalsAbandoned and UploadsAbandoned count work whose
	// holder let its lease end, not yet recovered.
	JobsAbandoned, RetrievalsAbandoned, UploadsAbandoned int64
}

// RecoveryHealth reads the recovery state as OperationsHealth reads its own.
func (s *Store) RecoveryHealth(ctx context.Context) (RecoveryHealth, error) {
	var h RecoveryHealth
	tx, release, err := s.schemaTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return h, err
	}
	defer release()
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT set_config('statement_timeout','5s',true)`); err != nil {
		return h, err
	}
	var damaged, failed []byte
	err = tx.QueryRow(ctx, `SELECT damaged,schedules_blocked,schedules_overdue,failed,jobs_abandoned,retrievals_abandoned,uploads_abandoned
 FROM cratectl.recovery_health()`).Scan(&damaged, &h.SchedulesBlocked, &h.SchedulesOverdue, &failed, &h.JobsAbandoned, &h.RetrievalsAbandoned, &h.UploadsAbandoned)
	if err == nil && (json.Unmarshal(damaged, &h.Damaged) != nil || json.Unmarshal(failed, &h.Failed) != nil) {
		err = errors.New("invalid recovery health")
	}
	return h, err
}
