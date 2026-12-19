// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ProjectionStatus reports how far the event projections (the activity
// index workers build from the journal) trail the authoritative journal.
// Projections never authorize anything: reads use authoritative state, so a
// stalled projection delays the index, not access.
type ProjectionStatus struct {
	JournalHead       int64  `json:"journal_head"`
	ProjectedThrough  int64  `json:"projected_through"`
	Pending           int64  `json:"pending"`
	Failed            int64  `json:"failed"`
	OldestPendingSecs int64  `json:"oldest_pending_seconds"`
	State             string `json:"state"`
}

// Projections reports projection lag; administrators only.
func (s *Store) Projections(ctx context.Context, i Identity) (ProjectionStatus, error) {
	var out ProjectionStatus
	if i.Role != "admin" {
		return out, ErrDenied
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var oldest *time.Time
		if err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT max(sequence) FROM cratectl.events),0),COALESCE((SELECT max(sequence) FROM cratectl.event_projections),0),
 count(*) FILTER (WHERE state IN ('pending','retry','running','cancel_requested')),count(*) FILTER (WHERE state IN ('failed','uncertain')),
 min(available_at) FILTER (WHERE state IN ('pending','retry','running','cancel_requested'))
 FROM cratectl.jobs WHERE queue='events'`).Scan(&out.JournalHead, &out.ProjectedThrough, &out.Pending, &out.Failed, &oldest); err != nil {
			return err
		}
		if oldest != nil {
			out.OldestPendingSecs = int64(time.Since(*oldest).Seconds())
		}
		switch {
		case out.Failed > 0:
			out.State = "stalled"
		case out.Pending > 0:
			out.State = "catching_up"
		default:
			out.State = "current"
		}
		return nil
	})
	return out, err
}

// ProjectionBacklog reports the installation's projection backlog for the
// metrics endpoint: pending event projection jobs across tenants and the age
// in seconds of the oldest. It runs under the schema gate without a tenant;
// the SECURITY DEFINER function returns only those two numbers.
func (s *Store) ProjectionBacklog(ctx context.Context) (pending int64, lagSeconds float64, err error) {
	tx, release, err := s.schemaTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return 0, 0, err
	}
	defer release()
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT set_config('statement_timeout','5s',true)`); err != nil {
		return 0, 0, err
	}
	err = tx.QueryRow(ctx, `SELECT pending,lag_seconds FROM cratectl.projection_backlog()`).Scan(&pending, &lagSeconds)
	return pending, lagSeconds, err
}

// RebuildProjections requeues failed projection jobs so the index catches up
// from the journal; administrators only.
func (s *Store) RebuildProjections(ctx context.Context, i Identity) (int64, error) {
	if i.Role != "admin" {
		return 0, ErrDenied
	}
	var requeued int64
	_, err := s.mutateIntent(ctx, i, "", "", "projections.rebuild.requested", false, func(tx pgx.Tx) (any, int, error) {
		tag, err := tx.Exec(ctx, `UPDATE cratectl.jobs SET state='retry',generation=generation+1,cycle_attempts=0,available_at=clock_timestamp(),lease_until='epoch',lease_token='',last_error='',finished_at=NULL,updated_at=clock_timestamp()
 WHERE (tenant,sequence,task) IN (SELECT tenant,sequence,task FROM cratectl.jobs WHERE queue='events' AND state IN ('failed','uncertain') ORDER BY sequence LIMIT 10000)`)
		if err != nil {
			return nil, 0, err
		}
		requeued = tag.RowsAffected()
		return map[string]any{"requeued": requeued}, 200, nil
	})
	return requeued, err
}

// OperationsHealth is the installation's operational state for the metrics
// endpoint (ADR 0196), across tenants and naming none of them.
type OperationsHealth struct {
	// Replicas counts repositories configured as replicas; ReplicasFailing
	// counts replicas and push sources whose last pass failed, and
	// ReplicasWithoutPass the replicas that never completed a pass.
	Replicas, ReplicasFailing, ReplicasWithoutPass int64
	// ReplicationLagSeconds is the age of the oldest last complete pass.
	ReplicationLagSeconds float64
	// ReplicationConflicts counts conflicts not decided as keep.
	ReplicationConflicts int64
	// Feeds counts intelligence feeds; FeedsStale those whose current
	// snapshot is older than the feed's maximum age, or that have none.
	Feeds, FeedsStale int64
	// FeedAgeSeconds is the age of the oldest current snapshot.
	FeedAgeSeconds float64
	// ScansUnassessed counts scanned paths whose decision is unassessed.
	ScansUnassessed int64
	// Queues counts waiting jobs by queue.
	Queues map[string]int64
}

// OperationsHealth reads the operational state within the caller's deadline;
// it runs under the schema gate without a tenant, and the SECURITY DEFINER
// function returns only counts and ages.
func (s *Store) OperationsHealth(ctx context.Context) (OperationsHealth, error) {
	var h OperationsHealth
	tx, release, err := s.schemaTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return h, err
	}
	defer release()
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT set_config('statement_timeout','5s',true)`); err != nil {
		return h, err
	}
	var queues []byte
	err = tx.QueryRow(ctx, `SELECT replicas,replicas_failing,replicas_without_pass,replication_lag_seconds,replication_conflicts,feeds,feeds_stale,feed_age_seconds,scans_unassessed,queues
 FROM cratectl.operations_health()`).Scan(&h.Replicas, &h.ReplicasFailing, &h.ReplicasWithoutPass, &h.ReplicationLagSeconds, &h.ReplicationConflicts,
		&h.Feeds, &h.FeedsStale, &h.FeedAgeSeconds, &h.ScansUnassessed, &queues)
	if err == nil && json.Unmarshal(queues, &h.Queues) != nil {
		err = errors.New("invalid operations health")
	}
	return h, err
}
