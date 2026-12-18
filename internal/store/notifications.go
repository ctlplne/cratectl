// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// NotificationKind is the job that delivers one journal event to one of a
// tenant's notification endpoints (ADR 0159).
const NotificationKind = "notification.deliver"

// MaxNotificationEndpoints bounds a tenant's endpoints.
const MaxNotificationEndpoints = 16

// NotificationEvents are the journal events a tenant may route to its
// notification endpoints.
var NotificationEvents = []string{"identity.emergency_access", "artifact.quarantined"}

// NotificationEndpoint is a tenant's webhook: an HTTPS URL reached through
// the upstream client (public networks unless the operator allows private
// ones), with an optional operator-held credential by reference, and the
// events it receives.
type NotificationEndpoint struct {
	Name      string          `json:"name"`
	Upstream  upstream.Config `json:"upstream"`
	Events    []string        `json:"events"`
	Revision  int64           `json:"revision,omitempty"`
	UpdatedBy string          `json:"updated_by,omitempty"`
	UpdatedAt time.Time       `json:"updated_at,omitzero"`
}

// Validate checks an endpoint as a tenant administrator configures it.
func (e NotificationEndpoint) Validate() error {
	if !Name.MatchString(e.Name) || len(e.Events) == 0 || len(e.Events) > len(NotificationEvents) || e.Upstream.AllowSignedQuery {
		return ErrConflict
	}
	seen := map[string]bool{}
	for _, event := range e.Events {
		if !slices.Contains(NotificationEvents, event) || seen[event] {
			return ErrConflict
		}
		seen[event] = true
	}
	if e.Upstream.CredentialRef != "" && !Name.MatchString(e.Upstream.CredentialRef) {
		return ErrConflict
	}
	endpoint, err := upstream.New(e.Upstream, "")
	if err != nil {
		return ErrConflict
	}
	endpoint.Close()
	return nil
}

// NotificationPayload is a delivery job's durable intent: the endpoint as it
// was configured when the event was recorded, the delivery key and the exact
// body to send.
type NotificationPayload struct {
	Endpoint string          `json:"endpoint"`
	Upstream upstream.Config `json:"upstream"`
	Key      string          `json:"key"`
	Body     json.RawMessage `json:"body"`
}

// NotificationDelivery is one delivery's state.
type NotificationDelivery struct {
	Sequence   int64      `json:"sequence"`
	Endpoint   string     `json:"endpoint"`
	Key        string     `json:"key"`
	State      string     `json:"state"`
	Attempts   int        `json:"attempts"`
	LastError  string     `json:"last_error,omitempty"`
	UpdatedAt  time.Time  `json:"updated_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// PutNotificationEndpoint creates or replaces an endpoint; administrators.
func (s *Store) PutNotificationEndpoint(ctx context.Context, i Identity, key, fingerprint string, e NotificationEndpoint) (Result, error) {
	if i.Role != "admin" {
		return Result{}, ErrDenied
	}
	if e.Validate() != nil {
		return Result{}, ErrConflict
	}
	raw, err := json.Marshal(NotificationEndpoint{Upstream: e.Upstream, Events: e.Events})
	if err != nil {
		return Result{}, err
	}
	return s.Mutate(ctx, i, key, fingerprint, "notification.endpoint.changed", func(tx pgx.Tx) (any, int, error) {
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM cratectl.notification_endpoints WHERE name<>$1`, e.Name).Scan(&count); err != nil {
			return nil, 0, err
		}
		if count >= MaxNotificationEndpoints {
			return nil, 0, fmt.Errorf("%w: at most %d notification endpoints", ErrConflict, MaxNotificationEndpoints)
		}
		if err := tx.QueryRow(ctx, `INSERT INTO cratectl.notification_endpoints(tenant,name,config,revision,updated_by) VALUES($1,$2,$3,1,$4)
 ON CONFLICT(tenant,name) DO UPDATE SET config=excluded.config,revision=cratectl.notification_endpoints.revision+1,updated_by=excluded.updated_by,updated_at=clock_timestamp()
 RETURNING revision,updated_at`, i.Tenant, e.Name, raw, i.Actor).Scan(&e.Revision, &e.UpdatedAt); err != nil {
			return nil, 0, err
		}
		e.UpdatedBy = i.Actor
		return e, 200, nil
	})
}

// DeleteNotificationEndpoint removes an endpoint; deliveries already queued
// keep the configuration they were recorded with.
func (s *Store) DeleteNotificationEndpoint(ctx context.Context, i Identity, key, fingerprint, name string) (Result, error) {
	if i.Role != "admin" {
		return Result{}, ErrDenied
	}
	if !Name.MatchString(name) {
		return Result{}, ErrNotFound
	}
	return s.Mutate(ctx, i, key, fingerprint, "notification.endpoint.removed", func(tx pgx.Tx) (any, int, error) {
		tag, err := tx.Exec(ctx, `DELETE FROM cratectl.notification_endpoints WHERE name=$1`, name)
		if err != nil {
			return nil, 0, err
		}
		if tag.RowsAffected() == 0 {
			return nil, 0, ErrNotFound
		}
		return map[string]string{"name": name}, 200, nil
	})
}

// NotificationEndpoints lists a tenant's endpoints; administrators.
func (s *Store) NotificationEndpoints(ctx context.Context, i Identity) ([]NotificationEndpoint, error) {
	out := []NotificationEndpoint{}
	if i.Role != "admin" {
		return out, ErrDenied
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var err error
		out, err = notificationEndpointsInTx(ctx, tx, i.Tenant)
		return err
	})
	return out, err
}

// notificationEndpointsInTx names the tenant explicitly: the installation
// owner's transactions (emergency access) are not row-level scoped.
func notificationEndpointsInTx(ctx context.Context, tx pgx.Tx, tenant string) ([]NotificationEndpoint, error) {
	rows, err := tx.Query(ctx, `SELECT name,config,revision,updated_by,updated_at FROM cratectl.notification_endpoints WHERE tenant=$1 ORDER BY name LIMIT 64`, tenant)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (NotificationEndpoint, error) {
		var e NotificationEndpoint
		var raw []byte
		if err := row.Scan(&e.Name, &raw, &e.Revision, &e.UpdatedBy, &e.UpdatedAt); err != nil {
			return e, err
		}
		var config NotificationEndpoint
		if json.Unmarshal(raw, &config) != nil {
			return e, errors.New("invalid durable notification endpoint")
		}
		e.Upstream, e.Events = config.Upstream, config.Events
		return e, nil
	})
}

// NotificationDeliveries lists a tenant's most recent deliveries;
// administrators.
func (s *Store) NotificationDeliveries(ctx context.Context, i Identity) ([]NotificationDelivery, error) {
	out := []NotificationDelivery{}
	if i.Role != "admin" {
		return out, ErrDenied
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT sequence,payload->>'endpoint',payload->>'key',state,attempts,last_error,updated_at,finished_at FROM cratectl.jobs
 WHERE tenant=$1 AND kind=$2 ORDER BY sequence DESC,task LIMIT 200`, i.Tenant, NotificationKind)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (NotificationDelivery, error) {
			var d NotificationDelivery
			err := row.Scan(&d.Sequence, &d.Endpoint, &d.Key, &d.State, &d.Attempts, &d.LastError, &d.UpdatedAt, &d.FinishedAt)
			return d, err
		})
		return err
	})
	return out, err
}

// enqueueNotifications records, in the transaction that appended the
// tenant's latest journal event, one delivery job for each endpoint that
// receives kind: the outbox. A tenant whose events queue cannot take them
// fails the transaction, so nothing it should be told about happens
// silently. Every query names the tenant: the installation owner's
// transactions are not row-level scoped.
func enqueueNotifications(ctx context.Context, tx pgx.Tx, tenant, kind string, data any) error {
	if !slices.Contains(NotificationEvents, kind) {
		return nil
	}
	endpoints, err := notificationEndpointsInTx(ctx, tx, tenant)
	if err != nil {
		return err
	}
	var targets []NotificationEndpoint
	for _, e := range endpoints {
		if slices.Contains(e.Events, kind) {
			targets = append(targets, e)
		}
	}
	if len(targets) == 0 {
		return nil
	}
	var sequence int64
	var recorded time.Time
	if err := tx.QueryRow(ctx, `SELECT sequence,(payload::jsonb->>'time')::timestamptz FROM cratectl.events WHERE tenant=$1 ORDER BY sequence DESC LIMIT 1`, tenant).Scan(&sequence, &recorded); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO cratectl.queue_policies(tenant,queue) VALUES($1,'events') ON CONFLICT DO NOTHING`, tenant); err != nil {
		return err
	}
	var capacity, queued int64
	if err := tx.QueryRow(ctx, `SELECT capacity,(SELECT count(*) FROM cratectl.jobs WHERE tenant=$1 AND queue='events' AND state NOT IN ('succeeded','failed','cancelled'))
 FROM cratectl.queue_policies WHERE tenant=$1 AND queue='events'`, tenant).Scan(&capacity, &queued); err != nil {
		return err
	}
	if int64(len(targets)) > capacity-queued {
		return fmt.Errorf("%w: the events queue cannot take this event's notifications", ErrQueueFull)
	}
	for _, e := range targets {
		key := tenant + ":" + strconv.FormatInt(sequence, 10) + ":" + e.Name
		body, err := json.Marshal(map[string]any{"id": key, "tenant": tenant, "event": kind, "sequence": sequence, "time": recorded.UTC(), "data": data})
		if err != nil {
			return err
		}
		payload, err := json.Marshal(NotificationPayload{Endpoint: e.Name, Upstream: e.Upstream, Key: key, Body: body})
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.jobs(tenant,sequence,task,queue,kind,payload) VALUES($1,$2,$3,'events',$4,$5)`,
			tenant, sequence, "notify:"+e.Name, NotificationKind, payload); err != nil {
			return err
		}
	}
	return nil
}

// FinishNotification records a delivery attempt: delivered, retry under the
// events queue's policy, or failed for good (the receiver refused it).
func (s *Store) FinishNotification(ctx context.Context, i WorkerIdentity, j Job, outcome, code string) (string, error) {
	if j.Kind != NotificationKind || j.Queue != "events" || (outcome != "succeeded" && outcome != "retry" && outcome != "failed") || len(code) > 64 {
		return "", ErrConflict
	}
	return s.finishJob(ctx, i, j, func(pgx.Tx) (string, string, error) {
		return outcome, code, nil
	})
}
