// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// NotificationKind is the job that delivers one journal event to one of a
// tenant's notification endpoints (ADR 0159).
const NotificationKind = "notification.deliver"

// MaxNotificationEndpoints bounds a tenant's endpoints.
const MaxNotificationEndpoints = 16

// maxNotificationEvents and maxNotificationRepositories bound what one endpoint
// selects, and maxNotificationData the part of an event that a delivery holds.
const (
	maxNotificationEvents       = 32
	maxNotificationRepositories = 64
	maxNotificationData         = 64 << 10
)

// notificationSelects reports whether an endpoint's selection receives a kind
// of event: the kind itself, a family such as release.*, or an ending such as
// *.published.
func notificationSelects(selection, kind string) bool {
	if family, ok := strings.CutSuffix(selection, "*"); ok {
		return strings.HasPrefix(kind, family)
	}
	if ending, ok := strings.CutPrefix(selection, "*"); ok {
		return strings.HasSuffix(kind, ending)
	}
	return selection == kind
}

// validNotificationSelection refuses a selection that no event can meet.
func validNotificationSelection(selection string) bool {
	if strings.HasSuffix(selection, "*") && !strings.HasSuffix(selection, ".*") || strings.HasPrefix(selection, "*") && !strings.HasPrefix(selection, "*.") || selection == "*.*" || strings.HasSuffix(selection, ".") {
		return false
	}
	return slices.ContainsFunc(EventKinds, func(kind string) bool {
		return notificationSelects(selection, kind) || strings.HasSuffix(kind, ".") && len(selection) > len(kind) && strings.HasPrefix(selection, kind) && !strings.Contains(selection[len(kind):], "*")
	})
}

// NotificationEndpoint is a tenant's webhook: an HTTPS URL reached through
// the upstream client (public networks unless the operator allows private
// ones), with an optional operator-held credential by reference, and the
// events it receives, of every repository or of the named ones.
type NotificationEndpoint struct {
	Name         string          `json:"name"`
	Upstream     upstream.Config `json:"upstream"`
	Events       []string        `json:"events"`
	Repositories []string        `json:"repositories,omitempty"`
	Revision     int64           `json:"revision,omitempty"`
	UpdatedBy    string          `json:"updated_by,omitempty"`
	UpdatedAt    time.Time       `json:"updated_at,omitzero"`
}

// Validate checks an endpoint as a tenant administrator configures it.
func (e NotificationEndpoint) Validate() error {
	if !Name.MatchString(e.Name) || len(e.Events) == 0 || len(e.Events) > maxNotificationEvents || len(e.Repositories) > maxNotificationRepositories || e.Upstream.AllowSignedQuery {
		return ErrConflict
	}
	seen := map[string]bool{}
	for _, event := range e.Events {
		if !validNotificationSelection(event) || seen[event] {
			return ErrConflict
		}
		seen[event] = true
	}
	for _, repository := range e.Repositories {
		if !Name.MatchString(repository) || seen["repository "+repository] {
			return ErrConflict
		}
		seen["repository "+repository] = true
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
	raw, err := json.Marshal(NotificationEndpoint{Upstream: e.Upstream, Events: e.Events, Repositories: e.Repositories})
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
		e.Upstream, e.Events, e.Repositories = config.Upstream, config.Events, config.Repositories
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

// eventRepository names the repository that an event is about, if it has one.
func eventRepository(kind string, data []byte) string {
	type about struct{ Repository, Name string }
	var one about
	if json.Unmarshal(data, &one) == nil {
		if one.Repository == "" && strings.HasPrefix(kind, "repository.") {
			return one.Name
		}
		return one.Repository
	}
	var many []about
	if json.Unmarshal(data, &many) == nil && len(many) > 0 {
		return many[0].Repository
	}
	return ""
}

// enqueueNotifications records, in the transaction that appends a journal
// event, one delivery job for each endpoint that receives it: the outbox. A
// tenant whose events queue cannot take them fails the transaction, so nothing
// it should be told about happens silently. Every query names the tenant: the
// installation owner's transactions are not row-level scoped.
func enqueueNotifications(ctx context.Context, tx pgx.Tx, i Identity, kind string, sequence int64, recorded time.Time, value any) error {
	if strings.HasPrefix(kind, "job.") || strings.HasPrefix(kind, "notification.") {
		return nil
	}
	tenant := i.Tenant
	endpoints, err := notificationEndpointsInTx(ctx, tx, tenant)
	if err != nil {
		return err
	}
	endpoints = slices.DeleteFunc(endpoints, func(e NotificationEndpoint) bool {
		return !slices.ContainsFunc(e.Events, func(selection string) bool { return notificationSelects(selection, kind) })
	})
	if len(endpoints) == 0 {
		return nil
	}
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	repository := eventRepository(kind, data)
	endpoints = slices.DeleteFunc(endpoints, func(e NotificationEndpoint) bool {
		return len(e.Repositories) > 0 && !slices.Contains(e.Repositories, repository)
	})
	if len(endpoints) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO cratectl.queue_policies(tenant,queue) VALUES($1,'events') ON CONFLICT DO NOTHING`, tenant); err != nil {
		return err
	}
	var capacity, queued int64
	if err := tx.QueryRow(ctx, `SELECT capacity,(SELECT count(*) FROM cratectl.jobs WHERE tenant=$1 AND queue='events' AND `+outstandingJob+`)
 FROM cratectl.queue_policies WHERE tenant=$1 AND queue='events'`, tenant).Scan(&capacity, &queued); err != nil {
		return err
	}
	if int64(len(endpoints)) > capacity-queued {
		return fmt.Errorf("%w: the events queue cannot take this event's notifications", ErrQueueFull)
	}
	for _, e := range endpoints {
		key := tenant + ":" + strconv.FormatInt(sequence, 10) + ":" + e.Name
		message := map[string]any{"id": key, "tenant": tenant, "actor": i.Actor, "event": kind, "sequence": sequence, "time": recorded.UTC(), "data": json.RawMessage(data)}
		if len(data) > maxNotificationData {
			delete(message, "data")
			message["data_omitted"] = true
		}
		body, err := json.Marshal(message)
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
