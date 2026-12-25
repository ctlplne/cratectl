// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// notificationManagement serves a tenant's notification endpoints and their
// deliveries (ADR 0159); administrators only:
//
//	GET    /api/v1/notifications/endpoints
//	PUT    /api/v1/notifications/endpoints/NAME  {upstream: {url, networks, credential_ref}, events}
//	DELETE /api/v1/notifications/endpoints/NAME
//	GET    /api/v1/notifications/deliveries
//	GET    /api/v1/notifications/events
func (s *Server) notificationManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	name, named := strings.CutPrefix(p, "notifications/endpoints/")
	if p != "notifications/endpoints" && p != "notifications/deliveries" && p != "notifications/events" && !named {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	switch {
	case !named:
		if r.Method != http.MethodGet {
			fail(w, 405, "method_not_allowed", "Read with GET; configure an endpoint with PUT /api/v1/notifications/endpoints/NAME.")
			return true
		}
		var items any
		var err error
		switch p {
		case "notifications/deliveries":
			items, err = s.DB.NotificationDeliveries(ctx, i)
		case "notifications/events":
			if items = store.EventKinds; i.Role != "admin" {
				err = store.ErrDenied
			}
		default:
			items, err = s.DB.NotificationEndpoints(ctx, i)
		}
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"items": items})
		return true
	}
	if r.Method != http.MethodPut && r.Method != http.MethodDelete {
		fail(w, 405, "method_not_allowed", "Configure an endpoint with PUT and remove it with DELETE.")
		return true
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		fail(w, 413, "request_limit", "Limit a notification endpoint to 16 KiB.")
		return true
	}
	key := r.Header.Get("Idempotency-Key")
	if !repairKey(key) {
		fail(w, 400, "idempotency_key_required", "Use an 8–128 character Idempotency-Key and repeat it only with identical request bytes.")
		return true
	}
	fingerprint := crypt.Digest(append([]byte(r.Method+"\n"+r.URL.Path+"\n"), data...))
	var result store.Result
	if r.Method == http.MethodDelete {
		result, err = s.DB.DeleteNotificationEndpoint(ctx, i, key, fingerprint, name)
	} else {
		var endpoint store.NotificationEndpoint
		if !decodeManagement(data, &endpoint) || (endpoint.Name != "" && endpoint.Name != name) {
			fail(w, 400, "invalid_notification_endpoint", "Send {upstream: {url, networks, credential_ref}, events: [artifact.quarantined, release.*, *.published], repositories: [apps]}. GET /api/v1/notifications/events lists the events.")
			return true
		}
		endpoint.Name = name
		result, err = s.DB.PutNotificationEndpoint(ctx, i, key, fingerprint, endpoint)
	}
	if err != nil {
		respondErr(w, err)
		return true
	}
	writeLifecycleResult(w, result)
	return true
}

// DeliverNotification sends one delivery job's recorded body to its
// endpoint through the upstream client, with the delivery key as the
// Idempotency-Key, and classifies the attempt for the job: succeeded, retry
// (transport failures, 408, 425, 429 and 5xx) or failed (other refusals).
func (s *Server) DeliverNotification(ctx context.Context, tenant string, payload json.RawMessage) (outcome, code string) {
	var n store.NotificationPayload
	if json.Unmarshal(payload, &n) != nil || !store.Name.MatchString(n.Endpoint) || n.Key == "" || len(n.Body) == 0 {
		return "failed", "invalid_target"
	}
	credential, err := s.credential(tenant, n.Upstream)
	if err != nil {
		return "retry", "notification_credential_unavailable"
	}
	endpoint, err := upstream.New(n.Upstream, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		return "failed", "notification_destination_invalid"
	}
	defer endpoint.Close()
	response, err := endpoint.PostExactJSON(ctx, n.Body, n.Key)
	if err != nil {
		return "retry", "notification_transport_failure"
	}
	defer response.Body.Close()
	io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	switch c := response.StatusCode; {
	case c >= 200 && c < 300:
		return "succeeded", ""
	case c == http.StatusRequestTimeout || c == http.StatusTooEarly || c == http.StatusTooManyRequests || c >= 500:
		return "retry", "notification_status_" + strconv.Itoa(c)
	default:
		return "failed", "notification_refused_" + strconv.Itoa(c)
	}
}
