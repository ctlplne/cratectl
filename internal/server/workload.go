// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// serveWorkloadExchange answers POST /oidc/exchange/{tenant}/{policy}, the
// one unauthenticated management route: a workload presents its identity
// token as {"token": ...} and receives a short-lived credential.
func (s *Server) serveWorkloadExchange(w http.ResponseWriter, r *http.Request, rest string) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		fail(w, 405, "method_not_allowed", "Exchange a workload token with POST.")
		return
	}
	tenant, policy, ok := strings.Cut(rest, "/")
	var body struct {
		Token string `json:"token"`
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<10))
	if !ok || err != nil || !decodeManagement(data, &body) {
		fail(w, 400, "invalid_exchange", "Send {\"token\": \"<workload identity JWT>\"} to /oidc/exchange/{tenant}/{policy}.")
		return
	}
	credential, err := s.DB.ExchangeWorkloadToken(r.Context(), tenant, policy, body.Token, time.Now())
	if err != nil {
		fail(w, 401, "workload_identity_refused", "The token does not satisfy an enabled trust policy: check issuer, audience, expiry, required claims and signing key.")
		return
	}
	writeJSON(w, 201, credential)
}

// workloadPolicies serves GET /api/v1/workload-identities and PUT
// /api/v1/workload-identities/{name}; administrators only.
func (s *Server) workloadPolicies(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	if p != "workload-identities" && !strings.HasPrefix(p, "workload-identities/") {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	name, named := strings.CutPrefix(p, "workload-identities/")
	switch {
	case !named && r.Method == http.MethodGet:
		policies, err := s.DB.WorkloadPolicies(r.Context(), i)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"items": policies})
	case named && r.Method == http.MethodPut:
		var policy store.WorkloadPolicy
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 96<<10))
		if err != nil || json.Unmarshal(data, &policy) != nil || policy.Name != "" && policy.Name != name {
			fail(w, 400, "invalid_workload_policy", "Send issuer, audience, public_keys (PEM), claims, actor, role, max_ttl_seconds and enabled.")
			return true
		}
		policy.Name = name
		stored, err := s.DB.SetWorkloadPolicy(r.Context(), i, policy)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, stored)
	default:
		fail(w, 405, "method_not_allowed", "List with GET; replace one policy with PUT.")
	}
	return true
}
