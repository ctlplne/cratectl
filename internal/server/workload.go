// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Discovered issuer keys are reused for a few minutes. A token that does not
// verify under them fetches them again, at most every 30 seconds per issuer,
// so the issuer's key rotation takes effect without letting refused tokens
// drive requests to it.
const workloadKeysFresh = 5 * time.Minute

var workloadKeysRefresh = 30 * time.Second

type workloadKeyCache struct {
	mu      sync.Mutex
	entries map[string]workloadKeyEntry
}

type workloadKeyEntry struct {
	keys    []string
	fetched time.Time
}

// workloadDiscoveryNetworks is where key discovery may connect. A policy
// that names networks reaches them, within the server's private networks.
// A policy that names none reaches public addresses only, as a public
// issuer such as GitHub Actions needs; a private issuer must be named.
func (s *Server) workloadDiscoveryNetworks(p store.WorkloadPolicy) (networks, private []string) {
	if len(p.Networks) == 0 {
		return []string{"0.0.0.0/0", "::/0"}, nil
	}
	return p.Networks, s.PrivateUpstreamNetworks
}

// discoverWorkloadKeys reads a discovering policy's keys from its issuer's
// OpenID discovery document and JSON Web Key Set, confined to the issuer's
// origin and the policy's networks.
func (s *Server) discoverWorkloadKeys(ctx context.Context, p store.WorkloadPolicy, fresh bool) ([]string, error) {
	cacheKey := p.Issuer + "\x00" + strings.Join(p.Networks, ",")
	c := &s.workloadKeys
	c.mu.Lock()
	entry, cached := c.entries[cacheKey]
	c.mu.Unlock()
	if age := time.Since(entry.fetched); cached && (age < workloadKeysRefresh || !fresh && age < workloadKeysFresh) {
		return entry.keys, nil
	}
	networks, private := s.workloadDiscoveryNetworks(p)
	e, err := upstream.New(upstream.Config{URL: strings.TrimRight(p.Issuer, "/") + "/", Networks: networks}, "", private...)
	if err != nil {
		return nil, err
	}
	defer e.Close()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	read := func(raw string) ([]byte, error) {
		response, err := e.GetURL(ctx, raw, http.Header{"Accept": {"application/json"}})
		if err != nil {
			return nil, err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20+1))
		if err != nil || response.StatusCode != http.StatusOK || len(body) > 1<<20 {
			return nil, errors.New("unusable issuer response")
		}
		return body, nil
	}
	raw, err := read(strings.TrimRight(p.Issuer, "/") + "/.well-known/openid-configuration")
	if err != nil {
		return nil, err
	}
	var discovery struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if json.Unmarshal(raw, &discovery) != nil || discovery.Issuer != p.Issuer || !e.AllowsURL(discovery.JWKSURI) {
		return nil, errors.New("unusable issuer discovery document")
	}
	if raw, err = read(discovery.JWKSURI); err != nil {
		return nil, err
	}
	keys, err := crypt.JWKSPublicKeys(raw)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.entries == nil || len(c.entries) >= 256 {
		c.entries = map[string]workloadKeyEntry{}
	}
	c.entries[cacheKey] = workloadKeyEntry{keys: keys, fetched: time.Now()}
	c.mu.Unlock()
	return keys, nil
}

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
	credential, err := s.DB.ExchangeWorkloadToken(r.Context(), tenant, policy, body.Token, time.Now(), s.discoverWorkloadKeys)
	if errors.Is(err, store.ErrUnauthenticated) {
		fail(w, 401, "workload_identity_refused", "The token does not satisfy an enabled trust policy: check issuer, audience, expiry, required claims and signing key.")
		return
	}
	if err != nil {
		// A store failure is not a refusal; it names nothing about policies.
		respondErr(w, err)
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
			fail(w, 400, "invalid_workload_policy", "Send issuer, audience, public_keys (PEM) or discover_keys with optional networks, claims, actor, role, max_ttl_seconds and enabled.")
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
