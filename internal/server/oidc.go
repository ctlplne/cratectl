// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// OpenID Connect sign-in (ADR 0139): /auth/oidc/TENANT/login starts an
// authorization-code flow with PKCE, state and nonce held in a sealed
// cookie; /auth/oidc/TENANT/callback exchanges the code, verifies the ID
// token, maps its groups to a role and issues a short-lived cratectl
// credential handed to the console in the URL fragment.

const oidcCookie = "cratectl_oidc"

var (
	oidcSealerOnce sync.Once
	oidcSealer     *crypt.Sealer
	oidcSealerErr  error
)

// loginSealer seals sign-in ceremony state. With the shared pagination
// secret every replica derives the same key, so a ceremony may finish on
// another node; without it a per-process key confines it to this node.
func (s *Server) loginSealer() (*crypt.Sealer, error) {
	if sealer := s.PaginationKey.SignInSealer(); sealer != nil {
		return sealer, nil
	}
	oidcSealerOnce.Do(func() { oidcSealer, oidcSealerErr = crypt.NewSealer() })
	return oidcSealer, oidcSealerErr
}

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

type oidcState struct {
	State, Nonce, Verifier, Tenant string
	Revision                       int64
	Expires                        int64
}

func signInPage(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.WriteHeader(status)
	io.WriteString(w, "<!doctype html><title>cratectl sign-in</title><p>"+html.EscapeString(message)+"</p>")
}

// oidcEndpoint confines every provider request to the issuer's origin and
// path prefix and its configured networks.
func (s *Server) oidcEndpoint(o store.OIDCSettings) (*upstream.Endpoint, error) {
	return upstream.New(upstream.Config{URL: strings.TrimRight(o.Issuer, "/") + "/", Networks: o.Networks}, "", s.PrivateUpstreamNetworks...)
}

func (s *Server) oidcDiscover(ctx context.Context, e *upstream.Endpoint, o store.OIDCSettings) (oidcDiscovery, error) {
	var d oidcDiscovery
	response, err := e.GetURL(ctx, strings.TrimRight(o.Issuer, "/")+"/.well-known/openid-configuration", http.Header{"Accept": {"application/json"}})
	if err != nil {
		return d, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&d) != nil || d.Issuer != o.Issuer ||
		!e.AllowsURL(d.AuthorizationEndpoint) || !e.AllowsURL(d.TokenEndpoint) || !e.AllowsURL(d.JWKSURI) {
		return d, errors.New("unusable provider discovery document")
	}
	return d, nil
}

func (s *Server) serveOIDC(w http.ResponseWriter, r *http.Request, rest string) {
	tenant, action, _ := strings.Cut(rest, "/")
	if r.Method != http.MethodGet || (action != "login" && action != "callback") {
		signInPage(w, 404, "No such sign-in endpoint.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	o, err := s.DB.OIDC(ctx, tenant)
	if err != nil {
		signInPage(w, 404, "Single sign-on is not enabled for this tenant.")
		return
	}
	e, err := s.oidcEndpoint(o)
	if err != nil {
		signInPage(w, 502, "The identity provider is not reachable under this configuration.")
		return
	}
	defer e.Close()
	discovery, err := s.oidcDiscover(ctx, e, o)
	if err != nil {
		signInPage(w, 502, "The identity provider's discovery document is unusable.")
		return
	}
	sealer, err := s.loginSealer()
	if err != nil {
		signInPage(w, 500, "Sign-in is unavailable.")
		return
	}
	redirect := s.url("/auth/oidc/" + tenant + "/callback")
	if action == "login" {
		st := oidcState{Tenant: tenant, Revision: o.Revision, Expires: time.Now().Add(10 * time.Minute).Unix()}
		for _, v := range []*string{&st.State, &st.Nonce, &st.Verifier} {
			if *v, err = crypt.Token(); err != nil {
				signInPage(w, 500, "Sign-in is unavailable.")
				return
			}
		}
		raw, _ := json.Marshal(st)
		sealed, err := sealer.Seal("oidc-login", raw)
		if err != nil {
			signInPage(w, 500, "Sign-in is unavailable.")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: sealed, Path: "/auth/oidc/" + tenant + "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode, MaxAge: 600})
		scopes := append([]string{"openid"}, o.Scopes...)
		q := url.Values{"response_type": {"code"}, "client_id": {o.ClientID}, "redirect_uri": {redirect}, "scope": {strings.Join(scopes, " ")},
			"state": {st.State}, "nonce": {st.Nonce}, "code_challenge": {crypt.PKCEChallenge(st.Verifier)}, "code_challenge_method": {"S256"}}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, discovery.AuthorizationEndpoint+"?"+q.Encode(), http.StatusFound)
		return
	}
	cookie, err := r.Cookie(oidcCookie)
	var st oidcState
	if err != nil {
		signInPage(w, 400, "The sign-in session is missing or expired. Start again.")
		return
	}
	raw, err := sealer.Open("oidc-login", cookie.Value)
	if err != nil || json.Unmarshal(raw, &st) != nil || st.Tenant != tenant || time.Now().Unix() > st.Expires || r.URL.Query().Get("state") != st.State || st.Revision != o.Revision {
		signInPage(w, 400, "The sign-in session is invalid or expired. Start again.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: "", Path: "/auth/oidc/" + tenant + "/", MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode})
	code := r.URL.Query().Get("code")
	if code == "" || len(code) > 4096 {
		signInPage(w, 400, "The identity provider returned no authorization code.")
		return
	}
	secret, err := s.credential(tenant, upstream.Config{URL: o.Issuer, CredentialRef: o.ClientSecretRef})
	if err != nil {
		signInPage(w, 500, "The client secret for this identity provider is not configured.")
		return
	}
	response, err := e.PostFormBasic(ctx, discovery.TokenEndpoint, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect}, "code_verifier": {st.Verifier}}, o.ClientID, secret)
	if err != nil {
		signInPage(w, 502, "The identity provider's token endpoint is not reachable.")
		return
	}
	var tokens struct {
		IDToken string `json:"id_token"`
	}
	err = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&tokens)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || err != nil || tokens.IDToken == "" {
		signInPage(w, 401, "The identity provider refused the authorization code.")
		return
	}
	actor, role, subject, err := s.oidcClaims(ctx, e, discovery, o, tokens.IDToken, st.Nonce)
	if err != nil {
		signInPage(w, 403, err.Error())
		return
	}
	session, err := s.DB.IssueOIDCSession(ctx, tenant, o.Revision, actor, role, subject)
	if err != nil {
		signInPage(w, 403, "This account may not sign in with that role.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, s.url("/console/#"+url.Values{"oidc_token": {session.Token}, "tenant": {tenant}}.Encode()), http.StatusSeeOther)
}

// oidcClaims verifies an ID token against the provider's keys and returns
// the actor, mapped role and subject.
func (s *Server) oidcClaims(ctx context.Context, e *upstream.Endpoint, d oidcDiscovery, o store.OIDCSettings, token, nonce string) (string, string, string, error) {
	response, err := e.GetURL(ctx, d.JWKSURI, http.Header{"Accept": {"application/json"}})
	if err != nil {
		return "", "", "", errors.New("the identity provider's keys are not reachable")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	response.Body.Close()
	keys, kerr := crypt.JWKSPublicKeys(raw)
	if err != nil || kerr != nil {
		return "", "", "", errors.New("the identity provider's keys are unusable")
	}
	claimsJSON, err := crypt.VerifyJWT(token, keys)
	if err != nil {
		return "", "", "", errors.New("the ID token signature does not verify")
	}
	var claims map[string]any
	if json.Unmarshal(claimsJSON, &claims) != nil {
		return "", "", "", errors.New("the ID token is unreadable")
	}
	now := float64(time.Now().Unix())
	exp, _ := claims["exp"].(float64)
	iat, _ := claims["iat"].(float64)
	audience := false
	switch aud := claims["aud"].(type) {
	case string:
		audience = aud == o.ClientID
	case []any:
		for _, a := range aud {
			audience = audience || a == o.ClientID
		}
	}
	if claims["iss"] != o.Issuer || !audience || exp <= now || iat > now+60 || claims["nonce"] != nonce {
		return "", "", "", errors.New("the ID token is not for this sign-in")
	}
	if o.RequireMFA {
		methods := map[string]bool{}
		list, _ := claims["amr"].([]any)
		for _, m := range list {
			if name, ok := m.(string); ok && name != "" {
				methods[name] = true
			}
		}
		if !methods["mfa"] && len(methods) < 2 {
			return "", "", "", errors.New("the identity provider did not report multi-factor authentication, which this tenant requires")
		}
	}
	subject, _ := claims["sub"].(string)
	actor, _ := claims[o.ActorClaim].(string)
	// An email address names its account by the local part.
	if local, _, ok := strings.Cut(actor, "@"); ok {
		actor = local
	}
	actor = strings.ToLower(actor)
	if !store.Name.MatchString(actor) || subject == "" {
		return "", "", "", errors.New("the account's " + o.ActorClaim + " is not a valid cratectl actor name")
	}
	ranks := map[string]int{"reader": 1, "writer": 2, "admin": 3}
	role := ""
	groups, _ := claims[o.GroupsClaim].([]any)
	for _, g := range groups {
		name, _ := g.(string)
		if mapped := o.RoleMappings[name]; ranks[mapped] > ranks[role] {
			role = mapped
		}
	}
	if role == "" {
		return "", "", "", errors.New("the account is in no group mapped to a cratectl role")
	}
	return actor, role, subject, nil
}

// oidcManagement serves GET and PUT /api/v1/oidc; administrators.
func (s *Server) oidcManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	if p != "oidc" {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		if i.Role != "admin" {
			respondErr(w, store.ErrDenied)
			return true
		}
		o, err := s.DB.OIDC(r.Context(), i.Tenant)
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, 200, map[string]any{"enabled": false})
			return true
		}
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, o)
	case http.MethodPut:
		raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		var o store.OIDCSettings
		if err != nil || !decodeManagement(raw, &o) {
			fail(w, 400, "invalid_oidc", "Send issuer, client_id, client_secret_ref, scopes, actor_claim, groups_claim, role_mappings, max_session_seconds and enabled.")
			return true
		}
		err = s.changed(w, r, func(ctx context.Context) error {
			_, err := s.DB.SetOIDC(ctx, i, o)
			return err
		})
		if errors.Is(err, store.ErrConflict) {
			fail(w, 400, "invalid_oidc", "Use an http(s) issuer, 300-43200 max_session_seconds, valid claim names and groups mapped to reader, writer or admin.")
			return true
		}
		if err != nil {
			respondErr(w, err)
		}
	default:
		fail(w, 405, "method_not_allowed", "Read the identity provider with GET; replace it with PUT.")
	}
	return true
}
