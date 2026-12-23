//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// Sessions from every sign-in method against a real cratectld process. A
// disabled provider and a removed passkey stop new sessions and leave open
// ones, also over a restart. Ending them takes effect on the next request,
// holds after a restart, and touches neither service credentials, another
// account, another method nor another tenant.
func TestSignInSessionsEndAcrossTrustChangesAndDaemonRestart(t *testing.T) {
	const tenant = "session-process"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-sessions")
	db, err := store.Open(t.Context(), f.database.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	status := func(token string) int {
		t.Helper()
		request, err := http.NewRequestWithContext(t.Context(), "GET", f.url()+"/api/v1/session", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := f.client(10 * time.Second).Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		return response.StatusCode
	}
	keys := 0
	call := func(want int, method, path string, payload any) map[string]any {
		t.Helper()
		keys++
		code, raw := f.request(method, path, "session-change-"+time.Now().Format("150405.000000")+string(rune('a'+keys%26)), payload)
		if code != want {
			t.Fatal(method, path, code, string(raw))
		}
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return out
	}
	mappings := map[string]string{"team": "writer"}
	oidc := map[string]any{"issuer": "https://idp.example.test", "client_id": "cratectl", "client_secret_ref": "idp", "scopes": []string{"openid"}, "actor_claim": "sub", "groups_claim": "groups",
		"role_mappings": mappings, "max_session_seconds": 3600, "enabled": true}
	saml := map[string]any{"idp_metadata_url": "https://idp.example.test/metadata", "groups_attribute": "groups", "role_mappings": mappings, "max_session_seconds": 3600, "enabled": true}
	provider := func(path string, settings map[string]any, enabled bool) int64 {
		t.Helper()
		settings["enabled"] = enabled
		revision, _ := call(0, "PUT", path, settings)["revision"].(float64)
		return int64(revision)
	}
	oidcRevision, samlRevision := provider("/api/v1/oidc", oidc, true), provider("/api/v1/saml", saml, true)
	provision := func(actor, role string) (string, store.Identity) {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(t.Context(), f.database.OwnerDSN, tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		identity, err := db.Authenticate(t.Context(), token)
		if err != nil {
			t.Fatal(err)
		}
		return token, identity
	}
	service, pat := provision("pat", "writer")
	passkey := base64.RawURLEncoding.EncodeToString([]byte("passkey-credential-0001"))
	if _, err := db.RegisterPasskey(t.Context(), pat, store.Passkey{ID: passkey, Label: "laptop", Algorithm: -7, MaxSessionSeconds: 3600}, []byte("public key"), 0); err != nil {
		t.Fatal("register a passkey", err)
	}
	type session struct {
		source, actor string
		open          func() (string, error)
	}
	federated := func(issued store.OIDCSession, err error) (string, error) { return issued.Token, err }
	sessions := []session{
		{"oidc", "pat", func() (string, error) {
			return federated(db.IssueOIDCSession(t.Context(), tenant, oidcRevision, "pat", "writer", "subject-pat"))
		}},
		{"oidc", "kim", func() (string, error) {
			return federated(db.IssueOIDCSession(t.Context(), tenant, oidcRevision, "kim", "writer", "subject-kim"))
		}},
		{"saml", "pat", func() (string, error) {
			return federated(db.IssueSAMLSession(t.Context(), tenant, samlRevision, "pat", "writer", "name-pat"))
		}},
		{"passkey", "pat", func() (string, error) {
			issued, err := db.IssuePasskeySession(t.Context(), tenant, passkey, 0)
			return issued.Token, err
		}},
	}
	tokens := make([]string, len(sessions))
	for n, s := range sessions {
		if tokens[n], err = s.open(); err != nil || status(tokens[n]) != 200 {
			t.Fatal("open a session", s.source, s.actor, err)
		}
	}
	expect := func(why string, open ...bool) {
		t.Helper()
		for n, token := range tokens {
			want := 401
			if open[n] {
				want = 200
			}
			if got := status(token); got != want {
				t.Fatal(why, sessions[n].source, sessions[n].actor, got, want)
			}
		}
		if status(service) != 200 {
			t.Fatal(why, "a service credential was ended")
		}
	}
	restart := func(label string) {
		t.Helper()
		_ = serve.Process.Kill()
		_ = serve.Wait()
		serve = f.serve(label)
	}

	provider("/api/v1/oidc", oidc, false)
	provider("/api/v1/saml", saml, false)
	call(0, "DELETE", "/api/v1/passkeys/"+passkey, nil)
	for _, s := range sessions {
		if token, err := s.open(); err == nil {
			t.Fatal("a session opened without its trust", s.source, status(token))
		}
	}
	expect("after the trust was withdrawn", true, true, true, true)
	restart("cratectld-sessions-withdrawn")
	expect("after a restart", true, true, true, true)

	const path = "/api/v1/credentials/sessions/revoke"
	end := func(why string, selection map[string]string, revoked float64) {
		t.Helper()
		if got := call(0, "POST", path, selection); got["revoked"] != revoked || got["kept"] != 0.0 || got["more"] != false {
			t.Fatal(why, got)
		}
	}
	end("a passkey session", map[string]string{"source": "passkey"}, 1)
	expect("one method", true, true, true, false)
	end("an account's sessions of one method", map[string]string{"source": "oidc", "actor": "pat"}, 1)
	expect("one account and method", false, true, true, false)
	end("nobody", map[string]string{"actor": "nobody"}, 0)
	call(1, "POST", path, map[string]string{"source": "directory"})
	call(1, "POST", path, map[string]string{"actor": "Not Valid"})
	end("all that remain", map[string]string{}, 2)
	expect("every session", false, false, false, false)
	end("again", map[string]string{}, 0)
	restart("cratectld-sessions-ended")
	expect("after another restart", false, false, false, false)
}

// Another tenant's sessions are out of reach, only an administrator may end
// sessions, and one who signed in keeps the session the call was made with.
func TestSignInSessionsEndWithinTheCallersAuthority(t *testing.T) {
	p, done := newReplicationPair(t, "session-other")
	defer done()
	settings := store.OIDCSettings{Issuer: "https://idp.example.test", ClientID: "cratectl", ClientSecretRef: "idp", ActorClaim: "sub", GroupsClaim: "groups", RoleMappings: map[string]string{"ops": "admin", "team": "reader"}, MaxSessionSeconds: 3600, Enabled: true}
	open := func(i store.Identity, actor, role string) string {
		t.Helper()
		current, err := p.s.DB.SetOIDC(t.Context(), i, settings)
		if err != nil {
			t.Fatal(err)
		}
		issued, err := p.s.DB.IssueOIDCSession(t.Context(), i.Tenant, current.Revision, actor, role, actor)
		if err != nil {
			t.Fatal(err)
		}
		return issued.Token
	}
	admin, reader, neighbor := open(p.source, "ops-lead", "admin"), open(p.source, "viewer", "reader"), open(p.replica, "viewer", "reader")
	const path = "/api/v1/credentials/sessions/revoke"
	if w := mavenHTTP(t, p.s, reader, "POST", path, "{}", "Idempotency-Key", "reader-ends"); w.Code != 403 {
		t.Fatal("a reader ended sessions", w.Code)
	}
	w := mavenHTTP(t, p.s, admin, "POST", path, "{}", "Idempotency-Key", "admin-ends")
	var got struct{ Revoked, Kept int }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Revoked != 1 || got.Kept != 1 {
		t.Fatal("end sessions", w.Code, w.Body.String())
	}
	if replay := mavenHTTP(t, p.s, admin, "POST", path, "{}", "Idempotency-Key", "admin-ends"); replay.Code != 200 || replay.Body.String() != w.Body.String() {
		t.Fatal("replay", replay.Code, replay.Body.String())
	}
	for token, want := range map[string]int{admin: 200, reader: 401, neighbor: 200, p.sourceOwner: 200} {
		if w := mavenHTTP(t, p.s, token, "GET", "/api/v1/session", ""); w.Code != want {
			t.Fatal("session after the call", w.Code, want)
		}
	}
}

// One call ends at most 1,000 sessions and says when others remain, also when
// they lie beyond the first page of the credential list.
func TestSignInSessionsEndInBoundedCalls(t *testing.T) {
	p, done := newReplicationPair(t, "session-bound")
	defer done()
	owner, err := pgx.Connect(t.Context(), p.ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	// 600 service credentials with the same issuer but no session description,
	// and 1,001 sessions.
	if _, err := owner.Exec(t.Context(), `INSERT INTO cratectl_private.tokens(hash,tenant,actor,role,expires_at,created_by,description)
SELECT encode(sha256(('bound-'||n)::bytea),'hex'),$1,'member','reader',clock_timestamp()+interval '1 hour','oidc',CASE WHEN n<=1001 THEN 'oidc subject' ELSE 'build robot' END FROM generate_series(1,1601) n`, p.source.Tenant); err != nil {
		t.Fatal(err)
	}
	for n, want := range []struct {
		revoked int
		more    bool
	}{{1000, true}, {1, false}, {0, false}} {
		w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/credentials/sessions/revoke", `{"source":"oidc"}`, "Idempotency-Key", fmt.Sprintf("bounded-call-%d", n))
		var got struct {
			Revoked, Kept int
			More          bool
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Revoked != want.revoked || got.Kept != 0 || got.More != want.more {
			t.Fatal("call", n, w.Code, w.Body.String())
		}
	}
	var kept int
	if err := owner.QueryRow(t.Context(), `SELECT count(*) FROM cratectl_private.tokens WHERE tenant=$1 AND description='build robot' AND NOT revoked`, p.source.Tenant).Scan(&kept); err != nil || kept != 600 {
		t.Fatal("service credentials", kept, err)
	}
}
