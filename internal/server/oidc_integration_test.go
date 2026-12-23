//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// dexBinary is stock Dex 2.46.1 built from its release source tarball
// (sha256 05e2e149b53f9876269362fefa9061b4b1abd3d5437f23247d79e44a77ac487d).
func dexBinary(t *testing.T) string {
	t.Helper()
	root, _ := filepath.Abs("../..")
	path := filepath.Join(root, ".cache/cratectl-dex-2.46.1/dex")
	if _, err := os.Stat(path); err != nil {
		t.Fatal("stock Dex 2.46.1 is required at", path, err)
	}
	return path
}

// Single sign-on through stock Dex (its mock connector signs in
// kilgore@kilgore.trout in group "authors"), followed by stock curl as a browser would: the
// callback issues a credential for the mapped role that the console
// receives in the URL fragment; an unmapped group, a tampered state, a
// deactivated SCIM account and a disabled provider are refused.
func TestOIDCSignInWithStockDex(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "oidc-other", true)
	defer done()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	issuer := "http://" + address + "/dex"
	secret := "cratectl-dex-client-secret-0123456789"
	tenant := p.source.Tenant
	callback := p.base + "/auth/oidc/" + tenant + "/callback"
	config := filepath.Join(t.TempDir(), "dex.yaml")
	os.WriteFile(config, []byte(`issuer: `+issuer+`
storage:
  type: memory
web:
  http: `+address+`
oauth2:
  skipApprovalScreen: true
staticClients:
- id: cratectl
  secret: `+secret+`
  name: cratectl
  redirectURIs: ['`+callback+`']
connectors:
- type: mockCallback
  id: mock
  name: Example
`), 0600)
	var dexLog bytes.Buffer
	dex := exec.Command(dexBinary(t), "serve", config)
	dex.Stdout, dex.Stderr = &dexLog, &dexLog
	if err := dex.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { dex.Process.Kill(); dex.Wait() }()
	for attempt := 0; attempt < 100; attempt++ {
		if c, err := net.Dial("tcp", address); err == nil {
			c.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	p.s.UpstreamCredentials[tenant+"/dex-client"] = UpstreamCredential{Value: secret, AllowedURL: issuer}
	requireMFA := false
	configure := func(mappings map[string]string, enabled bool) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"require_mfa": requireMFA, "issuer": issuer, "client_id": "cratectl", "client_secret_ref": "dex-client", "scopes": []string{"profile", "email", "groups"},
			"actor_claim": "email", "groups_claim": "groups", "role_mappings": mappings, "max_session_seconds": 900, "networks": []string{"127.0.0.1/32"}, "enabled": enabled})
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/oidc", string(body)); w.Code != 200 {
			t.Fatal("configure", w.Code, w.Body.String())
		}
	}
	var lastBody string
	signIn := func() (int, string) {
		t.Helper()
		jar := filepath.Join(t.TempDir(), "jar")
		body := filepath.Join(t.TempDir(), "body")
		headers := filepath.Join(t.TempDir(), "headers")
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--cacert", p.caFile, "--location", "--max-redirs", "10", "--cookie-jar", jar, "--cookie", jar,
			"--dump-header", headers, "--output", body, "--write-out", "%{http_code}", p.base+"/auth/oidc/"+tenant+"/login")
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err, dexLog.String())
		}
		raw, _ := os.ReadFile(headers)
		token := ""
		for _, line := range strings.Split(string(raw), "\n") {
			if location, ok := strings.CutPrefix(strings.TrimSpace(line), "location: "); ok {
				if _, fragment, found := strings.Cut(location, "#"); found {
					values, _ := url.ParseQuery(fragment)
					token = values.Get("oidc_token")
				}
			}
			if location, ok := strings.CutPrefix(strings.TrimSpace(line), "Location: "); ok {
				if _, fragment, found := strings.Cut(location, "#"); found {
					values, _ := url.ParseQuery(fragment)
					token = values.Get("oidc_token")
				}
			}
		}
		page, _ := os.ReadFile(body)
		lastBody = string(page)
		code := 0
		json.Unmarshal(out.Bytes(), &code)
		return code, token
	}
	configure(map[string]string{"authors": "writer", "admins": "admin"}, true)
	code, token := signIn()
	if token == "" {
		t.Fatal("no credential was handed to the console", code, lastBody)
	}
	w := mavenHTTP(t, p.s, token, "GET", "/api/v1/session", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"actor":"kilgore"`) || !strings.Contains(w.Body.String(), `"role":"writer"`) {
		t.Fatal("signed-in session", w.Code, w.Body.String())
	}
	// A group the provider does not map yields no credential. A session that
	// Dex's user already has continues until an administrator ends it.
	configure(map[string]string{"admins": "admin"}, true)
	if code, token := signIn(); token != "" || code != 403 {
		t.Fatal("an unmapped group signed in", code)
	}
	if w := mavenHTTP(t, p.s, token, "GET", "/api/v1/session", ""); w.Code != 200 {
		t.Fatal("an open session ended with its mapping", w.Code)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/credentials/sessions/revoke", `{"source":"oidc","actor":"kilgore"}`, "Idempotency-Key", "end-kilgore"); w.Code != 200 || !strings.Contains(w.Body.String(), `"revoked":1`) {
		t.Fatal("end the session", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, token, "GET", "/api/v1/session", ""); w.Code != 401 {
		t.Fatal("an ended session still answers", w.Code)
	}
	// A tenant requiring multi-factor authentication refuses an ID token
	// whose amr claim reports none (Dex's mock connector sends no amr).
	requireMFA = true
	configure(map[string]string{"authors": "writer"}, true)
	if code, token := signIn(); token != "" || code != 403 || !strings.Contains(lastBody, "multi-factor") {
		t.Fatal("sign-in without MFA was accepted", code, lastBody)
	}
	requireMFA = false
	configure(map[string]string{"authors": "writer"}, true)
	// A callback whose state does not match the sealed cookie is refused.
	if w := mavenHTTP(t, p.s, "", "GET", "/auth/oidc/"+tenant+"/callback?code=x&state=forged", ""); w.Code != 400 {
		t.Fatal("a forged callback was accepted", w.Code)
	}
	// A deactivated SCIM account cannot sign in.
	user := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/scim/v2/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"kilgore","active":false}`)
	if user.Code != 201 {
		t.Fatal("provision", user.Code, user.Body.String())
	}
	if code, token := signIn(); token != "" || code != 403 {
		t.Fatal("a deactivated account signed in", code)
	}
	// A disabled provider offers no sign-in.
	configure(map[string]string{"authors": "writer"}, false)
	if w := mavenHTTP(t, p.s, "", "GET", "/auth/oidc/"+tenant+"/login", ""); w.Code != 404 {
		t.Fatal("a disabled provider started sign-in", w.Code)
	}
}
