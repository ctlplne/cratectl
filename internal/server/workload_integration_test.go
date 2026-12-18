//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// A CI system's identity tokens are signed outside cratectl with stock
// OpenSSL (RS256 and EdDSA). Stock curl exchanges a token that satisfies the
// tenant's trust policy for a short-lived writer credential, which publishes
// an artifact and records a build attributed to the policy's actor, with the
// workload subject journaled and the token never stored. Wrong claims,
// audience, issuer, expiry, keys, "none", another tenant and a disabled policy
// are refused, and only administrators manage policies.
func TestWorkloadIdentityExchangeWithOpenSSLAndCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "workload-other")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "ci-out", Format: "generic", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "workload-reader")
	private := t.TempDir()
	run := func(stdin []byte, program string, args ...string) []byte {
		t.Helper()
		var out, errs bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin"}, bytes.NewReader(stdin), &out, &errs
		if err := cmd.Run(); err != nil {
			t.Fatal(program, args, err, errs.String())
		}
		return out.Bytes()
	}
	path := func(name string) string { return filepath.Join(private, name) }
	run(nil, openssl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", path("ci-rsa.pem"))
	run(nil, openssl, "pkey", "-in", path("ci-rsa.pem"), "-pubout", "-out", path("ci-rsa.pub"))
	run(nil, openssl, "genpkey", "-algorithm", "ED25519", "-out", path("ci-ed.pem"))
	run(nil, openssl, "pkey", "-in", path("ci-ed.pem"), "-pubout", "-out", path("ci-ed.pub"))
	run(nil, openssl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", path("rogue.pem"))
	enc := base64.RawURLEncoding
	sign := func(alg, key string, claims map[string]any) string {
		t.Helper()
		header, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": "ci-1"})
		payload, _ := json.Marshal(claims)
		input := enc.EncodeToString(header) + "." + enc.EncodeToString(payload)
		var signature []byte
		switch alg {
		case "RS256":
			signature = run([]byte(input), openssl, "dgst", "-sha256", "-sign", path(key))
		case "EdDSA":
			if err := os.WriteFile(path("input"), []byte(input), 0600); err != nil {
				t.Fatal(err)
			}
			signature = run(nil, openssl, "pkeyutl", "-sign", "-rawin", "-inkey", path(key), "-in", path("input"))
		case "none":
		}
		return input + "." + enc.EncodeToString(signature)
	}
	now := time.Now().Unix()
	claims := func(changes map[string]any) map[string]any {
		c := map[string]any{"iss": "https://token.actions.example.test", "aud": "cratectl", "sub": "repo:acme/app:ref:refs/heads/main",
			"repository": "acme/app", "ref": "refs/heads/main", "run_id": "8812", "iat": now, "nbf": now - 5, "exp": now + 300, "jti": "j-1"}
		for k, v := range changes {
			if v == nil {
				delete(c, k)
			} else {
				c[k] = v
			}
		}
		return c
	}
	calls := 0
	call := func(token, method, target, body string, upload ...string) (int, string) {
		t.Helper()
		calls++
		args := []string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--request", method}
		if token != "" {
			header := path("h" + strconv.Itoa(calls))
			if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: workload-"+strconv.Itoa(calls)+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--header", "@"+header)
		}
		if body != "" {
			file := path("b" + strconv.Itoa(calls))
			if err := os.WriteFile(file, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--header", "Content-Type: application/json", "--data-binary", "@"+file)
		}
		if len(upload) == 1 {
			file := path("u" + strconv.Itoa(calls))
			if err := os.WriteFile(file, []byte(upload[0]), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--upload-file", file)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, p.base+target)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		text := out.String()
		n := strings.LastIndexByte(text, '\n')
		code, _ := strconv.Atoi(text[n+1:])
		return code, text[:n]
	}
	pem := func(name string) string {
		raw, err := os.ReadFile(path(name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	policy := func(keys []string, enabled bool) string {
		body, _ := json.Marshal(map[string]any{"issuer": "https://token.actions.example.test", "audience": "cratectl", "public_keys": keys,
			"claims": map[string]string{"repository": "acme/app", "ref": "refs/heads/main"}, "actor": "ci-app", "role": "writer", "max_ttl_seconds": 600, "enabled": enabled})
		return string(body)
	}
	if code, _ := call(reader, "PUT", "/api/v1/workload-identities/acme-app", policy([]string{pem("ci-rsa.pub")}, true)); code != 403 {
		t.Fatal("a reader set a trust policy", code)
	}
	if code, _ := call(p.sourceOwner, "PUT", "/api/v1/workload-identities/acme-app", strings.Replace(policy([]string{pem("ci-rsa.pub")}, true), `"claims":{"ref":"refs/heads/main","repository":"acme/app"}`, `"claims":{}`, 1)); code < 400 {
		t.Fatal("a policy pinning no claims was accepted", code)
	}
	if code, out := call(p.sourceOwner, "PUT", "/api/v1/workload-identities/acme-app", policy([]string{pem("ci-rsa.pub"), pem("ci-ed.pub")}, true)); code != 200 || strings.Contains(out, "PRIVATE") {
		t.Fatal("set policy", code, out)
	}
	exchange := func(tenant, token string) (int, store.WorkloadCredential) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"token": token})
		code, out := call("", "POST", "/oidc/exchange/"+tenant+"/acme-app", string(body))
		var c store.WorkloadCredential
		if code == 201 && json.Unmarshal([]byte(out), &c) != nil {
			t.Fatal("exchange response", out)
		}
		return code, c
	}
	good := sign("RS256", "ci-rsa.pem", claims(nil))
	code, credential := exchange(p.source.Tenant, good)
	if code != 201 || credential.Actor != "ci-app" || credential.Role != "writer" || credential.Subject != "repo:acme/app:ref:refs/heads/main" || time.Until(credential.ExpiresAt) > 600*time.Second || time.Until(credential.ExpiresAt) < 500*time.Second {
		t.Fatal("exchange", code, credential)
	}
	if code, c := exchange(p.source.Tenant, sign("EdDSA", "ci-ed.pem", claims(nil))); code != 201 || c.Actor != "ci-app" {
		t.Fatal("EdDSA exchange", code)
	}
	// The workload credential publishes and records an attributed build.
	if code, _ := call(credential.Token, "PUT", "/r/ci-out/app/8812/app.tar", "", "ci built bytes\n"); code != 201 {
		t.Fatal("workload publish", code)
	}
	buildDoc := `{"name": "acme-app", "number": "8812", "modules": [{"id": "app", "artifacts": [{"name": "app.tar", "sha256": "` + crypt.Digest([]byte("ci built bytes\n")) + `"}]}]}`
	if code, out := call(credential.Token, "PUT", "/api/v1/builds", buildDoc); code != 201 || !strings.Contains(out, `"recorded_by":"ci-app"`) {
		t.Fatal("workload build", code, out)
	}
	// The build is attributed to the workload identity behind the credential;
	// one recorded with an ordinary credential is not.
	var build store.Build
	if code, out := call(reader, "GET", "/api/v1/builds?name=acme-app&number=8812", ""); code != 200 || json.Unmarshal([]byte(out), &build) != nil || build.Workload == nil ||
		build.Workload.Policy != "acme-app" || build.Workload.Issuer != "https://token.actions.example.test" || build.Workload.Subject != "repo:acme/app:ref:refs/heads/main" ||
		build.Workload.Claims["repository"] != "acme/app" || build.Workload.Claims["ref"] != "refs/heads/main" || build.Workload.CredentialID != credential.ID {
		t.Fatal("workload build attribution", code, out)
	}
	ownerDoc := strings.Replace(buildDoc, `"number": "8812"`, `"number": "8813"`, 1)
	if code, out := call(p.sourceOwner, "PUT", "/api/v1/builds", ownerDoc); code != 201 || strings.Contains(out, `"workload"`) {
		t.Fatal("an ordinary credential's build was attributed to a workload", code, out)
	}
	ctx := context.Background()
	head, err := p.s.DB.JournalCheckpoint(ctx, p.source)
	if err != nil {
		t.Fatal(err)
	}
	page, err := p.s.DB.JournalPage(ctx, p.source, store.JournalRange{Through: head.Sequence, ThroughHash: head.Hash, Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	journal, _ := json.Marshal(page)
	if !strings.Contains(string(journal), `identity.exchanged`) || !strings.Contains(string(journal), `repo:acme/app:ref:refs/heads/main`) || strings.Contains(string(journal), credential.Token) || strings.Contains(string(journal), good) {
		t.Fatal("exchange attribution journal", string(journal))
	}
	// Refusals.
	for name, token := range map[string]string{
		"wrong ref":      sign("RS256", "ci-rsa.pem", claims(map[string]any{"ref": "refs/heads/feature"})),
		"wrong audience": sign("RS256", "ci-rsa.pem", claims(map[string]any{"aud": "someone-else"})),
		"wrong issuer":   sign("RS256", "ci-rsa.pem", claims(map[string]any{"iss": "https://evil.example.test"})),
		"expired":        sign("RS256", "ci-rsa.pem", claims(map[string]any{"exp": now - 600})),
		"no expiry":      sign("RS256", "ci-rsa.pem", claims(map[string]any{"exp": nil})),
		"not yet":        sign("RS256", "ci-rsa.pem", claims(map[string]any{"nbf": now + 600})),
		"rogue key":      sign("RS256", "rogue.pem", claims(nil)),
		"none":           sign("none", "", claims(nil)),
		"garbage":        "not.a.jwt",
	} {
		if code, _ := exchange(p.source.Tenant, token); code != 401 {
			t.Fatal("refused exchange", name, code)
		}
	}
	if code, _ := exchange(p.replica.Tenant, good); code != 401 {
		t.Fatal("another tenant accepted the token", code)
	}
	if code, _ := call(p.sourceOwner, "PUT", "/api/v1/workload-identities/acme-app", policy([]string{pem("ci-rsa.pub")}, false)); code != 200 {
		t.Fatal("disable policy", code)
	}
	if code, _ := exchange(p.source.Tenant, good); code != 401 {
		t.Fatal("a disabled policy exchanged", code)
	}
	if code, out := call(p.sourceOwner, "GET", "/api/v1/workload-identities", ""); code != 200 || !strings.Contains(out, `"enabled":false`) {
		t.Fatal("list policies", code, out)
	}
}

// A trust policy can discover its issuer's keys: cratectl reads the
// issuer's OpenID discovery document and JSON Web Key Set over TLS, through
// the networks the policy names, and verifies tokens with them. After the
// issuer rotates its keys, a token signed with the new key exchanges and one
// signed with the retired key is refused. A discovery document that names
// another issuer, a key set outside the issuer's path, and a policy without
// the issuer's private network exchange nothing. A build recorded with the
// exchanged credential is attributed to the discovered workload identity.
func TestWorkloadIdentityExchangeWithDiscoveredIssuerKeys(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "workload-discovery-other", true)
	defer done()
	refresh := workloadKeysRefresh
	workloadKeysRefresh = 0
	defer func() { workloadKeysRefresh = refresh }()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "ci-out", Format: "generic", Mode: "hosted", Access: "tenant"})
	private := t.TempDir()
	path := func(name string) string { return filepath.Join(private, name) }
	run := func(stdin []byte, program string, args ...string) []byte {
		t.Helper()
		var out, errs bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin"}, bytes.NewReader(stdin), &out, &errs
		if err := cmd.Run(); err != nil {
			t.Fatal(program, args, err, errs.String())
		}
		return out.Bytes()
	}
	jwk := func(key, kid string) map[string]string {
		run(nil, openssl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", path(key))
		modulus := strings.TrimSpace(strings.TrimPrefix(string(run(nil, openssl, "rsa", "-in", path(key), "-noout", "-modulus")), "Modulus="))
		n, err := hex.DecodeString(modulus)
		if err != nil {
			t.Fatal("modulus", err)
		}
		return map[string]string{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": base64.RawURLEncoding.EncodeToString(n), "e": "AQAB"}
	}
	first, second := jwk("k1.pem", "k1"), jwk("k2.pem", "k2")
	var served atomic.Pointer[[]map[string]string]
	served.Store(&[]map[string]string{first})
	issuer := ""
	mux := http.NewServeMux()
	discovery := func(name, jwks string) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			json.NewEncoder(w).Encode(map[string]string{"issuer": name, "jwks_uri": jwks})
		}
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) { discovery(issuer, issuer+"/keys")(w, r) })
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": *served.Load()})
	})
	mux.HandleFunc("/forged/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		discovery("https://elsewhere.example.test", issuer+"/keys")(w, r)
	})
	mux.HandleFunc("/outside/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) { discovery(issuer+"/outside", issuer+"/keys")(w, r) })
	origin := httptest.NewTLSServer(mux)
	defer origin.Close()
	issuer = origin.URL
	enc := base64.RawURLEncoding
	now := time.Now().Unix()
	sign := func(key, kid, iss string) string {
		t.Helper()
		header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
		payload, _ := json.Marshal(map[string]any{"iss": iss, "aud": "cratectl", "sub": "repo:acme/app:ref:refs/heads/main", "repository": "acme/app",
			"ref": "refs/heads/main", "iat": now, "nbf": now - 5, "exp": now + 300})
		input := enc.EncodeToString(header) + "." + enc.EncodeToString(payload)
		return input + "." + enc.EncodeToString(run([]byte(input), openssl, "dgst", "-sha256", "-sign", path(key)))
	}
	calls := 0
	call := func(token, method, target, body string, upload ...string) (int, string) {
		t.Helper()
		calls++
		args := []string{"--silent", "--noproxy", "*", "--cacert", p.caFile, "--output", "-", "--write-out", "\n%{http_code}", "--request", method}
		if token != "" {
			header := path("h" + strconv.Itoa(calls))
			if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: discovery-"+strconv.Itoa(calls)+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--header", "@"+header)
		}
		if body != "" {
			file := path("b" + strconv.Itoa(calls))
			if err := os.WriteFile(file, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--header", "Content-Type: application/json", "--data-binary", "@"+file)
		}
		if len(upload) == 1 {
			file := path("u" + strconv.Itoa(calls))
			if err := os.WriteFile(file, []byte(upload[0]), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--upload-file", file)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, p.base+target)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		text := out.String()
		n := strings.LastIndexByte(text, '\n')
		code, _ := strconv.Atoi(text[n+1:])
		return code, text[:n]
	}
	policy := func(name, iss string, networks []string, keys ...string) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"issuer": iss, "audience": "cratectl", "discover_keys": len(keys) == 0 || keys[0] == "both", "public_keys": keys[min(len(keys), 1):],
			"networks": networks, "claims": map[string]string{"repository": "acme/app"}, "actor": "ci-app", "role": "writer", "max_ttl_seconds": 600, "enabled": true})
		if code, out := call(p.sourceOwner, "PUT", "/api/v1/workload-identities/"+name, string(body)); code != 200 {
			t.Fatal("policy", name, code, out)
		}
	}
	local := []string{"127.0.0.1/32"}
	policy("discovered", issuer, local)
	policy("forged", issuer+"/forged", local)
	policy("outside", issuer+"/outside", local)
	policy("unreachable", issuer, nil)
	both, _ := json.Marshal(map[string]any{"issuer": issuer, "audience": "cratectl", "discover_keys": true, "public_keys": []string{string(mustRead(t, path("k1.pem")))},
		"networks": local, "claims": map[string]string{"repository": "acme/app"}, "actor": "ci-app", "role": "writer", "max_ttl_seconds": 600, "enabled": true})
	if code, _ := call(p.sourceOwner, "PUT", "/api/v1/workload-identities/both", string(both)); code < 400 {
		t.Fatal("a policy with both pinned and discovered keys was accepted", code)
	}
	exchange := func(policy, token string) (int, store.WorkloadCredential) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"token": token})
		code, out := call("", "POST", "/oidc/exchange/"+p.source.Tenant+"/"+policy, string(body))
		var c store.WorkloadCredential
		if code == 201 && json.Unmarshal([]byte(out), &c) != nil {
			t.Fatal("exchange response", out)
		}
		return code, c
	}
	if code, _ := exchange("discovered", sign("k1.pem", "k1", issuer)); code != 201 {
		t.Fatal("exchange under discovered keys", code)
	}
	// The issuer rotates its keys.
	served.Store(&[]map[string]string{second})
	code, credential := exchange("discovered", sign("k2.pem", "k2", issuer))
	if code != 201 || credential.Subject != "repo:acme/app:ref:refs/heads/main" {
		t.Fatal("exchange with the rotated key", code)
	}
	if code, _ := exchange("discovered", sign("k1.pem", "k1", issuer)); code != 401 {
		t.Fatal("the retired key still exchanged", code)
	}
	for name, token := range map[string]string{
		"forged":      sign("k2.pem", "k2", issuer+"/forged"),
		"outside":     sign("k2.pem", "k2", issuer+"/outside"),
		"unreachable": sign("k2.pem", "k2", issuer),
	} {
		if code, _ := exchange(name, token); code != 401 {
			t.Fatal("a discovery that should fail exchanged", name, code)
		}
	}
	if code, _ := call(credential.Token, "PUT", "/r/ci-out/app/9/app.tar", "", "discovered bytes\n"); code != 201 {
		t.Fatal("workload publish", code)
	}
	buildDoc := `{"name": "acme-app", "number": "9", "modules": [{"id": "app", "artifacts": [{"name": "app.tar", "sha256": "` + crypt.Digest([]byte("discovered bytes\n")) + `"}]}]}`
	var build store.Build
	if code, out := call(credential.Token, "PUT", "/api/v1/builds", buildDoc); code != 201 || json.Unmarshal([]byte(out), &build) != nil || build.Workload == nil ||
		build.Workload.Policy != "discovered" || build.Workload.Issuer != issuer || build.Workload.Subject != "repo:acme/app:ref:refs/heads/main" {
		t.Fatal("workload build attribution", code, out)
	}
}
