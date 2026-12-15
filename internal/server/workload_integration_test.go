//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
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
