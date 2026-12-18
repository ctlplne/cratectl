//go:build integration && github_oidc

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// A live CI platform identity: in the identity workflow, whose job alone may
// request it, stock curl obtains this GitHub Actions job's OIDC token for
// cratectl's audience. A trust policy that discovers GitHub's signing keys
// and pins this repository and ref exchanges it for a writer credential,
// which publishes an artifact and records a build attributed to the job's
// identity; a policy pinning another repository refuses the same token. The
// token is never printed.
func TestWorkloadIdentityExchangeWithALiveGitHubActionsToken(t *testing.T) {
	requestURL, requestToken := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	repository, ref := os.Getenv("GITHUB_REPOSITORY"), os.Getenv("GITHUB_REF")
	if requestURL == "" || requestToken == "" || repository == "" || ref == "" {
		t.Fatal("this journey needs a GitHub Actions job with id-token: write; integration never silently skips")
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "github-identity-other")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "ci-out", Format: "generic", Mode: "hosted", Access: "tenant"})
	private := t.TempDir()
	path := func(name string) string { return filepath.Join(private, name) }
	if err := os.WriteFile(path("request"), []byte("Authorization: bearer "+requestToken+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var response bytes.Buffer
	request := exec.Command(curl, "--silent", "--show-error", "--fail", "--max-time", "30", "--proto", "=https", "--header", "@"+path("request"), requestURL+"&audience=cratectl-ci")
	request.Env, request.Stdout = []string{"PATH=/usr/bin:/bin"}, &response
	if err := request.Run(); err != nil {
		t.Fatal("the job's identity token request failed", err)
	}
	var issued struct {
		Value string `json:"value"`
	}
	if json.Unmarshal(response.Bytes(), &issued) != nil || strings.Count(issued.Value, ".") != 2 {
		t.Fatal("the identity token response held no JWT")
	}
	calls := 0
	call := func(token, method, target, body string, upload ...string) (int, string) {
		t.Helper()
		calls++
		args := []string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--request", method}
		if token != "" {
			header := path("h" + strconv.Itoa(calls))
			if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: github-"+strconv.Itoa(calls)+"\n"), 0600); err != nil {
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
	const githubIssuer = "https://token.actions.githubusercontent.com"
	policy := func(name, pinned string) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"issuer": githubIssuer, "audience": "cratectl-ci", "discover_keys": true,
			"claims": map[string]string{"repository": pinned, "ref": ref}, "actor": "ci-app", "role": "writer", "max_ttl_seconds": 600, "enabled": true})
		if code, out := call(p.sourceOwner, "PUT", "/api/v1/workload-identities/"+name, string(body)); code != 200 {
			t.Fatal("policy", name, code, out)
		}
	}
	policy("github", repository)
	policy("github-other", "cratectl-example/elsewhere")
	exchange := func(name string) (int, store.WorkloadCredential) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"token": issued.Value})
		code, out := call("", "POST", "/oidc/exchange/"+p.source.Tenant+"/"+name, string(body))
		var c store.WorkloadCredential
		if code == 201 && json.Unmarshal([]byte(out), &c) != nil {
			t.Fatal("exchange response")
		}
		return code, c
	}
	// The credential carries the token's own subject. GitHub writes it as
	// repo:OWNER/NAME:..., or, with immutable subject claims, as
	// repo:OWNER@OWNER_ID/NAME@REPOSITORY_ID:...
	var claims struct {
		Subject string `json:"sub"`
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(issued.Value, ".")[1])
	if err != nil || json.Unmarshal(payload, &claims) != nil {
		t.Fatal("the identity token's claims", err)
	}
	owner, name, _ := strings.Cut(repository, "/")
	code, credential := exchange("github")
	if code != 201 || credential.Actor != "ci-app" || credential.Subject != claims.Subject ||
		!strings.HasPrefix(claims.Subject, "repo:"+repository+":") && !strings.HasPrefix(claims.Subject, "repo:"+owner+"@") ||
		!strings.Contains(claims.Subject, "/"+name+":") && !strings.Contains(claims.Subject, "/"+name+"@") {
		t.Fatal("exchange of the live token", code, credential.Subject, claims.Subject)
	}
	if code, _ := exchange("github-other"); code != 401 {
		t.Fatal("a policy pinning another repository exchanged the token", code)
	}
	if code, _ := call(credential.Token, "PUT", "/r/ci-out/app/live/app.tar", "", "live ci bytes\n"); code != 201 {
		t.Fatal("workload publish", code)
	}
	buildDoc := `{"name": "live-ci", "number": "1", "modules": [{"id": "app", "artifacts": [{"name": "app.tar", "sha256": "` + crypt.Digest([]byte("live ci bytes\n")) + `"}]}]}`
	var build store.Build
	if code, out := call(credential.Token, "PUT", "/api/v1/builds", buildDoc); code != 201 || json.Unmarshal([]byte(out), &build) != nil || build.Workload == nil ||
		build.Workload.Issuer != githubIssuer || build.Workload.Subject != credential.Subject || build.Workload.Claims["repository"] != repository || build.Workload.Claims["ref"] != ref {
		t.Fatal("live workload build attribution", code, out)
	}
	t.Logf("exchanged this job's GitHub Actions token for subject %s; the build is attributed to it", credential.Subject)
}
