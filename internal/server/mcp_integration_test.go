//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/configfile"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Exercise the same official SDK client as the stock npm manifest fixture,
// this time with a generic reference and the integration suite's database.
func TestMCPScopedArtifactLifecycleWithOfficialSDK(t *testing.T) {
	const tenant, repo, path = "cratectl-mcp", "cratectl-files", "examples/file.bin"
	const root = "/api/v1/repositories"
	const repository = root + "/" + repo
	const object = "/r/" + repo + "/" + path
	body := []byte("cratectl owned lifecycle fixture\n")
	digest := crypt.Digest(body)
	f := newReclaimProcesses(t, tenant)
	process := f.serveTLS("mcp-registry")
	ctx := t.Context()

	provision := func(scope, actor, role string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, f.database.OwnerDSN, scope, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	config := func(name, token string) string {
		t.Helper()
		file := filepath.Join(f.private, name+".json")
		secret := filepath.Join(f.private, name+".token")
		if err := configfile.WriteNewPrivate(secret, []byte(token+"\n")); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(configfile.Client{Version: 1, URL: f.url(), TokenFile: secret, CAFile: f.ca})
		if err != nil || configfile.WriteNewPrivate(file, raw) != nil {
			t.Fatal("creating private MCP client configuration", name)
		}
		return file
	}
	readerToken := provision(tenant, "cratectl-reader", "reader")
	reader := config("mcp-reader", readerToken)
	other := config("mcp-other", provision("cratectl-other", "operator", "admin"))
	admin := config("mcp-admin", f.admin)
	dir := filepath.Join(filepath.Dir(f.cli), "mcp-qualification")
	phase := func(name, client string, expected int, more ...string) {
		t.Helper()
		run, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		cmd := exec.CommandContext(run, filepath.Join(dir, "client"), append([]string{"--server", filepath.Join(dir, "cratectl-mcp"),
			"--config", client, "--authority", f.url(), "--tenant", tenant, "--phase", name,
			"--repository", repo, "--artifact-path", path, "--digest", digest}, more...)...)
		cmd.Env = []string{"HOME=" + f.private, "PATH=/usr/bin:/bin", "GORACE=atexit_sleep_ms=10"}
		cmd.Dir = f.private
		out, err := cmd.CombinedOutput()
		var proof struct {
			Phase, Protocol string
			Checks          []string
		}
		if err != nil || json.Unmarshal(out, &proof) != nil || proof.Phase != name ||
			proof.Protocol != "2026-07-28" || len(proof.Checks) != expected {
			t.Fatalf("official SDK phase %s failed (%v), got %d checks, expected %d", name, err, len(proof.Checks), expected)
		}
		t.Log(name, proof.Checks)
	}
	change := func(method, route, key string, input any) {
		t.Helper()
		if code, _ := f.request(method, route, "mcp-"+key, input); code != 0 {
			t.Fatal("failed to apply MCP fixture change", key)
		}
	}
	transition := func(action string, revision int64) {
		t.Helper()
		change("PUT", repository+"/artifacts/lifecycle", action, store.ArtifactStateRequest{
			Path: path, Digest: digest, Action: action, ExpectedRevision: revision, Reason: "private-lifecycle-marker",
		})
	}
	change("POST", root, "create", store.Repository{Name: repo, Format: "generic", Mode: "hosted", Access: "restricted", RequireReview: true})
	change("POST", root, "second", store.Repository{Name: "cratectl-secondary", Format: "generic", Mode: "hosted"})
	if code, _ := f.hosted("PUT", object, body); code != 201 {
		t.Fatal("publish lifecycle fixture", code)
	}
	phase("admin-pending", admin, 7)
	phase("reader-ungranted", reader, 2)
	phase("reader-tools", reader, 3)
	change("PUT", repository+"/grants", "grant", map[string]any{"actor": "cratectl-reader", "read": true, "write": false})
	phase("reader-pending", reader, 4)
	phase("other-tenant", other, 3)
	change("PUT", repository+"/decisions", "approve", map[string]string{"path": path, "digest": digest, "decision": "allowed"})
	transition("hold", 0)
	stopProcess(t, process)
	process = f.serveTLS("mcp-held")
	phase("admin-held", admin, 2)
	transition("release_hold", 1)
	transition("delete", 2)
	phase("admin-deleted", admin, 2)
	if code, _ := f.hosted("GET", object, nil); code != 404 {
		t.Fatal("deleted reference still available", code)
	}
	transition("restore", 3)
	change("PUT", "/api/v1/builds", "build", map[string]any{"name": "cratectl-build", "number": "7", "modules": []any{map[string]any{"id": "files", "artifacts": []any{map[string]any{"name": "file.bin", "repository": repo, "path": path, "sha256": digest}}}}})
	change("POST", "/api/v1/releases", "release", map[string]any{"name": "cratectl-release", "version": "1.0", "artifacts": []any{map[string]any{"repository": repo, "path": path, "digest": digest}}})
	phase("admin-evidence", admin, 6)
	// An administrator reviews the plan on the command line and passes its digest on.
	manifest := `{"version":2,"tenant":"` + tenant + `","repositories":{"` + repo + `":{"format":"generic","access":"restricted","labels":{"set-by":"agent"}}}}`
	manifestFile := filepath.Join(f.private, "tenant.json")
	if err := configfile.WriteNewPrivate(manifestFile, []byte(manifest)); err != nil {
		t.Fatal(err)
	}
	reviewed, err := exec.CommandContext(ctx, f.cli, "configuration-plan", "--config", admin, "--manifest", manifestFile).Output()
	var plan struct {
		Approval string `json:"approval_sha256"`
	}
	if err != nil || json.Unmarshal(reviewed, &plan) != nil || len(plan.Approval) != 64 {
		t.Fatal("review the plan", err, string(reviewed))
	}
	phase("admin-configured", admin, 6, "--manifest", manifest, "--approval", plan.Approval)
	if code, answer := f.request("GET", repository+"/labels", "", nil); code != 0 || !bytes.Contains(answer, []byte(`"set-by":"agent"`)) {
		t.Fatal("the approved plan did not reach the registry", code, string(answer))
	}
	stopProcess(t, process)
	f.serveTLS("mcp-restored")
	phase("admin-restored", admin, 2)
	phase("reader-approved", reader, 3)
	if code, data := f.hosted("GET", object, nil); code != 200 || !bytes.Equal(data, body) {
		t.Fatal("lost the exact restored bytes", code)
	}
	if err := store.Revoke(ctx, f.database.OwnerDSN, readerToken); err != nil {
		t.Fatal(err)
	}
	phase("revoked", reader, 3)
}
