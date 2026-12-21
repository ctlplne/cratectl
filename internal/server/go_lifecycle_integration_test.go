//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// A hosted Go version's ZIP, go.mod and info are one lifecycle unit for
// readers: retiring the ZIP withdraws the version from the stock go command's
// version list and downloads and refuses republication, including a replay of
// the original upload, and restoring the exact retained ZIP returns the
// version with identical bytes. Restoration fails while the retained bytes are
// unavailable.
func TestGoModuleHostedLifecycleWithStockGo(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	goCLI := filepath.Join(root, ".cache/go/bin/go")
	if _, err := os.Stat(goCLI); err != nil {
		t.Fatal("the project's stock go command is required; integration never silently skips", err)
	}
	// The pair's source tenant hosts the repository; HTTPS lets stock go send
	// credentials.
	p, done := newReplicationPairWith(t, "go-lifecycle-unused", true)
	defer done()
	const repo = "golife"
	const module = "example.test/lifecycle/lib"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "go", Mode: "hosted", Access: "tenant"})
	archives := map[string][]byte{}
	for _, version := range []string{"v1.0.0", "v1.1.0"} {
		archives[version] = goModuleZip(t, module, version, "module "+module+"\n\ngo 1.21\n", "lib.go", "package lib\n\n// Version is retired and restored.\nconst Version = \""+version+"\"\n")
		if w := goHTTP(t, p.s, p.sourceOwner, "PUT", "/go/"+repo+"/"+module+"/@v/"+version+".zip", archives[version], "X-Cratectl-Module-Time", "2026-12-15T10:00:00Z"); w.Code != 201 {
			t.Fatal("publish", version, w.Code, w.Body.String())
		}
	}
	private := t.TempDir()
	host := strings.TrimPrefix(p.base, "https://")
	hostname, _, _ := strings.Cut(host, ":")
	netrc := filepath.Join(private, "netrc")
	if err := os.WriteFile(netrc, []byte("machine "+host+" login token password "+p.sourceOwner+"\nmachine "+hostname+" login token password "+p.sourceOwner+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runs := 0
	proxied := repo
	run := func(args ...string) (string, error) {
		runs++
		dir := filepath.Join(private, "run-"+strconv.Itoa(runs))
		if err := os.MkdirAll(dir, 0700); err != nil || os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.test/consumer\n\ngo 1.21\n"), 0600) != nil {
			t.Fatal("consumer", err)
		}
		var out, diagnostics bytes.Buffer
		cmd := exec.Command(goCLI, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &diagnostics
		cmd.Env = []string{"PATH=" + filepath.Dir(goCLI) + ":/usr/bin:/bin", "HOME=" + private, "GOENV=off", "GOWORK=off", "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local", "GOTELEMETRY=off",
			"GOPROXY=" + p.base + "/go/" + proxied, "GONOPROXY=none", "GOPRIVATE=", "GOSUMDB=off", "GOVCS=*:off", "GOAUTH=netrc", "NETRC=" + netrc, "SSL_CERT_FILE=" + p.caFile,
			"GOMODCACHE=" + filepath.Join(dir, "modcache"), "GOPATH=" + filepath.Join(dir, "gopath"), "GOCACHE=" + filepath.Join(private, "buildcache"), "CGO_ENABLED=0"}
		err := cmd.Run()
		_ = filepath.WalkDir(filepath.Join(dir, "modcache"), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr == nil && entry.IsDir() {
				_ = os.Chmod(path, 0700)
			}
			return nil
		})
		if err != nil {
			return out.String() + diagnostics.String(), err
		}
		return out.String(), nil
	}
	versions := func() string {
		t.Helper()
		out, err := run("list", "-m", "-versions", module)
		if err != nil {
			t.Fatal("go list -m -versions", err, out)
		}
		return strings.TrimSpace(out)
	}
	// download returns the ZIP the go command fetched for a version.
	download := func(version string) ([]byte, error) {
		out, err := run("mod", "download", "-json", module+"@"+version)
		if err != nil {
			return nil, err
		}
		var fetched struct{ Zip string }
		if err := json.Unmarshal([]byte(out), &fetched); err != nil || fetched.Zip == "" {
			t.Fatal("go mod download -json", err, out)
		}
		return os.ReadFile(fetched.Zip)
	}
	if got := versions(); got != module+" v1.0.0 v1.1.0" {
		t.Fatal("published versions", got)
	}
	if got, err := download("v1.1.0"); err != nil || !bytes.Equal(got, archives["v1.1.0"]) {
		t.Fatal("download before retirement", err)
	}

	// Retire v1.1.0 by its ZIP: a preview changes nothing, the delete is
	// idempotent, and the whole version leaves the stock client's view.
	ctx := context.Background()
	path := module + "/@v/v1.1.0.zip"
	endpoint := "/api/v1/repositories/" + repo + "/artifacts/lifecycle"
	state, err := p.s.DB.ArtifactState(ctx, p.source, repo, path)
	if err != nil {
		t.Fatal(err)
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	input := store.ArtifactStateRequest{Path: path, Digest: crypt.Digest(archives["v1.1.0"]), Action: "delete", ExpectedRevision: state.Revision,
		Reason: "Retire the owned fixture version", DryRun: true}
	if w := api("PUT", endpoint, input, ""); w.Code != 200 {
		t.Fatal("preview retirement", w.Code, w.Body.String())
	}
	if got := versions(); got != module+" v1.0.0 v1.1.0" {
		t.Fatal("a preview changed the versions", got)
	}
	input.DryRun = false
	w := api("PUT", endpoint, input, "cratectl-go-delete")
	replay := api("PUT", endpoint, input, "cratectl-go-delete")
	if w.Code != 200 || replay.Code != 200 || replay.Header().Get("Idempotent-Replayed") != "true" || !bytes.Equal(w.Body.Bytes(), replay.Body.Bytes()) {
		t.Fatal("retire v1.1.0", w.Code, replay.Code, w.Body.String())
	}
	if got := versions(); got != module+" v1.0.0" {
		t.Fatal("versions after retirement", got)
	}
	if _, err := download("v1.1.0"); err == nil {
		t.Fatal("downloaded a retired version")
	}
	for _, kind := range []string{"mod", "info"} {
		if w := goHTTP(t, p.s, p.sourceOwner, "GET", "/go/"+repo+"/"+module+"/@v/v1.1.0."+kind, nil); w.Code == 200 {
			t.Fatal("served a retired version's", kind)
		}
	}
	if w := goHTTP(t, p.s, p.sourceOwner, "PUT", "/go/"+repo+"/"+module+"/@v/v1.1.0.zip", archives["v1.1.0"], "X-Cratectl-Module-Time", "2026-12-15T10:00:00Z"); w.Code < 400 {
		t.Fatal("republished a retired version", w.Code)
	}
	if got, err := download("v1.0.0"); err != nil || !bytes.Equal(got, archives["v1.0.0"]) {
		t.Fatal("the remaining version changed", err)
	}

	// Restoration needs the exact retained bytes.
	state, err = p.s.DB.ArtifactState(ctx, p.source, repo, path)
	if err != nil || !state.Deleted {
		t.Fatal("retirement state", state, err)
	}
	input.Action, input.ExpectedRevision, input.Reason = "restore", state.Revision, "Return the verified fixture version"
	file, err := p.s.Blobs.Open(p.source.Tenant, input.Digest)
	if err != nil {
		t.Fatal(err)
	}
	name := file.Name()
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(name, name+".cratectl-owned-unavailable"); err != nil {
		t.Fatal(err)
	}
	w = api("PUT", endpoint, input, "cratectl-go-restore")
	if err := os.Rename(name+".cratectl-owned-unavailable", name); err != nil {
		t.Fatal(err)
	}
	if w.Code != 503 {
		t.Fatal("restore without retained bytes", w.Code, w.Body.String())
	}
	if w := api("PUT", endpoint, input, "cratectl-go-restore"); w.Code != 200 {
		t.Fatal("restore v1.1.0", w.Code, w.Body.String())
	}
	if w := api("GET", endpoint+"?path="+url.QueryEscape(path), nil, ""); w.Code != 200 {
		t.Fatal("inspect restored state", w.Code)
	}
	if got := versions(); got != module+" v1.0.0 v1.1.0" {
		t.Fatal("versions after restoration", got)
	}
	if got, err := download("v1.1.0"); err != nil || !bytes.Equal(got, archives["v1.1.0"]) {
		t.Fatal("restored version bytes", err)
	}

	// Retention keeps each module's newest version (ADR 0155) and retires
	// older versions whole: zip, go.mod and info together.
	const retainedRepo = "golife-retained"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: retainedRepo, Format: "go", Mode: "hosted", Access: "tenant"})
	for _, version := range []string{"v1.0.0", "v1.1.0", "v1.2.0"} {
		archive := archives[version]
		if archive == nil {
			archive = goModuleZip(t, module, version, "module "+module+"\n\ngo 1.21\n", "lib.go", "package lib\n\n// Version is retained.\nconst Version = \""+version+"\"\n")
			archives[version] = archive
		}
		if w := goHTTP(t, p.s, p.sourceOwner, "PUT", "/go/"+retainedRepo+"/"+module+"/@v/"+version+".zip", archive, "X-Cratectl-Module-Time", "2026-12-15T10:00:00Z"); w.Code != 201 {
			t.Fatal("publish", version, w.Code, w.Body.String())
		}
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, retainedRepo, 1)
	for _, kind := range []string{"zip", "mod", "info"} {
		if items[module+"/@v/v1.2.0."+kind].Status != "newest" || items[module+"/@v/v1.1.0."+kind].Status != "eligible" || items[module+"/@v/v1.0.0."+kind].Status != "eligible" {
			t.Fatal("module retention plan", kind, items)
		}
	}
	if progress["retired"] != int64(6) {
		t.Fatal("module retention", progress)
	}
	proxied = retainedRepo
	if got := versions(); got != module+" v1.2.0" {
		t.Fatal("versions after retention", got)
	}
	if _, err := download("v1.1.0"); err == nil {
		t.Fatal("stock go downloaded a retired version")
	}
	for _, kind := range []string{"zip", "mod", "info"} {
		restoreRetired(t, p.s, p.sourceOwner, retainedRepo, items[module+"/@v/v1.1.0."+kind])
	}
	if got := versions(); got != module+" v1.1.0 v1.2.0" {
		t.Fatal("versions after restoring a retained version", got)
	}
	if got, err := download("v1.1.0"); err != nil || !bytes.Equal(got, archives["v1.1.0"]) {
		t.Fatal("restored retained version bytes", err)
	}

	// Only the oldest version remains retired. A purge may close its
	// coordinates even though another repository still owns identical bytes.
	owner, err := pgx.Connect(ctx, p.ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	tag, err := owner.Exec(ctx, `UPDATE cratectl.artifact_lifecycle SET changed_at=clock_timestamp()-interval '2 hours' WHERE tenant=$1 AND repository=$2 AND deleted`, p.source.Tenant, retainedRepo)
	if err != nil || tag.RowsAffected() != 3 {
		t.Fatal("age retained version", tag, err)
	}
	purgeURL := "/api/v1/repositories/" + retainedRepo + "/purges"
	purge := store.PurgeRequest{RetiredSeconds: 3600, MaxTargets: 5, Reason: "collect the oldest Go version", DryRun: true}
	w = api("POST", purgeURL, purge, "")
	var plan store.PurgePlan
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil || len(plan.Items) != 3 {
		t.Fatal("preview", w.Code, w.Body.String())
	}
	purge.DryRun, purge.PreviewDigest = false, plan.Digest
	if w = api("POST", purgeURL, purge, "go-life-purge"); w.Code != 200 {
		t.Fatal("purge", w.Code, w.Body.String())
	}
	if got := versions(); got != module+" v1.1.0 v1.2.0" {
		t.Fatal("versions after purge", got)
	}
	if _, err := download("v1.0.0"); err == nil {
		t.Fatal("downloaded a purged version")
	}
	proxied = repo
	if got, err := download("v1.0.0"); err != nil || !bytes.Equal(got, archives["v1.0.0"]) {
		t.Fatal("live copy changed after purge", err)
	}
}
