//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testdb"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// reclaimProcesses runs candidate cratectld and cratectl binaries against an
// owned database: an administrator and a dedicated worker credential, daemon
// and worker processes with private logs, and CLI management requests.
type reclaimProcesses struct {
	t                *testing.T
	daemon, cli      string
	database         testdb.Database
	private, objects string
	admin, adminFile string
	identities       string
	environment      []string
}

const reclaimPublicURL = "http://127.0.0.1:38443"

func newReclaimProcesses(t *testing.T, tenant string) *reclaimProcesses {
	t.Helper()
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("CRATECTL_QUALIFICATION_BIN_DIR must name the built cratectld and cratectl; integration never silently skips")
	}
	f := &reclaimProcesses{t: t, daemon: filepath.Join(binaries, "cratectld"), cli: filepath.Join(binaries, "cratectl")}
	for _, binary := range []string{f.daemon, f.cli} {
		if info, err := os.Stat(binary); err != nil || !info.Mode().IsRegular() {
			t.Fatal("qualification binary missing", binary, err)
		}
	}
	ctx := context.Background()
	f.database = testdb.New(t)
	if err := store.Migrate(ctx, f.database.OwnerDSN); err != nil {
		t.Fatal(err)
	}
	f.private = t.TempDir()
	f.objects = filepath.Join(f.private, "objects")
	var err error
	if f.admin, err = crypt.Token(); err != nil {
		t.Fatal(err)
	}
	workerToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Provision(ctx, f.database.OwnerDSN, tenant, "operator", "admin", f.admin, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err = store.Provision(ctx, f.database.OwnerDSN, tenant, "reclaim-worker", "worker", workerToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.adminFile = filepath.Join(f.private, "admin.token")
	workerFile := filepath.Join(f.private, "worker.token")
	for path, value := range map[string]string{f.adminFile: f.admin, workerFile: workerToken} {
		if err = os.WriteFile(path, []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	f.identities = filepath.Join(f.private, "worker-identities.json")
	if raw, err := json.Marshal(map[string][]string{"token_files": {workerFile}}); err != nil || os.WriteFile(f.identities, raw, 0600) != nil {
		t.Fatal("worker identities", err)
	}
	f.environment = []string{"PATH=/usr/bin:/bin", "HOME=" + f.private, "CRATECTL_DSN=" + f.database.RuntimeDSN}
	return f
}

func (f *reclaimProcesses) process(label string, args ...string) *exec.Cmd {
	t := f.t
	t.Helper()
	log, err := os.OpenFile(filepath.Join(f.private, label+".log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(f.daemon, args...)
	cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = f.environment, f.private, log, log
	if err := cmd.Start(); err != nil {
		t.Fatal("start owned cratectld process", label, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		log.Close()
	})
	return cmd
}

func (f *reclaimProcesses) serve(label string) *exec.Cmd {
	t := f.t
	t.Helper()
	cmd := f.process(label, "serve", "--dev-loopback-http", "--listen", "127.0.0.1:38443", "--public-url", reclaimPublicURL,
		"--objects", f.objects, "--pagination-key-file", filepath.Join(f.private, "pagination.key"),
		"--allow-private-upstreams", "::1/128", "--proxy-lease", "2s")
	probe := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if response, err := probe.Get(reclaimPublicURL + "/health/ready"); err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return cmd
			}
		}
	}
	t.Fatal("owned cratectld process did not become ready; inspect its private log", label)
	return nil
}

func (f *reclaimProcesses) worker() *exec.Cmd {
	return f.process("cratectld-worker", "worker", "--identities", f.identities, "--objects", f.objects, "--name", "reclaim-process-worker",
		"--lease", "2s", "--poll", "50ms", "--job-timeout", "30s")
}

// request runs the stock cratectl CLI. It returns 0 for a 2xx response.
func (f *reclaimProcesses) request(method, path, key string, payload any) (int, []byte) {
	t := f.t
	t.Helper()
	args := []string{"--url", reclaimPublicURL, "--token-file", f.adminFile, "--method", method, "--path", path}
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		file, err := os.CreateTemp(f.private, "body-*.json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = file.Write(raw); err != nil || file.Close() != nil {
			t.Fatal(err)
		}
		args = append(args, "--body-file", file.Name())
	}
	if key != "" {
		args = append(args, "--idempotency-key", key)
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.Command(f.cli, args...)
	cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + f.private}, f.private, &stdout, &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		code = 1
		if !strings.Contains(stderr.String(), "management request returned HTTP") {
			t.Fatal("cratectl failed before a response", err, stderr.String())
		}
	}
	return code, bytes.TrimSpace(stdout.Bytes())
}

func (f *reclaimProcesses) job(raw []byte) string {
	f.t.Helper()
	var admitted struct {
		Job string `json:"job"`
	}
	if json.Unmarshal(raw, &admitted) != nil || admitted.Job == "" {
		f.t.Fatal("no job in response", string(raw))
	}
	return admitted.Job
}

func (f *reclaimProcesses) wait(id string) []byte {
	t := f.t
	t.Helper()
	for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		code, raw := f.request("GET", "/api/v1/jobs/"+id, "", nil)
		var view struct {
			State string `json:"state"`
		}
		if code != 0 || json.Unmarshal(raw, &view) != nil {
			t.Fatal("job read", code, string(raw))
		}
		switch view.State {
		case "succeeded":
			return raw
		case "failed", "cancelled":
			t.Fatal("job ended unsuccessfully", string(raw))
		}
	}
	t.Fatal("job did not finish through the separate worker process", id)
	return nil
}

// inventory admits a storage inventory through the CLI and waits for it.
func (f *reclaimProcesses) inventory(key string) string {
	code, raw := f.request("POST", "/api/v1/maintenance/storage-inventories", key, map[string]int{"page_size": 100})
	if code != 0 {
		f.t.Fatal("inventory admission", string(raw))
	}
	id := f.job(raw)
	f.wait(id)
	return id
}

// hosted sends one artifact request to a daemon process.
func (f *reclaimProcesses) hosted(method, path string, body []byte) (int, []byte) {
	f.t.Helper()
	request, err := http.NewRequest(method, reclaimPublicURL+path, bytes.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+f.admin)
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	response, err := client.Do(request)
	if err != nil {
		f.t.Fatal("hosted request", method, path, err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		f.t.Fatal(err)
	}
	return response.StatusCode, raw
}

// A real cratectld process killed mid-fill leaves a partial staging file. The
// stock cratectl CLI then inventories, previews and applies its reclamation
// against a restarted cratectld, and a separate cratectld worker process
// removes exactly that file and journals its tombstone.
func TestStagingReclamationThroughCLIAndSeparateDaemonProcesses(t *testing.T) {
	const tenant = "reclaim-process"
	f := newReclaimProcesses(t, tenant)
	ctx := context.Background()

	body := bytes.Repeat([]byte("abandoned generic proxy bytes "), 64)
	split := len(body) / 2
	halfSent, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	listener, err := net.Listen("tcp6", "[::1]:38443")
	if err != nil {
		t.Fatal("owned IPv6 loopback origin listener:", err)
	}
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("Cache-Control", "max-age=600")
		_, _ = w.Write(body[:split])
		w.(http.Flusher).Flush()
		close(halfSent)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})}}
	origin.Start()
	defer origin.Close()

	db, err := store.Open(ctx, f.database.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	identity, err := db.Authenticate(ctx, f.admin)
	if err != nil {
		t.Fatal(err)
	}
	repository := store.Repository{Name: "reclaim-proxy", Format: "generic", Mode: "proxy", Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: "http://[::1]:38443/origin/", Networks: []string{"::1/128"}}, Cache: store.CacheSettings{FreshSeconds: 600}}}
	if err = db.Tx(ctx, identity, true, func(tx pgx.Tx) error { return store.CreateRepository(ctx, tx, identity, repository) }); err != nil {
		t.Fatal(err)
	}

	first := f.serve("cratectld-first")
	go func() {
		request, _ := http.NewRequest(http.MethodGet, reclaimPublicURL+"/r/reclaim-proxy/artifact.bin", nil)
		request.Header.Set("Authorization", "Bearer "+f.admin)
		client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
		if response, err := client.Do(request); err == nil {
			response.Body.Close()
		}
	}()
	select {
	case <-halfSent:
	case <-time.After(15 * time.Second):
		t.Fatal("origin never received the fill")
	}
	stagedDir := filepath.Join(f.objects, tenant, "staged")
	var leftover string
	for deadline := time.Now().Add(10 * time.Second); leftover == "" && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		entries, _ := os.ReadDir(stagedDir)
		for _, entry := range entries {
			if info, err := entry.Info(); err == nil && info.Size() == int64(split) {
				leftover = entry.Name()
			}
		}
	}
	if leftover == "" {
		t.Fatal("partial fill bytes were never staged")
	}
	if err = first.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = first.Wait()
	entries, err := os.ReadDir(stagedDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != leftover {
		t.Fatal("crash did not leave exactly the partial staging file", entries, err)
	}
	// The 24 hour 5 minute age rule cannot pass in real time here.
	old := time.Now().Add(-48 * time.Hour)
	if err = os.Chtimes(filepath.Join(stagedDir, leftover), old, old); err != nil {
		t.Fatal(err)
	}

	f.serve("cratectld-restarted")
	f.worker()

	inventory := f.inventory("cli-reclaim-inventory")
	code, raw := f.request("POST", "/api/v1/maintenance/staging-reclamations", "", map[string]any{"inventory": inventory, "reason": "remove partial fill left by a killed daemon", "dry_run": true})
	var preview struct {
		Entries []struct {
			Name string `json:"name"`
			Size int64  `json:"size"`
		} `json:"entries"`
		Digest string `json:"preview_digest"`
	}
	if code != 0 || json.Unmarshal(raw, &preview) != nil || len(preview.Entries) != 1 || preview.Entries[0].Name != leftover || preview.Entries[0].Size != int64(split) {
		t.Fatal("CLI preview did not select exactly the crash leftover", string(raw))
	}
	apply := map[string]any{"inventory": inventory, "reason": "remove partial fill left by a killed daemon", "dry_run": false, "preview_digest": preview.Digest}
	if code, raw = f.request("POST", "/api/v1/maintenance/staging-reclamations", "", apply); code == 0 {
		t.Fatal("apply without an idempotency key was accepted", string(raw))
	}
	code, raw = f.request("POST", "/api/v1/maintenance/staging-reclamations", "cli-reclaim-apply", apply)
	if code != 0 {
		t.Fatal("CLI apply", string(raw))
	}
	reclaim := f.job(raw)
	final := f.wait(reclaim)
	if !strings.Contains(string(final), `"result":"removed"`) || strings.Contains(string(final), "requester") {
		t.Fatal("unexpected reclamation job view", string(final))
	}
	if _, err = os.Lstat(filepath.Join(stagedDir, leftover)); !os.IsNotExist(err) {
		t.Fatal("crash leftover still present", err)
	}
	owner, err := pgx.Connect(ctx, f.database.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	var tombstone, worker string
	if err = owner.QueryRow(ctx, `SELECT payload::jsonb->'data'->>'name',payload::jsonb->>'actor' FROM cratectl.events WHERE tenant=$1 AND payload::jsonb->>'kind'='storage.staging.reclaimed'`, tenant).Scan(&tombstone, &worker); err != nil {
		t.Fatal(err)
	}
	if tombstone != leftover || worker != "reclaim-worker" {
		t.Fatal("tombstone was not journalled by the separate worker", tombstone, worker)
	}
}

// A Maven snapshot redeployed through a real cratectld leaves the replaced
// bytes unreferenced. The stock cratectl CLI inventories, previews and applies
// their reclamation; a separate cratectld worker process removes only those
// bytes while the daemon serving the current snapshot is killed and restarted.
// Publishing the reclaimed bytes again afterwards stores them anew.
func TestCASReclamationThroughCLIAndSeparateDaemonProcesses(t *testing.T) {
	const tenant = "cas-reclaim-process"
	f := newReclaimProcesses(t, tenant)
	ctx := context.Background()
	first := f.serve("cratectld-first")

	repository := store.Repository{Name: "snapshots", Format: "maven", Mode: "hosted", Settings: store.RepositorySettings{MavenSnapshotPolicy: store.MavenSnapshotRedeployNonunique}}
	if code, raw := f.request("POST", "/api/v1/repositories", "cli-cas-repository", repository); code != 0 {
		t.Fatal("CLI repository creation", string(raw))
	}
	const jar = "/r/snapshots/org/example/app/1.0-SNAPSHOT/app-1.0-SNAPSHOT.jar"
	replaced, current := []byte("first snapshot build "+strings.Repeat("a", 512)), []byte("second snapshot build "+strings.Repeat("b", 512))
	digest := func(b []byte) string { return strings.TrimPrefix(crypt.Digest(b), "sha256:") }
	for _, body := range [][]byte{replaced, current} {
		if code, raw := f.hosted(http.MethodPut, jar, body); code/100 != 2 {
			t.Fatal("snapshot deploy", code, string(raw))
		}
	}
	path := func(b []byte) string {
		d := digest(b)
		return filepath.Join(f.objects, tenant, "sha256", d[:2], d)
	}
	for _, b := range [][]byte{replaced, current} {
		if _, err := os.Lstat(path(b)); err != nil {
			t.Fatal("deployed bytes were not stored", err)
		}
	}
	// The 24 hour 5 minute age rule cannot pass in real time here.
	old := time.Now().Add(-48 * time.Hour)
	for _, b := range [][]byte{replaced, current} {
		if err := os.Chtimes(path(b), old, old); err != nil {
			t.Fatal(err)
		}
	}
	f.worker()

	inventory := f.inventory("cli-cas-inventory")
	reason := "remove bytes replaced by a snapshot redeploy"
	code, raw := f.request("POST", "/api/v1/maintenance/cas-reclamations", "", map[string]any{"inventory": inventory, "reason": reason, "dry_run": true})
	var preview struct {
		Entries []struct {
			Digest string `json:"digest"`
			Size   int64  `json:"size"`
		} `json:"entries"`
		Excluded map[string]int64 `json:"excluded"`
		Digest   string           `json:"preview_digest"`
	}
	if code != 0 || json.Unmarshal(raw, &preview) != nil || len(preview.Entries) != 1 || preview.Entries[0].Digest != digest(replaced) || preview.Entries[0].Size != int64(len(replaced)) || preview.Excluded["referenced"] < 1 {
		t.Fatal("CLI preview did not select exactly the replaced snapshot bytes", string(raw))
	}
	apply := map[string]any{"inventory": inventory, "reason": reason, "dry_run": false, "preview_digest": preview.Digest}
	if code, raw = f.request("POST", "/api/v1/maintenance/cas-reclamations", "", apply); code == 0 {
		t.Fatal("apply without an idempotency key was accepted", string(raw))
	}
	code, admitted := f.request("POST", "/api/v1/maintenance/cas-reclamations", "cli-cas-apply", apply)
	if code != 0 {
		t.Fatal("CLI apply", string(admitted))
	}
	// Kill the daemon that admitted the job. The separate worker still runs it.
	if err := first.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = first.Wait()
	f.serve("cratectld-restarted")
	if code, raw = f.request("POST", "/api/v1/maintenance/cas-reclamations", "cli-cas-apply", apply); code != 0 || !bytes.Equal(raw, admitted) {
		t.Fatal("replayed CLI apply differs from the original admission", string(raw), string(admitted))
	}
	final := f.wait(f.job(admitted))
	if !strings.Contains(string(final), `"result":"removed"`) || strings.Contains(string(final), "requester") {
		t.Fatal("unexpected reclamation job view", string(final))
	}
	if _, err := os.Lstat(path(replaced)); !os.IsNotExist(err) {
		t.Fatal("replaced snapshot bytes are still present", err)
	}
	if code, raw = f.hosted(http.MethodGet, jar, nil); code != 200 || !bytes.Equal(raw, current) {
		t.Fatal("current snapshot did not survive reclamation", code)
	}
	owner, err := pgx.Connect(ctx, f.database.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	var tombstone, worker string
	if err = owner.QueryRow(ctx, `SELECT payload::jsonb->'data'->>'digest',payload::jsonb->>'actor' FROM cratectl.events WHERE tenant=$1 AND payload::jsonb->>'kind'='storage.cas.reclaimed'`, tenant).Scan(&tombstone, &worker); err != nil {
		t.Fatal(err)
	}
	if tombstone != digest(replaced) || worker != "reclaim-worker" {
		t.Fatal("tombstone was not journalled by the separate worker", tombstone, worker)
	}
	// The reclamation is recorded before this request began, so the fence lets
	// the same bytes be published again; Put stores them anew.
	const release = "/r/snapshots/org/example/app/1.0/app-1.0.jar"
	if code, raw = f.hosted(http.MethodPut, release, replaced); code/100 != 2 {
		t.Fatal("republish of reclaimed bytes", code, string(raw))
	}
	if code, raw = f.hosted(http.MethodGet, release, nil); code != 200 || !bytes.Equal(raw, replaced) {
		t.Fatal("republished bytes do not download", code)
	}
}
