//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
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

// A real cratectld process killed mid-fill leaves a partial staging file. The
// stock cratectl CLI then inventories, previews and applies its reclamation
// against a restarted cratectld, and a separate cratectld worker process
// removes exactly that file and journals its tombstone.
func TestStagingReclamationThroughCLIAndSeparateDaemonProcesses(t *testing.T) {
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("CRATECTL_QUALIFICATION_BIN_DIR must name the built cratectld and cratectl; integration never silently skips")
	}
	daemon, cli := filepath.Join(binaries, "cratectld"), filepath.Join(binaries, "cratectl")
	for _, binary := range []string{daemon, cli} {
		if info, err := os.Stat(binary); err != nil || !info.Mode().IsRegular() {
			t.Fatal("qualification binary missing", binary, err)
		}
	}
	ctx := context.Background()
	database := testdb.New(t)
	if err := store.Migrate(ctx, database.OwnerDSN); err != nil {
		t.Fatal(err)
	}
	const tenant = "reclaim-process"
	private := t.TempDir()
	admin, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	workerToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Provision(ctx, database.OwnerDSN, tenant, "operator", "admin", admin, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err = store.Provision(ctx, database.OwnerDSN, tenant, "reclaim-worker", "worker", workerToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	adminFile, workerFile := filepath.Join(private, "admin.token"), filepath.Join(private, "worker.token")
	for path, value := range map[string]string{adminFile: admin, workerFile: workerToken} {
		if err = os.WriteFile(path, []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	identities := filepath.Join(private, "worker-identities.json")
	if raw, err := json.Marshal(map[string][]string{"token_files": {workerFile}}); err != nil || os.WriteFile(identities, raw, 0600) != nil {
		t.Fatal("worker identities", err)
	}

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

	db, err := store.Open(ctx, database.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	identity, err := db.Authenticate(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	repository := store.Repository{Name: "reclaim-proxy", Format: "generic", Mode: "proxy", Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: "http://[::1]:38443/origin/", Networks: []string{"::1/128"}}, Cache: store.CacheSettings{FreshSeconds: 600}}}
	if err = db.Tx(ctx, identity, true, func(tx pgx.Tx) error { return store.CreateRepository(ctx, tx, identity, repository) }); err != nil {
		t.Fatal(err)
	}

	objects := filepath.Join(private, "objects")
	const publicURL = "http://127.0.0.1:38443"
	environment := []string{"PATH=/usr/bin:/bin", "HOME=" + private, "CRATECTL_DSN=" + database.RuntimeDSN}
	process := func(label string, args ...string) *exec.Cmd {
		t.Helper()
		log, err := os.OpenFile(filepath.Join(private, label+".log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(daemon, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = environment, private, log, log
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
	serve := func(label string) *exec.Cmd {
		t.Helper()
		cmd := process(label, "serve", "--dev-loopback-http", "--listen", "127.0.0.1:38443", "--public-url", publicURL,
			"--objects", objects, "--pagination-key-file", filepath.Join(private, "pagination.key"),
			"--allow-private-upstreams", "::1/128", "--proxy-lease", "2s")
		probe := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if response, err := probe.Get(publicURL + "/health/ready"); err == nil {
				response.Body.Close()
				if response.StatusCode == http.StatusOK {
					return cmd
				}
			}
		}
		t.Fatal("owned cratectld process did not become ready; inspect its private log", label)
		return nil
	}

	first := serve("cratectld-first")
	go func() {
		request, _ := http.NewRequest(http.MethodGet, publicURL+"/r/reclaim-proxy/artifact.bin", nil)
		request.Header.Set("Authorization", "Bearer "+admin)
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
	stagedDir := filepath.Join(objects, tenant, "staged")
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

	serve("cratectld-restarted")
	process("cratectld-worker", "worker", "--identities", identities, "--objects", objects, "--name", "reclaim-process-worker",
		"--lease", "2s", "--poll", "50ms", "--job-timeout", "30s")

	request := func(method, path, key string, payload any) (int, []byte) {
		t.Helper()
		args := []string{"--url", publicURL, "--token-file", adminFile, "--method", method, "--path", path}
		if payload != nil {
			raw, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			file, err := os.CreateTemp(private, "body-*.json")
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
		cmd := exec.Command(cli, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + private}, private, &stdout, &stderr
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
	job := func(raw []byte) string {
		t.Helper()
		var admitted struct {
			Job string `json:"job"`
		}
		if json.Unmarshal(raw, &admitted) != nil || admitted.Job == "" {
			t.Fatal("no job in response", string(raw))
		}
		return admitted.Job
	}
	wait := func(id string) []byte {
		t.Helper()
		for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			code, raw := request("GET", "/api/v1/jobs/"+id, "", nil)
			var view struct {
				State     string `json:"state"`
				LastError string `json:"last_error"`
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

	code, raw := request("POST", "/api/v1/maintenance/storage-inventories", "cli-reclaim-inventory", map[string]int{"page_size": 100})
	if code != 0 {
		t.Fatal("inventory admission", string(raw))
	}
	inventory := job(raw)
	wait(inventory)
	code, raw = request("POST", "/api/v1/maintenance/staging-reclamations", "", map[string]any{"inventory": inventory, "reason": "remove partial fill left by a killed daemon", "dry_run": true})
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
	if code, raw = request("POST", "/api/v1/maintenance/staging-reclamations", "", apply); code == 0 {
		t.Fatal("apply without an idempotency key was accepted", string(raw))
	}
	code, raw = request("POST", "/api/v1/maintenance/staging-reclamations", "cli-reclaim-apply", apply)
	if code != 0 {
		t.Fatal("CLI apply", string(raw))
	}
	reclaim := job(raw)
	final := wait(reclaim)
	if !strings.Contains(string(final), `"result":"removed"`) || strings.Contains(string(final), "requester") {
		t.Fatal("unexpected reclamation job view", string(final))
	}
	if _, err = os.Lstat(filepath.Join(stagedDir, leftover)); !os.IsNotExist(err) {
		t.Fatal("crash leftover still present", err)
	}
	owner, err := pgx.Connect(ctx, database.OwnerDSN)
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
