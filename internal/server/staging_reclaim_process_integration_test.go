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
	"sync"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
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
	workers          int
	// serveArgs and workerArgs are added to every daemon and worker.
	serveArgs, workerArgs []string
	// public and ca are set once serveTLS has issued the daemon a loopback
	// certificate; until then requests use plain loopback HTTP.
	public, ca string
	// advertised, when set, is the public URL serve or serveTLS gives the
	// daemon in place of its loopback one, such as http://example.com:38443
	// for clients in containers; requests from the test still use loopback.
	advertised string
}

// url is the daemon's public URL: HTTPS once serveTLS ran.
func (f *reclaimProcesses) url() string {
	if f.public != "" {
		return f.public
	}
	return reclaimPublicURL
}

// client trusts the daemon's loopback CA once serveTLS ran.
func (f *reclaimProcesses) client(timeout time.Duration) *http.Client {
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	if f.ca != "" {
		bundle, err := os.ReadFile(f.ca)
		if err != nil {
			f.t.Fatal(err)
		}
		if transport.TLSClientConfig, err = crypt.TLSWithCA(bundle); err != nil {
			f.t.Fatal(err)
		}
	}
	return &http.Client{Timeout: timeout, Transport: transport}
}

// serveTLS starts the daemon over HTTPS with a certificate the loopback
// evaluation authority issued for 127.0.0.1, as stock clients that refuse
// plain HTTP registries need. The CA stays at f.ca for those clients.
func (f *reclaimProcesses) serveTLS(label string) *exec.Cmd {
	f.t.Helper()
	return f.serveTLSOn(label, "127.0.0.1:38443", f.advertised)
}

// serveTLSOn does the same on another loopback address, for clients that
// reach the daemon through a gateway at the public URL. That URL defaults to
// the address itself, which the test's own requests use in both cases.
func (f *reclaimProcesses) serveTLSOn(label, listen, public string) *exec.Cmd {
	t := f.t
	t.Helper()
	if f.ca == "" {
		identity, err := crypt.LocalIdentity("127.0.0.1", time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{"tls-ca.pem": identity.CA, "tls-cert.pem": identity.Certificate, "tls-key.pem": identity.Key} {
			if err := os.WriteFile(filepath.Join(f.private, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		f.ca, f.public = filepath.Join(f.private, "tls-ca.pem"), "https://"+listen
	}
	if public == "" {
		public = f.public
	}
	cmd := f.process(label, append([]string{"serve", "--listen", listen, "--public-url", public,
		"--tls-cert", filepath.Join(f.private, "tls-cert.pem"), "--tls-key", filepath.Join(f.private, "tls-key.pem"),
		"--objects", f.objects, "--pagination-key-file", filepath.Join(f.private, "pagination.key"),
		"--allow-private-upstreams", "::1/128", "--proxy-lease", "2s"}, f.serveArgs...)...)
	probe := f.client(time.Second)
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if response, err := probe.Get(f.public + "/health/ready"); err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return cmd
			}
		}
	}
	t.Fatal("owned cratectld process did not become ready over TLS: ", label, f.said(label))
	return nil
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
	issueToken(t, f.admin)
	issueToken(t, workerToken)
	// This runs after the processes have ended, and before the database and the
	// private directory go.
	database := f.database.OwnerDSN
	t.Cleanup(func() { f.checkNoCredentialKept(database) })
	return f
}

// issuedTokens holds the credentials that a test's fixtures made, by test.
var issuedTokens sync.Map

func issueToken(t *testing.T, token string) {
	issued, _ := issuedTokens.LoadOrStore(t.Name(), &sync.Map{})
	issued.(*sync.Map).Store(token, true)
}

// checkNoCredentialKept looks for every issued credential in the logs of the
// journey's processes and in every table of the database it started with. Only
// digests may be kept.
func (f *reclaimProcesses) checkNoCredentialKept(database string) {
	issued, ok := issuedTokens.LoadAndDelete(f.t.Name())
	if !ok {
		return
	}
	tokens := []string{}
	issued.(*sync.Map).Range(func(token, _ any) bool { tokens = append(tokens, token.(string)); return true })
	logs, _ := filepath.Glob(filepath.Join(f.private, "*.log"))
	for _, log := range logs {
		data, err := os.ReadFile(log)
		if err != nil {
			f.t.Error("read a process log", err)
		}
		for _, token := range tokens {
			if bytes.Contains(data, []byte(token)) {
				f.t.Error("a credential is in the log", filepath.Base(log))
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	db, err := pgx.Connect(ctx, database)
	if err != nil {
		f.t.Error("look for credentials in the database", err)
		return
	}
	defer db.Close(ctx)
	rows, _ := db.Query(ctx, `SELECT table_name FROM information_schema.tables WHERE table_schema='cratectl' AND table_type='BASE TABLE'`)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(tables) < 80 {
		f.t.Error("tables", len(tables), err)
	}
	for _, table := range tables {
		text := "x::text"
		if table == "mutations" {
			text += "||encode(x.response,'escape')"
		}
		var found bool
		if err := db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM `+pgx.Identifier{"cratectl", table}.Sanitize()+` x, unnest($1::text[]) token WHERE strpos(`+text+`,token)>0)`, tokens).Scan(&found); err != nil || found {
			f.t.Error("a credential is in the table", table, found, err)
		}
	}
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

// said returns the end of a process's private log, which goes with the test.
func (f *reclaimProcesses) said(label string) string {
	log, err := os.ReadFile(filepath.Join(f.private, label+".log"))
	if err != nil {
		return "; its log cannot be read: " + err.Error()
	}
	return "; the end of its log: " + strings.ReplaceAll(string(log[max(0, len(log)-1000):]), f.admin, "[redacted]")
}

func (f *reclaimProcesses) serve(label string) *exec.Cmd {
	t := f.t
	t.Helper()
	public := reclaimPublicURL
	if f.advertised != "" {
		public = f.advertised
	}
	cmd := f.process(label, append([]string{"serve", "--dev-loopback-http", "--listen", "127.0.0.1:38443", "--public-url", public,
		"--objects", f.objects, "--pagination-key-file", filepath.Join(f.private, "pagination.key"),
		"--allow-private-upstreams", "::1/128", "--proxy-lease", "2s"}, f.serveArgs...)...)
	probe := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if response, err := probe.Get(reclaimPublicURL + "/health/ready"); err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return cmd
			}
		}
	}
	t.Fatal("owned cratectld process did not become ready: ", label, f.said(label))
	return nil
}

// serveBeside starts a second daemon on a free loopback port. It shares the
// database, object directory and pagination key, and returns its address.
func (f *reclaimProcesses) serveBeside(label string) (*exec.Cmd, string) {
	t := f.t
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := listener.Addr().String()
	listener.Close()
	cmd := f.process(label, append([]string{"serve", "--dev-loopback-http", "--listen", listen, "--public-url", "http://" + listen,
		"--objects", f.objects, "--pagination-key-file", filepath.Join(f.private, "pagination.key"),
		"--allow-private-upstreams", "::1/128", "--proxy-lease", "2s"}, f.serveArgs...)...)
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if response, err := f.client(time.Second).Get("http://" + listen + "/health/ready"); err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return cmd, "http://" + listen
			}
		}
	}
	t.Fatal("the second cratectld process did not become ready: ", label, f.said(label))
	return nil, ""
}

func (f *reclaimProcesses) worker() *exec.Cmd {
	label := "cratectld-worker"
	if f.workers++; f.workers > 1 {
		label += "-" + strconv.Itoa(f.workers)
	}
	return f.process(label, append([]string{"worker", "--identities", f.identities, "--objects", f.objects, "--name", "reclaim-process-worker",
		"--lease", "2s", "--poll", "50ms", "--job-timeout", "30s"}, f.workerArgs...)...)
}

// request runs the stock cratectl CLI. It returns 0 for a 2xx response.
func (f *reclaimProcesses) request(method, path, key string, payload any) (int, []byte) {
	t := f.t
	t.Helper()
	args := []string{"--url", f.url(), "--token-file", f.adminFile, "--method", method, "--path", path}
	if f.ca != "" {
		args = append(args, "--ca-file", f.ca)
	}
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
	request, err := http.NewRequest(method, f.url()+path, bytes.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+f.admin)
	response, err := f.client(15 * time.Second).Do(request)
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

// eventsSettled waits until the worker has projected every journal event.
func (f *reclaimProcesses) eventsSettled(tenant string) {
	t := f.t
	t.Helper()
	ctx := context.Background()
	owner, err := pgx.Connect(ctx, f.database.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		tx, err := owner.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var open int
		if _, err = tx.Exec(ctx, `SELECT set_config('cratectl.tenant',$1,true)`, tenant); err == nil {
			err = tx.QueryRow(ctx, `SELECT count(*) FROM cratectl.jobs WHERE queue='events' AND state NOT IN ('succeeded','failed','cancelled')`).Scan(&open)
		}
		_ = tx.Rollback(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if open == 0 {
			return
		}
	}
	t.Fatal("journal events were not projected by the worker process")
}

// stop kills a daemon or worker process and waits for it.
func stopProcess(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
}

// A metadata database restored from an older backup lacks references made
// after the backup. Bytes stored after the backup must not become reclaimable
// (ADR 0079); an orphan older than the backup still is.
func TestCASReclamationAfterMetadataRestoreKeepsNewerObjects(t *testing.T) {
	const tenant = "cas-restore-process"
	f := newReclaimProcesses(t, tenant)
	ctx := context.Background()
	daemon, worker := f.serve("cratectld-before-backup"), f.worker()
	if code, raw := f.request("POST", "/api/v1/repositories", "cli-restore-repository", store.Repository{Name: "files", Format: "generic", Mode: "hosted"}); code != 0 {
		t.Fatal("CLI repository creation", string(raw))
	}
	digest := func(b []byte) string { return crypt.Digest(b) }
	path := func(d string) string { return filepath.Join(f.objects, tenant, "sha256", d[:2], d) }
	publish := func(name string, body []byte) {
		t.Helper()
		if code, raw := f.hosted(http.MethodPut, "/r/files/"+name, body); code/100 != 2 {
			t.Fatal("publish", name, code, string(raw))
		}
	}
	// An orphan a crashed fill left before the backup.
	orphan := []byte("orphan stored before the backup")
	if err := os.MkdirAll(filepath.Dir(path(digest(orphan))), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path(digest(orphan)), orphan, 0600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	before := []byte("published before the backup")
	publish("before.bin", before)
	f.eventsSettled(tenant)
	f.checkpointed(tenant)
	stopProcess(t, daemon)
	stopProcess(t, worker)

	backup := f.database.Snapshot(t)

	worker = f.worker()
	daemon = f.serve("cratectld-after-backup")
	time.Sleep(20 * time.Millisecond)
	after := []byte("published after the backup and lost by the restore")
	publish("after.bin", after)
	f.eventsSettled(tenant)
	f.checkpointed(tenant)
	stopProcess(t, daemon)
	stopProcess(t, worker)

	// Restore: every process now uses the backup database.
	f.database = backup
	f.environment = []string{"PATH=/usr/bin:/bin", "HOME=" + f.private, "CRATECTL_DSN=" + backup.RuntimeDSN}
	// The age rule needs 24 hours 5 minutes. Shift every storage timestamp by
	// the same amount, so their order is unchanged.
	shift := -48 * time.Hour
	if err := filepath.WalkDir(filepath.Join(f.objects, tenant, "sha256"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		at := info.ModTime().Add(shift)
		return os.Chtimes(p, at, at)
	}); err != nil {
		t.Fatal(err)
	}
	// The orphan predates the backup by more than a transfer window.
	old := time.Now().Add(2 * shift)
	if err := os.Chtimes(path(digest(orphan)), old, old); err != nil {
		t.Fatal(err)
	}
	shiftJournalCheckpoints(t, filepath.Join(f.objects, tenant, "journal-checkpoints"), shift)

	f.serve("cratectld-restored")
	f.worker()
	inventory := f.inventory("cli-restore-inventory")
	code, raw := f.request("POST", "/api/v1/maintenance/cas-reclamations", "", map[string]any{"inventory": inventory, "reason": "reclaim after restore", "dry_run": true})
	var preview struct {
		Entries []struct {
			Digest string `json:"digest"`
		} `json:"entries"`
		Excluded map[string]int64 `json:"excluded"`
		Digest   string           `json:"preview_digest"`
	}
	if code != 0 || json.Unmarshal(raw, &preview) != nil {
		t.Fatal("CLI preview", string(raw))
	}
	got := []string{}
	for _, e := range preview.Entries {
		got = append(got, e.Digest)
	}
	if strings.Contains(strings.Join(got, ","), digest(after)) {
		t.Fatal("bytes referenced only by metadata lost in the restore became reclaimable", string(raw))
	}
	// Both published objects were stored inside the restored interval.
	if len(got) != 1 || got[0] != digest(orphan) || preview.Excluded["metadata_restored"] != 2 {
		t.Fatal("restored preview", string(raw))
	}
	// The worker records the divergence permanently in storage.
	var record blob.JournalCheckpoints
	for deadline := time.Now().Add(30 * time.Second); len(record.Divergences) == 0; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("divergence was not recorded", record)
		}
		if raw, err := os.ReadFile(filepath.Join(f.objects, tenant, "journal-checkpoints")); err == nil {
			_ = json.Unmarshal(raw, &record)
		}
	}
	code, admitted := f.request("POST", "/api/v1/maintenance/cas-reclamations", "cli-restore-apply", map[string]any{"inventory": inventory, "reason": "reclaim after restore", "dry_run": false, "preview_digest": preview.Digest})
	if code != 0 {
		t.Fatal("CLI apply", string(admitted))
	}
	final := f.wait(f.job(admitted))
	if !strings.Contains(string(final), `"result":"removed"`) {
		t.Fatal("unexpected reclamation job view", string(final))
	}
	if _, err := os.Lstat(path(digest(orphan))); !os.IsNotExist(err) {
		t.Fatal("orphan older than the backup was not reclaimed", err)
	}
	for _, kept := range [][]byte{before, after} {
		if _, err := os.Lstat(path(digest(kept))); err != nil {
			t.Fatal("bytes stored within the restored interval are missing", err)
		}
	}
	if code, body := f.hosted(http.MethodGet, "/r/files/before.bin", nil); code != 200 || !bytes.Equal(body, before) {
		t.Fatal("restored reference does not download", code)
	}
	_ = ctx
}

// checkpointed waits until the worker has recorded a storage journal
// checkpoint at the tenant's newest event (ADR 0079).
func (f *reclaimProcesses) checkpointed(tenant string) {
	t := f.t
	t.Helper()
	ctx := context.Background()
	owner, err := pgx.Connect(ctx, f.database.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	var newest int64
	tx, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('cratectl.tenant',$1,true)`, tenant); err == nil {
		err = tx.QueryRow(ctx, `SELECT COALESCE(max(sequence),0) FROM cratectl.events`).Scan(&newest)
	}
	_ = tx.Rollback(ctx)
	if err != nil || newest == 0 {
		t.Fatal("newest journal event", newest, err)
	}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		var record blob.JournalCheckpoints
		if raw, err := os.ReadFile(filepath.Join(f.objects, tenant, blob.JournalCheckpointFile)); err == nil && json.Unmarshal(raw, &record) == nil {
			if n := len(record.Checkpoints); n > 0 && record.Checkpoints[n-1].Sequence >= newest {
				return
			}
		}
	}
	t.Fatal("the worker did not checkpoint the journal in storage")
}

// shiftJournalCheckpoints moves every recorded time in the storage journal
// checkpoint file, if there is one, by the same shift as the objects.
func shiftJournalCheckpoints(t *testing.T, path string, shift time.Duration) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err = decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				if n, ok := x.(json.Number); ok && strings.HasSuffix(k, "_ns") {
					ns, err := n.Int64()
					if err != nil {
						t.Fatal(err)
					}
					v[k] = ns + int64(shift)
				} else {
					walk(x)
				}
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(value)
	if raw, err = json.Marshal(value); err != nil || os.WriteFile(path, raw, 0600) != nil {
		t.Fatal("shift journal checkpoints", err)
	}
}

// Upload sessions begun through a real cratectld that still carry a legacy
// uploads/ prefix: the stock cratectl CLI inventories, previews and applies
// staging reclamation, and a separate cratectld worker process removes only
// the file of the expired session. The kept session then finishes through
// the OCI upload protocol, importing its legacy prefix (ADR 0078).
func TestLegacyUploadReclamationThroughCLIAndSeparateDaemonProcesses(t *testing.T) {
	const tenant = "legacy-upload-process"
	f := newReclaimProcesses(t, tenant)
	ctx := context.Background()
	f.serve("cratectld-legacy")
	f.worker()
	if code, raw := f.request("POST", "/api/v1/repositories", "cli-legacy-repository", store.Repository{Name: "images", Format: "oci", Mode: "hosted"}); code != 0 {
		t.Fatal("CLI repository creation", string(raw))
	}
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	oci := func(method, path string, body []byte) *http.Response {
		t.Helper()
		request, err := http.NewRequest(method, reclaimPublicURL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.SetBasicAuth("operator", f.admin)
		if body != nil {
			request.Header.Set("Content-Type", "application/octet-stream")
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("OCI request", method, path, err)
		}
		return response
	}
	begin := func() string {
		t.Helper()
		response := oci(http.MethodPost, "/v2/images/app/blobs/uploads/", nil)
		response.Body.Close()
		id := response.Header.Get("Docker-Upload-UUID")
		if response.StatusCode != http.StatusAccepted || id == "" {
			t.Fatal("begin upload", response.StatusCode, response.Header)
		}
		return id
	}
	needed, expired := begin(), begin()
	// Both sessions acknowledged a prefix under the pre-parts protocol.
	prefix := []byte("legacy acknowledged prefix ")
	owner, err := pgx.Connect(ctx, f.database.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	tx, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('cratectl.tenant',$1,true)`, tenant); err == nil {
		_, err = tx.Exec(ctx, `UPDATE cratectl.uploads SET parts_version=0,offset_bytes=$1,expires_at=CASE WHEN id=$3 THEN clock_timestamp()-interval '1 hour' ELSE expires_at END WHERE id IN ($2,$3)`, len(prefix), needed, expired)
	}
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		t.Fatal(err)
	}
	uploads := filepath.Join(f.objects, tenant, "uploads")
	old := time.Now().Add(-48 * time.Hour)
	for _, id := range []string{needed, expired} {
		if err = os.MkdirAll(uploads, 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(uploads, id), prefix, 0600); err != nil {
			t.Fatal(err)
		}
		if err = os.Chtimes(filepath.Join(uploads, id), old, old); err != nil {
			t.Fatal(err)
		}
	}

	inventory := f.inventory("cli-legacy-inventory")
	const reason = "remove legacy upload files no session can import"
	code, raw := f.request("POST", "/api/v1/maintenance/staging-reclamations", "", map[string]any{"inventory": inventory, "reason": reason, "dry_run": true})
	var preview struct {
		Entries []struct {
			Area string `json:"area"`
			Name string `json:"name"`
			Size int64  `json:"size"`
		} `json:"entries"`
		Excluded map[string]int64 `json:"excluded"`
		Digest   string           `json:"preview_digest"`
	}
	if code != 0 || json.Unmarshal(raw, &preview) != nil || len(preview.Entries) != 1 || preview.Entries[0].Area != "uploads" || preview.Entries[0].Name != expired || preview.Entries[0].Size != int64(len(prefix)) || preview.Excluded["upload_session_active"] != 1 {
		t.Fatal("CLI preview did not select exactly the expired session's legacy file", string(raw))
	}
	code, raw = f.request("POST", "/api/v1/maintenance/staging-reclamations", "cli-legacy-apply", map[string]any{"inventory": inventory, "reason": reason, "dry_run": false, "preview_digest": preview.Digest})
	if code != 0 {
		t.Fatal("CLI apply", string(raw))
	}
	final := f.wait(f.job(raw))
	if !strings.Contains(string(final), `"result":"removed"`) || !strings.Contains(string(final), `"area":"uploads"`) || strings.Contains(string(final), "requester") {
		t.Fatal("unexpected reclamation job view", string(final))
	}
	if _, err = os.Lstat(filepath.Join(uploads, expired)); !os.IsNotExist(err) {
		t.Fatal("expired session's legacy file is still present", err)
	}
	var tombstone, area, worker string
	if err = owner.QueryRow(ctx, `SELECT payload::jsonb->'data'->>'name',COALESCE(payload::jsonb->'data'->>'area',''),payload::jsonb->>'actor' FROM cratectl.events WHERE tenant=$1 AND payload::jsonb->>'kind'='storage.staging.reclaimed'`, tenant).Scan(&tombstone, &area, &worker); err != nil {
		t.Fatal(err)
	}
	if tombstone != expired || area != "uploads" || worker != "reclaim-worker" {
		t.Fatal("tombstone was not journalled by the separate worker", tombstone, area, worker)
	}

	// The kept session finishes: the daemon imports its legacy prefix.
	rest := []byte("and the bytes sent after the upgrade")
	whole := append(append([]byte(nil), prefix...), rest...)
	digest := "sha256:" + crypt.Digest(whole)
	response := oci(http.MethodPut, "/v2/images/app/blobs/uploads/"+needed+"?digest="+digest, rest)
	response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		t.Fatal("finishing the kept legacy session", response.StatusCode)
	}
	response = oci(http.MethodGet, "/v2/images/app/blobs/"+digest, nil)
	got, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || !bytes.Equal(got, whole) {
		t.Fatal("finished blob does not download exactly", response.StatusCode, err)
	}
}

// A separate cratectld worker process reclaims unreferenced bytes from the
// object store too (DEFECT.0207): with both processes given the same object
// store configuration, the replaced snapshot's bucket copy is removed with
// its local copy, while the current snapshot's stays.
func TestCASReclamationRemovesBucketCopiesThroughSeparateWorkerProcess(t *testing.T) {
	const tenant = "cas-reclaim-bucket"
	const access, secret = "cratectl-test-access", "cratectl-test-secret-key-0123456789"
	f := newReclaimProcesses(t, tenant)
	gateway, stop := objectStoreGateway(t, access, secret)
	defer stop()
	if code, body := s3curl(t, access, secret, "--request", "PUT", gateway+"/cratectl-reclaim"); code != "200" {
		t.Fatal("create bucket", code, body)
	}
	remote, err := blob.NewS3(blob.S3Config{Endpoint: gateway, Bucket: "cratectl-reclaim", Region: "us-east-1", AccessKey: access, SecretKey: secret}, nil)
	if err != nil {
		t.Fatal(err)
	}
	config, _ := json.Marshal(map[string]any{"endpoint": gateway, "bucket": "cratectl-reclaim", "region": "us-east-1", "access_key_id": access, "secret_access_key": secret})
	configFile := filepath.Join(f.private, "object-store.json")
	if err := os.WriteFile(configFile, config, 0600); err != nil {
		t.Fatal(err)
	}
	f.serveArgs = []string{"--object-store-config", configFile}
	f.workerArgs = workerObjectStoreArgs(configFile)
	first := f.serve("cratectld-first")
	repository := store.Repository{Name: "snapshots", Format: "maven", Mode: "hosted", Settings: store.RepositorySettings{MavenSnapshotPolicy: store.MavenSnapshotRedeployNonunique}}
	if code, raw := f.request("POST", "/api/v1/repositories", "cli-bucket-repository", repository); code != 0 {
		t.Fatal("CLI repository creation", string(raw))
	}
	const jar = "/r/snapshots/org/example/app/1.0-SNAPSHOT/app-1.0-SNAPSHOT.jar"
	replaced, current := []byte("first snapshot build "+strings.Repeat("c", 512)), []byte("second snapshot build "+strings.Repeat("d", 512))
	for _, body := range [][]byte{replaced, current} {
		if code, raw := f.hosted(http.MethodPut, jar, body); code/100 != 2 {
			t.Fatal("snapshot deploy", code, string(raw))
		}
	}
	bucketCopy := func(b []byte) string {
		code, _ := s3curl(t, access, secret, "--head", gateway+"/cratectl-reclaim/"+remote.Key(tenant, crypt.Digest(b)))
		return code
	}
	for _, b := range [][]byte{replaced, current} {
		if code := bucketCopy(b); code != "200" {
			t.Fatal("the bucket lacks a deployed snapshot", code)
		}
	}
	local := func(b []byte) string {
		d := crypt.Digest(b)
		return filepath.Join(f.objects, tenant, "sha256", d[:2], d)
	}
	// The 24 hour 5 minute age rule cannot pass in real time here.
	old := time.Now().Add(-48 * time.Hour)
	for _, b := range [][]byte{replaced, current} {
		if err := os.Chtimes(local(b), old, old); err != nil {
			t.Fatal(err)
		}
	}
	f.worker()
	inventory := f.inventory("cli-bucket-inventory")
	reason := "remove bytes replaced by a snapshot redeploy"
	code, raw := f.request("POST", "/api/v1/maintenance/cas-reclamations", "", map[string]any{"inventory": inventory, "reason": reason, "dry_run": true})
	var preview struct {
		Entries []struct {
			Digest string `json:"digest"`
		} `json:"entries"`
		Digest string `json:"preview_digest"`
	}
	if code != 0 || json.Unmarshal(raw, &preview) != nil || len(preview.Entries) != 1 || preview.Entries[0].Digest != crypt.Digest(replaced) {
		t.Fatal("CLI preview did not select exactly the replaced snapshot bytes", string(raw))
	}
	code, admitted := f.request("POST", "/api/v1/maintenance/cas-reclamations", "cli-bucket-apply", map[string]any{"inventory": inventory, "reason": reason, "dry_run": false, "preview_digest": preview.Digest})
	if code != 0 {
		t.Fatal("CLI apply", string(admitted))
	}
	if final := f.wait(f.job(admitted)); !strings.Contains(string(final), `"result":"removed"`) {
		t.Fatal("unexpected reclamation job view", string(final))
	}
	if _, err := os.Lstat(local(replaced)); !os.IsNotExist(err) {
		t.Fatal("replaced snapshot bytes are still present locally", err)
	}
	if code := bucketCopy(replaced); code != "404" {
		t.Fatal("the separate worker left the reclaimed bytes in the bucket", code)
	}
	if code := bucketCopy(current); code != "200" {
		t.Fatal("the current snapshot's bucket copy was removed", code)
	}
	if code, raw := f.hosted(http.MethodGet, jar, nil); code != 200 || !bytes.Equal(raw, current) {
		t.Fatal("current snapshot did not survive reclamation", code)
	}
	_ = first
}

// workerObjectStoreArgs gives a worker process the registry's object store.
func workerObjectStoreArgs(configFile string) []string {
	return []string{"--object-store-config", configFile}
}
