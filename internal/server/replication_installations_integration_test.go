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
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Replication between two installations: each has its own database, object
// store and address, and both name their tenant the same. Installation B
// pulls installation A's generic and npm repositories over HTTP with a
// reader credential of A's; stock curl and npm consume B's replicas with
// A's exact bytes. Credentials do not cross installations, a denial at A
// withdraws the artifact at B on the next pass, a cycle across the two
// installations is refused as a loop, and A pushes a repository to a push
// replica on B with B's administrator credential.
// npmReplicationListeners puts the source where stock npm can name it. npm
// looks names up with ADDRCONFIG, so on a host without a routable IPv6
// address localhost never means ::1 and a publication would reach the
// replica instead. Linux answers on all of 127.0.0.0/8, so the source there
// has its own IPv4 loopback address at the same project-owned port. macOS has
// only 127.0.0.1 and ::1.
func npmReplicationListeners(t *testing.T) (net.Listener, net.Listener, string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		source, replica := replicationListeners(t, true)
		return source, replica, "::1/128"
	}
	replica, _ := replicationListeners(t, false)
	source, err := net.Listen("tcp4", "127.0.0.2:38443")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = source.Close() })
	return source, replica, "127.0.0.2/32"
}

func TestReplicationAcrossTwoInstallationsWithStockClients(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock node is required; integration never silently skips", err)
	}
	ctx := context.Background()
	type installation struct {
		s            *Server
		db           string
		admin        store.Identity
		owner, base  string
		reader, feed string
	}
	provision := func(dsn, tenant, actor, role string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, dsn, tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	install := func(listener net.Listener, peer string) installation {
		t.Helper()
		s, d, owner, admin := schemaServer(t)
		s.PrivateUpstreamNetworks = []string{peer}
		in := installation{s: s, db: d.OwnerDSN, admin: admin, owner: owner, base: "http://" + listener.Addr().String()}
		in.reader = provision(d.OwnerDSN, admin.Tenant, "consumer", "reader")
		in.feed = provision(d.OwnerDSN, admin.Tenant, "replication-feed", "reader")
		s.PublicURL = in.base
		server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
		server.Start()
		t.Cleanup(server.Close)
		return in
	}
	source, replica, sourceNetwork := npmReplicationListeners(t)
	a, b := install(source, "127.0.0.1/32"), install(replica, sourceNetwork)
	if a.admin.Tenant != b.admin.Tenant || a.db == b.db {
		t.Fatal("the installations must share a tenant name and nothing else")
	}
	b.s.UpstreamCredentials[b.admin.Tenant+"/a-feed"] = UpstreamCredential{Value: a.feed, AllowedURL: a.base + "/api/v1/repositories/"}
	a.s.UpstreamCredentials[a.admin.Tenant+"/b-push"] = UpstreamCredential{Value: b.owner, AllowedURL: b.base + "/api/v1/repositories/"}
	feed := func(repo string) *store.ReplicationSettings {
		return &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
			Source: upstream.Config{URL: a.base + "/api/v1/repositories/" + repo + "/replication/", Networks: b.s.PrivateUpstreamNetworks, CredentialRef: "a-feed"}}
	}
	mavenRepositories(t, a.s, a.admin, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "npmpkgs", Format: "npm", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, b.s, b.admin, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant", Settings: store.RepositorySettings{Replication: feed("files")}},
		store.Repository{Name: "npmpkgs", Format: "npm", Mode: "hosted", Access: "tenant", Settings: store.RepositorySettings{Replication: feed("npmpkgs")}})
	private := t.TempDir()
	calls := 0
	curlRun := func(token, method, url string, body []byte) (int, []byte) {
		t.Helper()
		calls++
		header := filepath.Join(private, "header-"+strconv.Itoa(calls))
		os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0600)
		args := []string{"--silent", "--noproxy", "*", "--max-time", "60", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + header, "--request", method}
		if body != nil {
			file := filepath.Join(private, "body-"+strconv.Itoa(calls))
			os.WriteFile(file, body, 0600)
			args = append(args, "--upload-file", file)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, url)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		cmd.Run()
		text := out.Bytes()
		n := bytes.LastIndexByte(text, '\n')
		if n < 0 {
			return 0, text
		}
		code, _ := strconv.Atoi(string(text[n+1:]))
		return code, text[:n]
	}
	files := map[string][]byte{"tools/one.bin": bytes.Repeat([]byte("installation a\n"), 5000), "tools/two.bin": bytes.Repeat([]byte("second file\n"), 7000)}
	for path, body := range files {
		if code, out := curlRun(a.owner, "PUT", a.base+"/r/files/"+path, body); code != 201 {
			t.Fatal("publish to A", path, code, string(out))
		}
	}
	npmRuns := 0
	npmRun := func(registry, token, dir string, args ...string) (string, error) {
		t.Helper()
		// npm 11 resolves the brackets in an IPv6 registry as part of
		// the hostname. Where the source is on IPv6, use localhost for it
		// and pin Node to IPv6 so a failed publish cannot fall back to
		// the replica.
		registry = strings.Replace(registry, "http://[::1]:38443/", "http://localhost:38443/", 1)
		npmRuns++
		home := filepath.Join(private, "npm-home", strconv.Itoa(npmRuns))
		os.MkdirAll(home, 0700)
		rc := filepath.Join(home, ".npmrc")
		os.WriteFile(rc, []byte("registry="+registry+"\n"+strings.TrimPrefix(registry, "http:")+":_authToken="+token+"\nfund=false\naudit=false\nupdate-notifier=false\n"), 0600)
		var out bytes.Buffer
		timeout, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(timeout, npm, append(args, "--registry", registry, "--userconfig", rc, "--cache", filepath.Join(home, "cache"), "--ignore-scripts", "--fetch-retries=0")...)
		cmd.Env = []string{"PATH=" + filepath.Dir(npm) + ":" + filepath.Dir(node) + ":/usr/bin:/bin", "HOME=" + home, "NO_PROXY=*", "no_proxy=*", "NPM_CONFIG_UPDATE_NOTIFIER=false", "NODE_OPTIONS=--dns-result-order=ipv6first --no-network-family-autoselection"}
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		err := cmd.Run()
		return strings.ReplaceAll(out.String(), token, "[redacted]"), err
	}
	pkg := func(name, dependency, body string) string {
		dir := filepath.Join(private, "src", name)
		manifest := map[string]any{"name": name, "version": "1.0.0", "main": "index.js", "license": "MIT", "description": "cratectl installation fixture"}
		if dependency != "" {
			manifest["dependencies"] = map[string]string{dependency: "^1.0.0"}
		}
		raw, _ := json.Marshal(manifest)
		os.MkdirAll(dir, 0700)
		os.WriteFile(filepath.Join(dir, "package.json"), raw, 0600)
		os.WriteFile(filepath.Join(dir, "index.js"), []byte(body), 0600)
		return dir
	}
	for _, dir := range []string{pkg("installation-words", "", "module.exports = 'Hello from installation A';\n"),
		pkg("installation-greeter", "installation-words", "module.exports = () => require('installation-words');\n")} {
		if out, err := npmRun(a.base+"/npm/npmpkgs/", a.owner, dir, "publish"); err != nil {
			t.Fatal("npm publish to A", err, out)
		}
	}
	pass := func(in installation, repo, operation string) map[string]float64 {
		t.Helper()
		w := mavenHTTP(t, in.s, in.owner, "POST", "/api/v1/repositories/"+repo+"/replication/"+operation, "")
		var out struct {
			Complete bool               `json:"complete"`
			Failure  string             `json:"failure"`
			Outcomes map[string]float64 `json:"outcomes"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Complete || out.Failure != "" {
			t.Fatal("replication", operation, repo, w.Code, w.Body.String())
		}
		return out.Outcomes
	}
	if got := pass(b, "files", "run"); got["copied"] != 2 {
		t.Fatal("generic pass", got)
	}
	if got := pass(b, "npmpkgs", "run"); got["copied"] != 2 {
		t.Fatal("npm pass", got)
	}
	for path, body := range files {
		if code, out := curlRun(b.reader, "GET", b.base+"/r/files/"+path, nil); code != 200 || !bytes.Equal(out, body) {
			t.Fatal("curl from B", path, code, len(out))
		}
	}
	app := filepath.Join(private, "app")
	os.MkdirAll(app, 0700)
	os.WriteFile(filepath.Join(app, "package.json"), []byte(`{"name":"app","version":"1.0.0","private":true}`), 0600)
	if out, err := npmRun(b.base+"/npm/npmpkgs/", b.reader, app, "install", "installation-greeter"); err != nil {
		t.Fatal("npm install from B", err, out)
	}
	// Inspect both installed packages without executing any downloaded code.
	for _, name := range []string{"installation-greeter", "installation-words"} {
		for _, file := range []string{"package.json", "index.js"} {
			expected := mustRead(t, filepath.Join(private, "src", name, file))
			got := mustRead(t, filepath.Join(app, "node_modules", name, file))
			if !bytes.Equal(expected, got) {
				t.Fatal("replicated package changed", name, file)
			}
		}
	}
	// Each installation's credentials are its own.
	if code, _ := curlRun(a.reader, "GET", b.base+"/r/files/tools/one.bin", nil); code != 401 {
		t.Fatal("A's credential was accepted by B", code)
	}
	if code, _ := curlRun(b.reader, "GET", a.base+"/r/files/tools/one.bin", nil); code != 401 {
		t.Fatal("B's credential was accepted by A", code)
	}
	if code, _ := curlRun(b.owner, "PUT", b.base+"/r/files/tools/three.bin", []byte("local")); code != 405 {
		t.Fatal("a replica accepted a local upload", code)
	}
	// A denial at A withdraws the file at B on the next pass.
	if err := a.s.DB.Tx(ctx, a.admin, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, a.admin, "files", "tools/two.bin", crypt.Digest(files["tools/two.bin"]), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := pass(b, "files", "run"); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if code, _ := curlRun(b.reader, "GET", b.base+"/r/files/tools/two.bin", nil); code == 200 {
		t.Fatal("B served a file denied at A")
	}
	// A mirrors B's replica; pointing B's replica at that mirror closes a
	// cycle across the installations, which B refuses as a loop while it
	// keeps serving its copy.
	a.s.UpstreamCredentials[a.admin.Tenant+"/b-feed"] = UpstreamCredential{Value: b.feed, AllowedURL: b.base + "/api/v1/repositories/"}
	mavenRepositories(t, a.s, a.admin, store.Repository{Name: "mirror", Format: "generic", Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
			Source: upstream.Config{URL: b.base + "/api/v1/repositories/files/replication/", Networks: a.s.PrivateUpstreamNetworks, CredentialRef: "b-feed"}}}})
	if got := pass(a, "mirror", "run"); got["copied"] != 1 {
		t.Fatal("mirror of B's replica", got)
	}
	settings, _ := json.Marshal(store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
		Source: upstream.Config{URL: a.base + "/api/v1/repositories/mirror/replication/", Networks: b.s.PrivateUpstreamNetworks, CredentialRef: "a-feed"}}})
	if err := b.s.DB.Tx(ctx, b.admin, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE cratectl.repositories SET settings=$2 WHERE name=$1`, "files", settings)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w := mavenHTTP(t, b.s, b.owner, "POST", "/api/v1/repositories/files/replication/run", "")
	var looped struct {
		Complete bool               `json:"complete"`
		Failure  string             `json:"failure"`
		Outcomes map[string]float64 `json:"outcomes"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &looped) != nil || looped.Failure != "replication_loop" || looped.Complete || len(looped.Outcomes) != 0 {
		t.Fatal("a cycle across installations", w.Code, w.Body.String())
	}
	if code, out := curlRun(b.reader, "GET", b.base+"/r/files/tools/one.bin", nil); code != 200 || !bytes.Equal(out, files["tools/one.bin"]) {
		t.Fatal("B's copy after the refused loop", code, len(out))
	}
	// A pushes a repository to a push replica on B.
	mavenRepositories(t, b.s, b.admin, store.Repository{Name: "inbound", Format: "generic", Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Mode: "push", IntervalSeconds: 300, Deletion: "mirror"}}})
	mavenRepositories(t, a.s, a.admin, store.Repository{Name: "inbound", Format: "generic", Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{ReplicationPush: &store.ReplicationPush{IntervalSeconds: 300,
			Target: upstream.Config{URL: b.base + "/api/v1/repositories/inbound/replication/", Networks: a.s.PrivateUpstreamNetworks, CredentialRef: "b-push"}}}})
	pushed := bytes.Repeat([]byte("pushed between installations\n"), 3000)
	if code, out := curlRun(a.owner, "PUT", a.base+"/r/inbound/release/app.bin", pushed); code != 201 {
		t.Fatal("publish to A for push", code, string(out))
	}
	if got := pass(a, "inbound", "push"); got["copied"] != 1 {
		t.Fatal("push pass", got)
	}
	if code, out := curlRun(b.reader, "GET", b.base+"/r/inbound/release/app.bin", nil); code != 200 || !bytes.Equal(out, pushed) {
		t.Fatal("curl the pushed file from B", code, len(out))
	}
}
