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
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// An administrator gives actors path-selected access to a restricted
// repository. With stock curl a selected reader reads only matching paths and
// a selected writer uploads only below its writable selector. Selected access
// never reveals the repository through listings, and search shows only the
// selected paths. Path tricks and
// other repositories are refused, owners can manage selectors, an invalid
// selector is rejected, and revoking the selectors removes access.
func TestPathSelectorsScopeRestrictedRepositoryAccessWithCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "selectors-other")
	defer done()
	ctx := context.Background()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "vault", Format: "generic", Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "other", Format: "generic", Mode: "hosted", Access: "restricted"})
	for path, body := range map[string]string{"com/acme/app/1.0/app.jar": "acme app\n", "com/acme/lib/1.0/lib.jar": "acme lib\n", "com/secret/core/1.0/core.jar": "secret core\n", "readme.txt": "readme\n"} {
		mavenPut(t, p.s, p.sourceOwner, "vault", path, body)
	}
	mavenPut(t, p.s, p.sourceOwner, "other", "com/acme/app/1.0/app.jar", "other app\n")
	provision := func(actor, role string) string {
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, p.ownerDSN, p.source.Tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	reader, writer, owner := provision("acme-reader", "reader"), provision("acme-writer", "writer"), provision("vault-owner", "writer")
	private := t.TempDir()
	calls := 0
	call := func(token, method, target, body string, upload ...string) (int, string) {
		t.Helper()
		calls++
		header := filepath.Join(private, "h"+strconv.Itoa(calls))
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: selectors-"+strconv.Itoa(calls)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--path-as-is", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + header, "--request", method}
		if body != "" {
			args = append(args, "--header", "Content-Type: application/json", "--data", body)
		}
		if len(upload) == 1 {
			file := filepath.Join(private, "upload"+strconv.Itoa(calls))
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
	setSelectors := func(token, actor, selectors string) int {
		code, _ := call(token, "PUT", "/api/v1/repositories/vault/selectors", `{"actor": "`+actor+`", "selectors": `+selectors+`}`)
		return code
	}
	if code, _ := call(reader, "GET", "/r/vault/com/acme/app/1.0/app.jar", ""); code != 403 && code != 404 {
		t.Fatal("an ungranted reader read a restricted repository", code)
	}
	if code := setSelectors(writer, "acme-writer", `[{"selector": "com/", "write": true}]`); code != 403 {
		t.Fatal("a writer granted itself selectors", code)
	}
	for _, bad := range []string{`[{"selector": "/com/acme/"}]`, `[{"selector": "com/../secret/"}]`, `[{"selector": "com/*/"}]`} {
		if code := setSelectors(p.sourceOwner, "acme-reader", bad); code < 400 {
			t.Fatal("an invalid selector was accepted", bad, code)
		}
	}
	if code := setSelectors(p.sourceOwner, "acme-reader", `[{"selector": "com/acme/", "write": false}, {"selector": "readme.txt", "write": false}]`); code != 200 {
		t.Fatal("set reader selectors", code)
	}
	// Owners manage selectors on repositories they own.
	if code, _ := call(p.sourceOwner, "PUT", "/api/v1/repositories/vault/owners", `{"owners": ["vault-owner"]}`); code != 200 {
		t.Fatal("owners", code)
	}
	if code := setSelectors(owner, "acme-writer", `[{"selector": "com/acme/app/", "write": true}, {"selector": "com/acme/", "write": false}]`); code != 200 {
		t.Fatal("an owner set selectors", code)
	}
	if code, body := call(owner, "GET", "/api/v1/repositories/vault/selectors?actor=acme-writer", ""); code != 200 || !strings.Contains(body, `"com/acme/app/"`) {
		t.Fatal("read selectors", code, body)
	}

	// The selected reader reads matching paths only.
	for target, want := range map[string]int{"/r/vault/com/acme/app/1.0/app.jar": 200, "/r/vault/com/acme/lib/1.0/lib.jar": 200, "/r/vault/readme.txt": 200,
		"/r/vault/com/secret/core/1.0/core.jar": 403, "/r/vault/com/acme/../secret/core/1.0/core.jar": 403, "/r/vault/com/acmeish/x.jar": 403, "/r/other/com/acme/app/1.0/app.jar": 403} {
		if code, body := call(reader, "GET", target, ""); code != want && !(want == 403 && code == 404) {
			t.Fatal("selected read", target, code, want, body)
		}
	}
	if _, body := call(reader, "GET", "/r/vault/com/acme/app/1.0/app.jar", ""); body != "acme app\n" {
		t.Fatal("selected bytes", body)
	}
	// Selected access reveals nothing through listings or pages, and search
	// finds selected paths only.
	if code, body := call(reader, "GET", "/api/v1/repositories", ""); code != 200 || strings.Contains(body, `"vault"`) {
		t.Fatal("listing revealed a selected repository", code, body)
	}
	if code, _ := call(reader, "GET", "/api/v1/repositories/vault/artifacts", ""); code == 200 {
		t.Fatal("artifact pages served to a selected reader")
	}
	if code, body := call(reader, "GET", "/api/v1/search?q=jar", ""); code != 200 || !strings.Contains(body, `"com/acme/app/1.0/app.jar"`) || !strings.Contains(body, `"com/acme/lib/1.0/lib.jar"`) ||
		strings.Contains(body, "secret") || strings.Contains(body, `"other"`) {
		t.Fatal("search did not follow the selectors", code, body)
	}
	// The reader cannot upload; the writer uploads only below its writable selector.
	if code, _ := call(reader, "PUT", "/r/vault/com/acme/app/2.0/app.jar", "", "reader app\n"); code < 400 {
		t.Fatal("a selected reader uploaded", code)
	}
	if code, _ := call(writer, "PUT", "/r/vault/com/acme/app/2.0/app.jar", "", "writer app\n"); code != 201 && code != 200 {
		t.Fatal("selected writer upload", code)
	}
	if code, _ := call(writer, "PUT", "/r/vault/com/acme/lib/2.0/lib.jar", "", "writer lib\n"); code != 403 {
		t.Fatal("a writer uploaded below a read-only selector", code)
	}
	if code, _ := call(writer, "GET", "/r/vault/com/acme/lib/1.0/lib.jar", ""); code != 200 {
		t.Fatal("writer read below a read-only selector", code)
	}
	if code, _ := call(writer, "PUT", "/r/vault/com/secret/core/2.0/core.jar", "", "nope\n"); code != 403 {
		t.Fatal("a writer uploaded outside its selectors", code)
	}
	// A repository grant and selectors combine: a revoked grant leaves the
	// selectors in force, and a read grant still writes below a writable
	// selector but nowhere else.
	grant := func(actor, rights string) {
		t.Helper()
		if code, body := call(p.sourceOwner, "PUT", "/api/v1/repositories/vault/grants", `{"actor": "`+actor+`", `+rights+`}`); code != 200 {
			t.Fatal("grant", actor, rights, code, body)
		}
	}
	grant("acme-reader", `"read": true, "write": false`)
	if code, _ := call(reader, "GET", "/r/vault/com/secret/core/1.0/core.jar", ""); code != 200 {
		t.Fatal("a granted reader could not read", code)
	}
	grant("acme-reader", `"read": false, "write": false`)
	if code, _ := call(reader, "GET", "/r/vault/com/acme/app/1.0/app.jar", ""); code != 200 {
		t.Fatal("a revoked grant disabled the reader's selectors", code)
	}
	if code, _ := call(reader, "GET", "/r/vault/com/secret/core/1.0/core.jar", ""); code != 403 && code != 404 {
		t.Fatal("a revoked grant still read", code)
	}
	grant("acme-writer", `"read": true, "write": false`)
	if code, _ := call(writer, "PUT", "/r/vault/com/acme/app/3.0/app.jar", "", "writer app 3\n"); code != 201 && code != 200 {
		t.Fatal("a read grant blocked a writable selector", code)
	}
	if code, _ := call(writer, "PUT", "/r/vault/com/secret/core/3.0/core.jar", "", "nope\n"); code != 403 {
		t.Fatal("a read grant wrote outside its writable selector", code)
	}
	grant("acme-writer", `"read": false, "write": false`)
	// Revocation removes access.
	if code := setSelectors(p.sourceOwner, "acme-reader", `[]`); code != 200 {
		t.Fatal("revoke", code)
	}
	if code, _ := call(reader, "GET", "/r/vault/com/acme/app/1.0/app.jar", ""); code != 403 && code != 404 {
		t.Fatal("a revoked reader still read", code)
	}
	// Another tenant cannot see or manage these selectors.
	if code, _ := call(p.replicaAdmin, "GET", "/api/v1/repositories/vault/selectors?actor=acme-writer", ""); code != 404 {
		t.Fatal("another tenant read selectors", code)
	}
}

// A format-aware selector: in a restricted Maven repository, a reader's one
// selector is the expression format == "maven" and coordinate.groupId ==
// "com.acme". Stock Maven resolves com.acme:app:1.0 through it and cannot
// resolve com.other:lib:1.0, and the artifact's maven-metadata.xml is read
// through the same coordinates. A writer's path expression lets it deploy
// only jars of com.acme:app. Selectors naming unknown attributes or with
// unbalanced expressions are refused.
func TestExpressionSelectorsScopeMavenCoordinatesWithStockMaven(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	mvn := filepath.Join(root, ".cache/apache-maven-3.10.0/bin/mvn")
	java := filepath.Join(root, ".cache/jdk-21.0.13+9/Contents/Home")
	if _, err := os.Stat(filepath.Join(java, "bin/java")); err != nil {
		java = os.Getenv("JAVA_HOME")
	}
	if _, err := os.Stat(mvn); err != nil {
		t.Fatal("pinned stock Maven 3.10.0 is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "csel-other")
	defer done()
	ctx := context.Background()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "maven-vault", Format: "maven", Mode: "hosted", Access: "restricted"})
	pom := func(group, artifact string) string {
		return "<project><modelVersion>4.0.0</modelVersion><groupId>" + group + "</groupId><artifactId>" + artifact + "</artifactId><version>1.0</version></project>\n"
	}
	for path, body := range map[string]string{
		"com/acme/app/1.0/app-1.0.pom": pom("com.acme", "app"), "com/acme/app/1.0/app-1.0.jar": "acme app\n",
		"com/acme/app/maven-metadata.xml": "<metadata><groupId>com.acme</groupId><artifactId>app</artifactId><versioning><versions><version>1.0</version></versions></versioning></metadata>\n",
		"com/other/lib/1.0/lib-1.0.pom":   pom("com.other", "lib"), "com/other/lib/1.0/lib-1.0.jar": "other lib\n",
	} {
		mavenPut(t, p.s, p.sourceOwner, "maven-vault", path, body)
	}
	provision := func(actor, role string) string {
		token, err := crypt.Token()
		if err == nil {
			err = store.Provision(ctx, p.ownerDSN, p.source.Tenant, actor, role, token, time.Now().Add(time.Hour))
		}
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	reader, writer := provision("csel-reader", "reader"), provision("csel-writer", "writer")
	selectors := func(actor string, selectors []map[string]any) int {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"actor": actor, "selectors": selectors})
		return mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/repositories/maven-vault/selectors", string(body), "Content-Type", "application/json", "Idempotency-Key", "csel-"+actor+"-"+strconv.FormatInt(time.Now().UnixNano(), 36)).Code
	}
	for _, bad := range []string{`csel:coordinate.packageScope == "acme"`, `csel:(format == "maven"`, `csel:format = "maven"`} {
		if code := selectors("csel-reader", []map[string]any{{"selector": bad}}); code < 400 {
			t.Fatal("an invalid expression selector was accepted", bad, code)
		}
	}
	if code := selectors("csel-reader", []map[string]any{{"selector": `csel:format == "maven" and coordinate.groupId == "com.acme"`, "write": false}}); code != 200 {
		t.Fatal("set the reader's expression selector", code)
	}
	if code := selectors("csel-writer", []map[string]any{{"selector": `csel:path =~ "/com/acme/app/[^/]+/app-[^/]+\\.jar"`, "write": true}}); code != 200 {
		t.Fatal("set the writer's expression selector", code)
	}
	get := func(token, path string) int {
		return mavenHTTP(t, p.s, token, "GET", "/r/maven-vault/"+path, "").Code
	}
	for path, want := range map[string]int{"com/acme/app/1.0/app-1.0.jar": 200, "com/acme/app/maven-metadata.xml": 200, "com/other/lib/1.0/lib-1.0.jar": 403} {
		if code := get(reader, path); code != want && !(want == 403 && code == 404) {
			t.Fatal("selected read", path, code, want)
		}
	}
	if code := mavenHTTP(t, p.s, writer, "PUT", "/r/maven-vault/com/acme/app/2.0/app-2.0.jar", "acme app 2\n", "Idempotency-Key", "csel-jar").Code; code != 201 {
		t.Fatal("the writer's expression did not allow its jar", code)
	}
	if code := mavenHTTP(t, p.s, writer, "PUT", "/r/maven-vault/com/acme/app/2.0/app-2.0.pom", pom("com.acme", "app"), "Idempotency-Key", "csel-pom").Code; code != 403 && code != 404 {
		t.Fatal("the writer deployed a file its expression does not match", code)
	}

	// Stock Maven resolves through the reader's coordinates.
	work := t.TempDir()
	settings := filepath.Join(work, "settings.xml")
	if err := os.WriteFile(settings, []byte("<settings><servers><server><id>cratectl</id><username>token</username><password>"+reader+"</password></server></servers></settings>"), 0600); err != nil {
		t.Fatal(err)
	}
	mirror := mavenCentralMirror(t, work)
	plugins := filepath.Join(root, ".cache/cratectl-maven-replication-m2")
	resolve := func(coordinate string) (string, error) {
		local := filepath.Join(work, "m2-"+strings.ReplaceAll(coordinate, ":", "-"))
		if err := os.CopyFS(local, os.DirFS(plugins)); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(mvn, append(append([]string{"-B", "-ntp", "-C", "-s", settings, "-Dmaven.repo.local=" + local}, mirror...),
			"org.apache.maven.plugins:maven-dependency-plugin:3.8.1:get", "-Dartifact="+coordinate, "-DremoteRepositories=cratectl::default::"+p.base+"/r/maven-vault/", "-Dtransitive=false")...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = work, &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + work, "JAVA_HOME=" + java, "NO_PROXY=127.0.0.1", "MAVEN_OPTS=-Djava.net.useSystemProxies=false"}
		err := cmd.Run()
		return out.String(), err
	}
	if out, err := resolve("com.acme:app:1.0"); err != nil {
		t.Fatal("stock Maven resolution through the expression selector", err, out)
	}
	if out, err := resolve("com.other:lib:1.0"); err == nil {
		t.Fatal("stock Maven resolved an artifact outside the expression", out)
	}
}

// Keep a real download waiting on its upstream while an administrator
// changes the group, the member or the digest decision. The client should
// see the current decision before any bytes leave the daemon.
func TestContentSelectorsAcrossGroupChangesAndDaemonRestartWithCurl(t *testing.T) {
	const tenant, actor = "selector-restart", "selected-reader"
	const proxy, hosted, group = "cratectl-selected-origin", "cratectl-selected-hosted", "cratectl-selected-group"
	const path, first, second = "public/widget.txt", "origin widget\n", "hosted widget\n"
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal(err)
	}
	f := newReclaimProcesses(t, tenant)
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(t.Context(), f.database.OwnerDSN, tenant, actor, "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	header := filepath.Join(f.private, "reader.header")
	if err := os.WriteFile(header, []byte("Authorization: Bearer "+reader+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp6", "[::1]:38443")
	if err != nil {
		t.Fatal(err)
	}
	var hold atomic.Bool
	waiting := make(chan chan struct{}, 1)
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/files/"+path || r.Method != "GET" {
			t.Error("unexpected origin request", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		if hold.Swap(false) {
			resume := make(chan struct{})
			waiting <- resume
			select {
			case <-resume:
			case <-r.Context().Done():
				return
			case <-time.After(15 * time.Second):
				t.Error("timed out awaiting policy change")
				return
			}
		}
		_, _ = w.Write([]byte(first))
	})}}
	origin.Start()
	defer origin.Close()
	process := f.serve("selectors-before")
	for _, repo := range []store.Repository{
		{Name: proxy, Format: "generic", Mode: "proxy", Access: "restricted", Settings: store.RepositorySettings{
			Upstream: &upstream.Config{URL: origin.URL + "/files/", Networks: []string{"::1/128"}},
			Cache:    store.CacheSettings{FreshSeconds: 600, NegativeSeconds: 1}}},
		{Name: hosted, Format: "generic", Mode: "hosted", Access: "restricted"},
		{Name: group, Format: "generic", Mode: "group", Access: "restricted", Settings: store.RepositorySettings{Members: []string{proxy, hosted}}},
	} {
		if code, out := f.request("POST", "/api/v1/repositories", "create-"+repo.Name, repo); code != 0 {
			t.Fatal("create", repo.Name, string(out))
		}
	}
	if code, _ := f.hosted("PUT", "/r/"+hosted+"/"+path, []byte(second)); code != 201 {
		t.Fatal("hosted publication", code)
	}
	seq := 0
	put := func(repo, operation string, payload any) {
		t.Helper()
		seq++
		if code, out := f.request("PUT", "/api/v1/repositories/"+repo+"/"+operation, "selector-edit-"+strconv.Itoa(seq), payload); code != 0 {
			t.Fatal(repo, operation, string(out))
		}
	}
	selectPaths := func(repo string, paths ...string) {
		t.Helper()
		grants := []store.PathSelector{}
		for _, p := range paths {
			grants = append(grants, store.PathSelector{Selector: p})
		}
		put(repo, "selectors", map[string]any{"actor": actor, "selectors": grants})
	}
	decide := func(decision string) {
		t.Helper()
		put(proxy, "decisions", map[string]string{"path": path, "digest": crypt.Digest([]byte(first)), "decision": decision})
	}
	read := func(repo string, want int, body string, change func()) {
		t.Helper()
		args := []string{"--silent", "--noproxy", "*", "--max-time", "20", "--header", "@" + header, "--write-out", "\n%{http_code}"}
		if change != nil {
			hold.Store(true)
			args = append(args, "--header", "Cache-Control: no-cache")
		}
		cmd := exec.CommandContext(t.Context(), curl, append(args, f.url()+"/r/"+repo+"/"+path)...)
		cmd.Env = []string{"HOME=" + f.private, "PATH=/usr/bin:/bin"}
		var out bytes.Buffer
		cmd.Stdout = &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		if change != nil {
			select {
			case resume := <-waiting:
				func() { defer close(resume); change() }()
			case err := <-done:
				t.Fatal("transfer ended before the change", err, out.String())
			case <-time.After(10 * time.Second):
				t.Fatal("origin never received the request")
			}
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		raw := out.String()
		split := strings.LastIndexByte(raw, '\n')
		if split < 0 || raw[split+1:] != strconv.Itoa(want) || want == 200 && raw[:split] != body ||
			want != 200 && (strings.Contains(raw, first) || strings.Contains(raw, second)) {
			t.Fatalf("GET %s expected %d, got %.500s", repo, want, raw)
		}
	}
	const expression = `csel:format == "generic" and path =^ "/public/"`
	selectPaths(group, expression)
	selectPaths(hosted, path)
	// The selected hosted member cannot substitute for an inaccessible proxy.
	read(group, 403, "", nil)
	selectPaths(proxy, "public/")
	read(group, 200, first, nil)
	read(group, 403, "", func() { selectPaths(group) })
	read(proxy, 200, first, nil)
	selectPaths(group, expression)
	read(group, 403, "", func() { decide("denied") })
	read(group, 403, "", nil)
	decide("allowed")
	read(group, 200, first, nil)
	read(group, 503, "", func() {
		put(group, "configuration", store.ConfigurationRequest{Settings: &store.RepositorySettings{Members: []string{hosted}}, Reason: "Serve the local member"})
	})
	read(group, 200, second, nil)
	selectPaths(hosted)
	read(group, 403, "", nil)
	stopProcess(t, process)
	f.serve("selectors-after")
	read(group, 403, "", nil)
	selectPaths(hosted, path)
	read(group, 200, second, nil)
	selectPaths(group)
	read(group, 403, "", nil)
	read(hosted, 200, second, nil)
}
