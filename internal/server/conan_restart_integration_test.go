//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/conanpkg"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock conan against a real cratectld process: an upload of a recipe file
// cut off midway leaves no revision of that version; after a full upload the
// daemon is killed and restarted, and stock conan installs both versions
// with their packaged files, and the same package through a group as
// before the restart.
func TestConanSurviveDaemonRestartAndInterruptedUpload(t *testing.T) {
	conan, err := exec.LookPath("conan")
	if err != nil {
		t.Fatal("stock conan is required; integration never silently skips", err)
	}
	const tenant, repo = "conan-process", "conan"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-conan")
	if code, out := f.request("POST", "/api/v1/repositories", "conan-process-repository", map[string]any{"name": repo, "format": "conan", "mode": "hosted"}); code != 0 {
		t.Fatal("create the Conan repository", string(out))
	}
	if code, out := f.request("POST", "/api/v1/repositories", "conan-process-group", map[string]any{"name": "conan-all", "format": "conan", "mode": "group",
		"settings": map[string]any{"members": []string{repo}}}); code != 0 {
		t.Fatal("create the Conan group", string(out))
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), f.database.OwnerDSN, tenant, "conan-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil || os.WriteFile(path, []byte(body), 0o600) != nil {
			t.Fatal("write", path, err)
		}
	}
	type client struct{ home, token string }
	newClient := func(name, token string) client {
		c := client{home: filepath.Join(private, name), token: token}
		write(filepath.Join(c.home, "profiles", "default"), "[settings]\nos=Linux\narch=x86_64\n")
		write(filepath.Join(c.home, "global.conf"), "core:non_interactive=True\n")
		return c
	}
	run := func(c client, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(conan, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(conan) + ":/usr/bin:/bin", "HOME=" + private, "CONAN_HOME=" + c.home, "NO_PROXY=*", "no_proxy=*",
			"NO_COLOR=1", "CONAN_LOGIN_USERNAME=cratectl", "CONAN_PASSWORD=" + c.token}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(c client, dir string, args ...string) string {
		t.Helper()
		out, err := run(c, dir, args...)
		if err != nil {
			t.Fatal("conan", args, err, out)
		}
		return out
	}
	publisher, consumer := newClient("publisher", f.admin), newClient("consumer", reader)
	// Group consumers resolve through the group alone, each with its own
	// cache: one before the restart, one after it.
	groupBefore, groupAfter := newClient("group-before", reader), newClient("group-after", reader)
	for _, c := range []client{groupBefore, groupAfter} {
		must(c, private, "remote", "add", "conan-all", reclaimPublicURL+"/conan/conan-all")
		if out, err := run(c, private, "remote", "remove", "conancenter"); err != nil && !strings.Contains(out, "not found") {
			t.Fatal("remove default remote", err, out)
		}
	}
	for _, c := range []client{publisher, consumer} {
		must(c, private, "remote", "add", repo, reclaimPublicURL+"/conan/"+repo)
		if out, err := run(c, private, "remote", "remove", "conancenter"); err != nil && !strings.Contains(out, "not found") {
			t.Fatal("remove default remote", err, out)
		}
	}
	recipe := func(version, text string) string {
		dir := filepath.Join(private, "recipes", "words-"+version)
		write(filepath.Join(dir, "conanfile.py"), `from conan import ConanFile
from conan.tools.files import save
import os

class Words(ConanFile):
    name = "words"
    version = "`+version+`"

    def package(self):
        save(self, os.path.join(self.package_folder, "share", "words.txt"), "`+text+`\n")
`)
		return dir
	}
	must(publisher, recipe("1.0", "hello 1.0"), "create", ".")
	must(publisher, private, "upload", "words/1.0", "-r", repo, "--confirm")

	// A recipe file upload cut off midway leaves no revision of 1.1.
	must(publisher, recipe("1.1", "hello 1.1"), "create", ".")
	var listed map[string]map[string]map[string]map[string]any
	if err := json.Unmarshal([]byte(must(publisher, private, "list", "words/1.1#*", "--format=json")), &listed); err != nil {
		t.Fatal("conan list", err)
	}
	revision := ""
	for rrev := range listed["Local Cache"]["words/1.1"]["revisions"] {
		revision = rrev
	}
	if len(revision) != 32 {
		t.Fatal("local recipe revision", listed)
	}
	conn, err := net.Dial("tcp", strings.TrimPrefix(reclaimPublicURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "PUT /conan/%s/v2/conans/words/1.1/_/_/revisions/%s/files/conanfile.py HTTP/1.1\r\nHost: 127.0.0.1:38443\r\nAuthorization: Bearer %s\r\nContent-Length: 4096\r\n\r\nfrom conan import ConanFile\n", repo, revision, f.admin)
	conn.Close()
	if out, err := run(consumer, private, "list", "words/1.1#*", "-r", repo); err == nil && strings.Contains(out, revision) {
		t.Fatal("an interrupted upload made a revision visible", out)
	}

	// A full upload; the group serves it; then the daemon restarts.
	must(publisher, private, "upload", "words/1.1", "-r", repo, "--confirm")
	deployThroughGroup := func(c client, name string) string {
		t.Helper()
		folder := filepath.Join(private, "group-deploy-"+name)
		if out, err := run(c, private, "install", "--requires=words/1.1", "-r", "conan-all", "--deployer=full_deploy", "--deployer-folder="+folder); err != nil {
			t.Fatal("install through the group", name, err, out)
		}
		got, err := os.ReadFile(filepath.Join(folder, "full_deploy", "host", "words", "1.1", "share", "words.txt"))
		if err != nil {
			t.Fatal("deployed file through the group", name, err)
		}
		return string(got)
	}
	if got := deployThroughGroup(groupBefore, "before"); got != "hello 1.1\n" {
		t.Fatal("the group before the restart", got)
	}
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-conan-restarted")
	for _, v := range []string{"1.0", "1.1"} {
		folder := filepath.Join(private, "deploy-"+v)
		if out, err := run(consumer, private, "install", "--requires=words/"+v, "-r", repo, "--deployer=full_deploy", "--deployer-folder="+folder); err != nil {
			t.Fatal("install after restart", v, err, out)
		}
		got, err := os.ReadFile(filepath.Join(folder, "full_deploy", "host", "words", v, "share", "words.txt"))
		if err != nil || string(got) != "hello "+v+"\n" {
			t.Fatal("deployed file after restart", v, err, string(got))
		}
	}
	// A fresh client resolves the same package through the group after the
	// restart.
	if got := deployThroughGroup(groupAfter, "after"); got != "hello 1.1\n" {
		t.Fatal("the group after the restart", got)
	}
}

// These inert fixtures use the same recipe revision for different builds.
// Nothing runs a package hook. Stock Conan downloads the stored package and
// we inspect the files in its own, initially empty, cache.
type conanFixtureFile struct {
	path, route string
	body        []byte
}

type conanFixture struct {
	name, recipe, id, revision, payload string
	files                               []conanFixtureFile
}

func newConanFixture(t *testing.T, name, payload string) conanFixture {
	t.Helper()
	ref := conanpkg.Reference{Name: name, Version: "1.0", User: "_", Channel: "_"}
	recipe := []byte("from conan import ConanFile\n\nclass Fixture(ConanFile):\n    name = \"" + name + "\"\n    version = \"1.0\"\n")
	info := []byte{}
	archive := tarGz(t, map[string]string{"share/message.txt": payload})
	manifest := func(lines string) ([]byte, string) {
		content := []byte("1796347336\n" + lines)
		m, err := conanpkg.ParseManifest(content)
		if err != nil {
			t.Fatal(err)
		}
		return content, m.Revision()
	}
	export, rrev := manifest("conanfile.py: " + conanpkg.TextSum(recipe) + "\n")
	pkg, prev := manifest("conaninfo.txt: " + conanpkg.TextSum(info) + "\nshare/message.txt: " + conanpkg.TextSum([]byte(payload)) + "\n")
	// A recipe with no settings, options or requirements has an empty
	// package ID input. Stock Conan can select it on any client platform.
	f := conanFixture{name: name, recipe: rrev, id: crypt.SHA1(info), revision: prev, payload: payload}
	base := "/v2/conans/" + name + "/1.0/_/_/revisions/" + rrev
	add := func(file string, body []byte, binary bool) {
		path, route := conanpkg.RecipePath(ref, rrev, file), base
		if binary {
			path = conanpkg.PackagePath(ref, rrev, f.id, prev, file)
			route += "/packages/" + f.id + "/revisions/" + prev
		}
		f.files = append(f.files, conanFixtureFile{path, route + "/files/" + file, body})
	}
	add(conanpkg.RecipeFile, recipe, false)
	add(conanpkg.ManifestFile, export, false)
	add(conanpkg.InfoFile, info, true)
	add(conanpkg.PackageArchive, archive, true)
	add(conanpkg.ManifestFile, pkg, true)
	add("metadata/logs/build.log", []byte("built "+payload), false)
	return f
}

func (f conanFixture) file(t *testing.T, name string) conanFixtureFile {
	t.Helper()
	for _, file := range f.files {
		if strings.HasSuffix(file.path, "/"+name) {
			return file
		}
	}
	t.Fatal("missing fixture file", name)
	return conanFixtureFile{}
}

func (f conanFixture) download(t *testing.T, remote, token string) {
	t.Helper()
	conan, err := exec.LookPath("conan")
	if err != nil {
		t.Fatal("stock conan is required", err)
	}
	home := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, conan, args...)
		cmd.Dir = home
		cmd.Env = []string{"PATH=" + filepath.Dir(conan) + ":/usr/bin:/bin", "HOME=" + home, "CONAN_HOME=" + filepath.Join(home, "cache"),
			"CONAN_LOGIN_USERNAME=cratectl", "CONAN_PASSWORD=" + token, "NO_PROXY=*", "no_proxy=*", "NO_COLOR=1", "PYTHONDONTWRITEBYTECODE=1"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatal("conan", args, err, strings.ReplaceAll(string(out), token, "[redacted]"))
		}
		return strings.TrimSpace(string(out))
	}
	t.Log("client", run("--version"))
	run("remote", "add", "cratectl-test", remote)
	profiles := filepath.Join(home, "cache", "profiles")
	if err := os.MkdirAll(profiles, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profiles, "default"), []byte("[settings]\nos=Linux\narch=x86_64\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("install", "--requires="+f.name+"/1.0", "-r", "cratectl-test", "--build=never", "--deployer=full_deploy")
	deployed := filepath.Join(home, "full_deploy", "host", f.name, "1.0", "share", "message.txt")
	if got, err := os.ReadFile(deployed); err != nil || string(got) != f.payload {
		t.Fatal("wrong deployed Conan package", err)
	}
	reference := f.name + "/1.0#" + f.recipe + ":" + f.id + "#" + f.revision
	run("download", reference, "-r", "cratectl-test", "--metadata=logs/*")
	dir := run("cache", "path", reference)
	got, err := os.ReadFile(filepath.Join(dir, "share", "message.txt"))
	if err != nil || string(got) != f.payload {
		t.Fatal("wrong package in fresh Conan cache", err)
	}
	folder := run("cache", "path", f.name+"/1.0#"+f.recipe, "--folder=metadata")
	if got, err := os.ReadFile(filepath.Join(folder, "logs", "build.log")); err != nil || string(got) != "built "+f.payload {
		t.Fatal("wrong recipe metadata in fresh Conan cache", err)
	}
}

func TestConanProxyServesCachedRevisionAcrossOfflineRestart(t *testing.T) {
	const tenant, hosted, proxy = "conan-restart", "cratectl-origin", "cratectl-cache"
	f := newReclaimProcesses(t, tenant)
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(t.Context(), f.database.OwnerDSN, tenant, "conan-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	process := f.serve("conan-proxy-before")
	// The IPv6 relay exposes the live hosted API to the IPv4 daemon as
	// an upstream. During the outage it serves only HTTP 503.
	listener, err := net.Listen("tcp6", "[::1]:38443")
	if err != nil {
		t.Fatal(err)
	}
	var offline atomic.Bool
	var requests, refused atomic.Int64
	relay := f.client(10 * time.Second)
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || !strings.HasPrefix(r.URL.Path, "/origin/v2/conans/") || r.Header.Get("Authorization") != "" {
			t.Error("unexpected Conan upstream request", r.Method, r.URL.Path)
			w.WriteHeader(400)
			return
		}
		if offline.Load() {
			refused.Add(1)
			w.WriteHeader(503)
			return
		}
		requests.Add(1)
		req, err := http.NewRequestWithContext(r.Context(), "GET", f.url()+"/conan/"+hosted+strings.TrimPrefix(r.URL.RequestURI(), "/origin"), nil)
		if err != nil {
			t.Error(err)
			w.WriteHeader(502)
			return
		}
		req.Header.Set("Authorization", "Bearer "+reader)
		resp, err := relay.Do(req)
		if err != nil {
			t.Error(err)
			w.WriteHeader(502)
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
	})}}
	origin.Start()
	defer origin.Close()
	for _, repo := range []store.Repository{
		{Name: hosted, Mode: "hosted", Format: store.ConanFormat, Access: "tenant"},
		{Name: proxy, Mode: "proxy", Format: store.ConanFormat, Access: "tenant", Settings: store.RepositorySettings{
			Upstream: &upstream.Config{URL: origin.URL + "/origin/", Networks: []string{"::1/128"}},
			Cache:    store.CacheSettings{FreshSeconds: 1, StaleSeconds: 600, NegativeSeconds: 1}}},
	} {
		if code, out := f.request("POST", "/api/v1/repositories", "create-"+repo.Name, repo); code != 0 {
			t.Fatal("create", repo.Name, string(out))
		}
	}
	item := newConanFixture(t, "words", "durable Conan package\n")
	for _, file := range item.files {
		if code, out := f.hosted("PUT", "/conan/"+hosted+file.route, file.body); code != 201 {
			t.Fatal("publish", file.path, code, string(out))
		}
	}
	remote := f.url() + "/conan/" + proxy
	item.download(t, remote, reader)
	if requests.Load() == 0 {
		t.Fatal("proxy did not contact its source")
	}
	db, err := store.Open(t.Context(), f.database.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	admin, err := db.Authenticate(t.Context(), f.admin)
	if err != nil {
		t.Fatal(err)
	}
	archive := item.file(t, conanpkg.PackageArchive)
	// Move only the fixture's cache deadlines so the checks do not depend
	// on whether a fresh client takes more than the two-second retry delay.
	deadline := func(query string, args ...any) {
		t.Helper()
		if err := db.Tx(t.Context(), admin, true, func(tx pgx.Tx) error {
			tag, err := tx.Exec(t.Context(), query, args...)
			if err == nil && tag.RowsAffected() == 0 {
				return fmt.Errorf("no matching retrieval")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	deadline("UPDATE cratectl.retrievals SET fresh_until='epoch' WHERE repository=$1", proxy)
	offline.Store(true)
	stopProcess(t, process)
	f.serve("conan-proxy-after")
	item.download(t, remote, reader)
	if refused.Load() == 0 {
		t.Fatal("client did not exercise the upstream outage")
	}
	t.Log("upstream requests served", requests.Load(), "refused", refused.Load())
	deadline(`UPDATE cratectl.retrievals SET fresh_until=clock_timestamp()+interval '1 minute'
WHERE repository=$1 AND path=$2 AND state='failed' AND last_error='transient_upstream_failure'`, proxy, archive.path)
	list := "/conan/" + proxy + strings.Split(archive.route, "/revisions/"+item.revision)[0] + "/revisions"
	checkList := func(want int) {
		t.Helper()
		code, body := f.hosted("GET", list, nil)
		if code != want || strings.Contains(string(body), item.revision) != (want == 200) {
			t.Fatal("package revision listing during outage", code, string(body))
		}
	}
	checkList(200)
	decide := func(decision string) {
		t.Helper()
		if code, _ := f.request("PUT", "/api/v1/repositories/"+proxy+"/decisions", decision+"-cached-build", map[string]string{
			"path": archive.path, "digest": crypt.Digest(archive.body), "decision": decision}); code != 0 {
			t.Fatal("set cached package decision", decision)
		}
	}
	decide("denied")
	checkList(404)
	if code, _ := f.hosted("GET", "/conan/"+proxy+archive.route, nil); code != 403 && code != 404 {
		t.Fatal("denied cached file available after restart", code)
	}
	decide("allowed")
	checkList(200)
	item.download(t, remote, reader)
	deadline("UPDATE cratectl.retrievals SET stale_until='epoch' WHERE repository=$1 AND path=$2", proxy, archive.path)
	checkList(404)
	if code, _ := f.hosted("GET", "/conan/"+proxy+archive.route, nil); code < 500 {
		t.Fatal("expected upstream error after expiry", code)
	}
}
