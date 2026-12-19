//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/helmchart"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock Helm consumes a Helm HTTP proxy whose origin index stock Helm wrote.
// Only versions with a sha256 digest and an archive URL inside the configured
// source are advertised, every advertised URL pins the upstream digest, and
// cached exact bytes survive an offline origin and a restart. Changed origin
// bytes, current denial, review, another tenant and publication all fail closed.
func TestHelmHTTPProxyWithStockHelmPinsUpstreamDigestsAcrossPolicyAndRestart(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Fatal("stock helm is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	const repo, reviewRepo = "cratectl-helm-proxy", "cratectl-helm-proxy-review"
	const originBase = "/cratectl-helm-origin/stable/"
	private := t.TempDir()
	runHelm := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(helm, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(helm), "HOME=" + private, "HELM_CONFIG_HOME=" + filepath.Join(private, "config"),
			"HELM_CACHE_HOME=" + filepath.Join(private, "cache"), "HELM_DATA_HOME=" + filepath.Join(private, "data"), "NO_PROXY=*", "no_proxy=*"}
		cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.Stdin = private, &out, &out, strings.NewReader(owner)
		err := cmd.Run()
		return out.String(), err
	}
	mustHelm := func(args ...string) string {
		t.Helper()
		out, err := runHelm(args...)
		if err != nil {
			t.Fatal("helm", args, err, out)
		}
		return out
	}
	t.Logf("stock helm %s", strings.TrimSpace(mustHelm("version", "--short")))
	pack := func(dir, name, version, kind string) []byte {
		t.Helper()
		source := filepath.Join(private, "source", name+"-"+version, name)
		files := map[string]string{
			"Chart.yaml":  "apiVersion: v2\nname: " + name + "\nversion: " + version + "\ndescription: Owned " + name + " " + version + "\ntype: " + kind + "\n",
			"values.yaml": "replicas: 1\n",
		}
		if kind == "application" {
			files["templates/configmap.yaml"] = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\ndata:\n  chart: " + name + "-" + version + "\n"
		}
		for file, body := range files {
			path := filepath.Join(source, file)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
				t.Fatal("chart source", path, err)
			}
		}
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		mustHelm("package", source, "--destination", dir)
		raw, err := os.ReadFile(filepath.Join(dir, name+"-"+version+".tgz"))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	// The origin is a real stock-Helm index: relative archive URLs for owned
	// charts, merged with one version whose archive lives on another host.
	origin := filepath.Join(private, "origin")
	foreign := filepath.Join(private, "foreign")
	for _, dir := range []string{origin, foreign} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	web1, web2, lib := pack(origin, "web", "1.0.0", "application"), pack(origin, "web", "1.1.0", "application"), pack(origin, "lib", "0.1.0", "library")
	pack(foreign, "elsewhere", "1.0.0", "application")
	// Same coordinate and resolution metadata, different bytes: only the
	// advertised digest can tell the origin changed the archive.
	tampered := filepath.Join(private, "tampered")
	mustHelm("package", filepath.Join(private, "source", "lib-0.1.0", "lib"), "--destination", tampered, "--app-version", "9.9.9")
	changedLib, err := os.ReadFile(filepath.Join(tampered, "lib-0.1.0.tgz"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(changedLib, lib) {
		t.Fatal("changed library chart has identical bytes")
	}
	mustHelm("repo", "index", foreign, "--url", "https://charts.invalid/elsewhere")
	mustHelm("repo", "index", origin, "--merge", filepath.Join(foreign, "index.yaml"))
	index, err := os.ReadFile(filepath.Join(origin, "index.yaml"))
	if err != nil || !bytes.Contains(index, []byte("https://charts.invalid/elsewhere")) || bytes.HasPrefix(bytes.TrimSpace(index), []byte("{")) {
		t.Fatal("stock helm did not write a merged YAML index", err)
	}
	archives := map[string][]byte{"web-1.0.0.tgz": web1, "web-1.1.0.tgz": web2, "lib-0.1.0.tgz": lib}

	credential, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	var offline, tamper atomic.Bool
	var indexCalls, archiveCalls, foreignAuth atomic.Int64
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	// A second origin lists charts on separate storage: stored by absolute
	// URL there, moved inside the origin but redirected there with a signed
	// query. Storage takes no credential.
	address := "http://" + listener.Addr().String()
	storedDir, movedDir := filepath.Join(private, "stored"), filepath.Join(private, "moved")
	for _, dir := range []string{storedDir, movedDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	stored, moved := pack(storedDir, "stored", "1.0.0", "application"), pack(movedDir, "moved", "1.0.0", "application")
	mustHelm("repo", "index", storedDir, "--url", address+"/cratectl-helm-storage")
	mustHelm("repo", "index", movedDir, "--url", address+"/cratectl-helm-sourced", "--merge", filepath.Join(storedDir, "index.yaml"))
	sourcedIndex, err := os.ReadFile(filepath.Join(movedDir, "index.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var storageCalls, storageAuth atomic.Int64
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/helm/") {
			s.ServeHTTP(w, r)
			return
		}
		switch r.URL.Path {
		case "/cratectl-helm-sourced/index.yaml":
			w.Header().Set("Content-Type", "text/yaml")
			_, _ = w.Write(sourcedIndex)
			return
		case "/cratectl-helm-sourced/moved-1.0.0.tgz":
			http.Redirect(w, r, address+"/cratectl-helm-storage/moved-1.0.0.tgz?signature=owned", http.StatusFound)
			return
		case "/cratectl-helm-storage/stored-1.0.0.tgz", "/cratectl-helm-storage/moved-1.0.0.tgz":
			storageCalls.Add(1)
			if r.Header.Get("Authorization") != "" {
				storageAuth.Add(1)
			}
			if strings.Contains(r.URL.Path, "moved") && r.URL.RawQuery != "signature=owned" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if strings.Contains(r.URL.Path, "moved") {
				_, _ = w.Write(moved)
			} else {
				_, _ = w.Write(stored)
			}
			return
		}
		if offline.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+credential {
			foreignAuth.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Cache-Control", "max-age=180")
		file, ok := strings.CutPrefix(r.URL.Path, originBase)
		switch {
		case ok && file == "index.yaml":
			indexCalls.Add(1)
			w.Header().Set("Content-Type", "text/yaml")
			_, _ = w.Write(index)
		case ok && archives[file] != nil:
			archiveCalls.Add(1)
			body := archives[file]
			if tamper.Load() && file == "lib-0.1.0.tgz" {
				body = changedLib
			}
			_, _ = w.Write(body)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	config := upstream.Config{URL: server.URL + originBase, Networks: s.PrivateUpstreamNetworks, CredentialRef: "cratectl-helm-origin"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	cache := store.CacheSettings{FreshSeconds: 180, StaleSeconds: 120, NegativeSeconds: 20}
	mavenRepositories(t, s, admin,
		store.Repository{Name: repo, Format: store.HelmFormat, Mode: "proxy", Access: "restricted", Settings: store.RepositorySettings{Upstream: &config, Cache: cache}},
		store.Repository{Name: reviewRepo, Format: store.HelmFormat, Mode: "proxy", Access: "restricted", RequireReview: true,
			Settings: store.RepositorySettings{Upstream: &config, Cache: cache}})
	get := func(name, path string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := nugetHTTP(t, s, owner, http.MethodGet, "/helm/"+name+"/"+path, nil, "")
		if w.Code != want {
			t.Fatalf("Helm proxy %s %s: got %d, want %d: %.300s", name, path, w.Code, want, w.Body.String())
		}
		return w
	}
	readIndex := func(name string) helmIndexFile {
		t.Helper()
		var out helmIndexFile
		if err := json.Unmarshal(get(name, "index.yaml", 200).Body.Bytes(), &out); err != nil || out.APIVersion != "v1" {
			t.Fatal("proxy index", err)
		}
		return out
	}
	pinned := func(name, version string, body []byte) string {
		return helmchart.Coordinate{Name: name, Version: version}.PinnedPath(crypt.Digest(body))
	}

	advertised := readIndex(repo)
	if len(advertised.Entries) != 2 || len(advertised.Entries["web"]) != 2 || len(advertised.Entries["lib"]) != 1 || advertised.Entries["elsewhere"] != nil {
		t.Fatalf("proxy advertised the wrong versions: %#v", advertised.Entries)
	}
	for _, version := range append(advertised.Entries["web"], advertised.Entries["lib"]...) {
		name := "web"
		if strings.Contains(version.URLs[0], "/lib-") {
			name = "lib"
		}
		body := archives[name+"-"+version.Version+".tgz"]
		if !slices.Equal(version.URLs, []string{pinned(name, version.Version, body)}) || version.Digest != crypt.Digest(body) {
			t.Fatalf("proxy index did not pin the upstream digest: %#v", version)
		}
	}
	if archiveCalls.Load() != 0 || indexCalls.Load() != 1 || foreignAuth.Load() != 0 {
		t.Fatal("index read fetched archives or presented another credential", archiveCalls.Load(), indexCalls.Load(), foreignAuth.Load())
	}
	if code := nugetHTTP(t, s, owner, http.MethodPut, "/helm/"+repo+"/charts/web-9.0.0.tgz", web1, "application/gzip").Code; code != 405 {
		t.Fatal("proxy accepted publication", code)
	}
	get(repo, helmchart.Coordinate{Name: "web", Version: "1.0.0"}.PinnedPath(crypt.Digest(web2)), 404)
	get(repo, "charts/web-1.0.0.tgz", 404)

	// Stock Helm resolves pinned URLs relative to the proxy and verifies bytes.
	if out, err := runHelm("repo", "add", "cratectl", server.URL+"/helm/"+repo, "--username", "token", "--password-stdin"); err != nil {
		t.Fatal("helm repo add", err, out)
	}
	search := mustHelm("search", "repo", "cratectl/", "--versions", "--output", "json")
	for _, want := range []string{`"cratectl/web","version":"1.1.0"`, `"cratectl/web","version":"1.0.0"`, `"cratectl/lib","version":"0.1.0"`} {
		if !strings.Contains(search, want) || strings.Contains(search, "elsewhere") {
			t.Fatal("stock helm search", search)
		}
	}
	pulls := filepath.Join(private, "pulls")
	if err := os.MkdirAll(pulls, 0700); err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"1.0.0", "1.1.0"} {
		mustHelm("pull", "cratectl/web", "--version", version, "--destination", pulls)
		raw, err := os.ReadFile(filepath.Join(pulls, "web-"+version+".tgz"))
		if err != nil || !bytes.Equal(raw, archives["web-"+version+".tgz"]) {
			t.Fatal("stock helm pulled changed bytes", version, err)
		}
	}
	if archiveCalls.Load() != 2 {
		t.Fatal("origin archive requests", archiveCalls.Load())
	}
	if w := get(repo, pinned("web", "1.0.0", web1), 200); !bytes.Equal(w.Body.Bytes(), web1) || w.Header().Get("X-Checksum-Sha256") != crypt.Digest(web1) {
		t.Fatal("cached archive changed")
	}
	if archiveCalls.Load() != 2 {
		t.Fatal("cache hit contacted the origin")
	}

	// Origin bytes that do not match the advertised digest are never cached.
	tamper.Store(true)
	get(repo, pinned("lib", "0.1.0", lib), 502)
	if out, err := runHelm("pull", "cratectl/lib", "--version", "0.1.0", "--destination", pulls); err == nil {
		t.Fatal("stock helm pulled changed origin bytes", out)
	}
	tamper.Store(false)

	// Current denial withdraws the exact digest from the index and download.
	if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, admin, repo, pinned("web", "1.0.0", web1), crypt.Digest(web1), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	get(repo, pinned("web", "1.0.0", web1), 403)
	if got := readIndex(repo).Entries["web"]; len(got) != 1 || got[0].Version != "1.1.0" {
		t.Fatal("denied digest remained in the proxy index", got)
	}
	if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, admin, repo, pinned("web", "1.0.0", web1), crypt.Digest(web1), "allowed")
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Under review nothing is advertised until exact cached bytes are allowed.
	if got := readIndex(reviewRepo); len(got.Entries) != 0 {
		t.Fatal("review proxy advertised unreviewed charts", got.Entries)
	}
	reviewPath := pinned("web", "1.1.0", web2)
	if w := nugetHTTP(t, s, owner, http.MethodGet, "/helm/"+reviewRepo+"/"+reviewPath, nil, ""); w.Code == 200 {
		t.Fatal("review proxy served unreviewed bytes")
	}
	if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, admin, reviewRepo, reviewPath, crypt.Digest(web2), "allowed")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(get(reviewRepo, reviewPath, 200).Body.Bytes(), web2) {
		t.Fatal("approved review proxy changed bytes")
	}
	if got := readIndex(reviewRepo).Entries; len(got) != 1 || len(got["web"]) != 1 || got["web"][0].Version != "1.1.0" {
		t.Fatal("review proxy index after approval", got)
	}

	// A group may list the proxy (ADR 0080). lib, which a hosted member
	// holds, comes only from it although the proxy is listed first; web,
	// which no hosted member holds, comes through the proxy member, and stock
	// Helm pulls it through the group with the remote's bytes.
	const local, mix, pinnedMix, reviewedMix = "cratectl-helm-local", "cratectl-helm-mix", "cratectl-helm-pinned", "cratectl-helm-mix-review"
	mavenRepositories(t, s, admin, store.Repository{Name: local, Format: store.HelmFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, s, admin,
		store.Repository{Name: mix, Format: store.HelmFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{repo, local}}},
		store.Repository{Name: pinnedMix, Format: store.HelmFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{repo, local}, NamespaceOwners: map[string]string{"web/": local}}},
		store.Repository{Name: reviewedMix, Format: store.HelmFormat, Mode: "group", Access: "tenant", RequireReview: true,
			Settings: store.RepositorySettings{Members: []string{repo, local}}})
	localLib := pack(filepath.Join(private, "local"), "lib", "0.2.0", "library")
	if code := nugetHTTP(t, s, owner, http.MethodPut, "/helm/"+local+"/charts/lib-0.2.0.tgz", localLib, "application/gzip").Code; code != 201 {
		t.Fatal("publish lib to the hosted member", code)
	}
	merged := readIndex(mix).Entries
	if len(merged["lib"]) != 1 || merged["lib"][0].Version != "0.2.0" || len(merged["web"]) != 2 {
		t.Fatalf("mixed group index %#v", merged)
	}
	get(mix, pinned("lib", "0.1.0", lib), 404)
	if out, err := runHelm("repo", "add", "mixed", server.URL+"/helm/"+mix, "--username", "token", "--password-stdin"); err != nil {
		t.Fatal("helm repo add the group", err, out)
	}
	mixed := filepath.Join(private, "mixed-pulls")
	if err := os.MkdirAll(mixed, 0700); err != nil {
		t.Fatal(err)
	}
	for chart, want := range map[string][]byte{"web-1.1.0.tgz": web2, "lib-0.2.0.tgz": localLib} {
		name, version, _ := strings.Cut(strings.TrimSuffix(chart, ".tgz"), "-")
		mustHelm("pull", "mixed/"+name, "--version", version, "--destination", mixed)
		if raw, err := os.ReadFile(filepath.Join(mixed, chart)); err != nil || !bytes.Equal(raw, want) {
			t.Fatal("stock helm pulled other bytes through the mixed group", chart, err)
		}
	}
	// A namespace owner pinning web to the hosted member confines it there:
	// the group never falls through to the proxy for it.
	if got := readIndex(pinnedMix).Entries["web"]; got != nil {
		t.Fatal("a chart pinned to the hosted member came through the proxy", got)
	}
	get(pinnedMix, pinned("web", "1.1.0", web2), 404)
	// A reviewed group lists and serves only what is allowed in the proxy:
	// web 1.0.0 was allowed there, 1.1.0 was not.
	if got := readIndex(reviewedMix).Entries["web"]; len(got) != 1 || got[0].Version != "1.0.0" {
		t.Fatal("a reviewed group's index of the proxy's web", got)
	}
	if w := nugetHTTP(t, s, owner, http.MethodGet, "/helm/"+reviewedMix+"/"+pinned("web", "1.1.0", web2), nil, ""); w.Code == 200 {
		t.Fatal("a reviewed group served an unassessed proxy chart")
	}
	if !bytes.Equal(get(reviewedMix, pinned("web", "1.0.0", web1), 200).Body.Bytes(), web1) {
		t.Fatal("a reviewed group changed allowed bytes")
	}

	// Another tenant cannot see this tenant's proxy or its cached bytes.
	otherToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "cratectl-helm-proxy-other", "operator", "admin", otherToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if w := nugetHTTP(t, s, otherToken, http.MethodGet, "/helm/"+repo+"/"+pinned("web", "1.0.0", web1), nil, ""); w.Code == 200 || bytes.Equal(w.Body.Bytes(), web1) {
		t.Fatal("another tenant read the cached chart", w.Code)
	}

	// An offline origin and a restarted server keep serving the admitted index
	// and exact cached archives; an uncached version stays unavailable.
	offline.Store(true)
	db, blobs := s.DB, s.Blobs
	s = New(db, blobs, server.URL)
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	if got := readIndex(repo).Entries["web"]; len(got) != 2 {
		t.Fatal("restarted proxy lost its admitted index", got)
	}
	mustHelm("repo", "update", "cratectl")
	if err := os.RemoveAll(pulls); err != nil || os.MkdirAll(pulls, 0700) != nil {
		t.Fatal(err)
	}
	mustHelm("pull", "cratectl/web", "--version", "1.0.0", "--destination", pulls)
	if raw, err := os.ReadFile(filepath.Join(pulls, "web-1.0.0.tgz")); err != nil || !bytes.Equal(raw, web1) {
		t.Fatal("restarted offline proxy changed cached bytes", err)
	}
	get(repo, pinned("lib", "0.1.0", lib), 502)

	// Charts on separate storage are advertised and fetched only through a
	// configured download source, which receives no credential; a redirect
	// with a signed query is followed only into a source that allows one.
	offline.Store(false)
	sourced := upstream.Config{URL: address + "/cratectl-helm-sourced/", Networks: s.PrivateUpstreamNetworks}
	mavenRepositories(t, s, admin,
		store.Repository{Name: "helm-unsourced", Format: store.HelmFormat, Mode: "proxy", Access: "restricted", Settings: store.RepositorySettings{Upstream: &sourced, Cache: cache}},
		store.Repository{Name: "helm-sourced", Format: store.HelmFormat, Mode: "proxy", Access: "restricted", Settings: store.RepositorySettings{Upstream: &sourced, Cache: cache,
			DownloadSources: []upstream.Config{{URL: address + "/cratectl-helm-storage/", Networks: s.PrivateUpstreamNetworks, AllowSignedQuery: true}}}})
	if got := readIndex("helm-unsourced").Entries; got["stored"] != nil || len(got["moved"]) != 1 {
		t.Fatalf("a proxy without the storage source advertised its charts: %#v", got)
	}
	get("helm-unsourced", pinned("moved", "1.0.0", moved), 502)
	if got := readIndex("helm-sourced").Entries; len(got["stored"]) != 1 || len(got["moved"]) != 1 {
		t.Fatalf("a proxy with the storage source withheld its charts: %#v", got)
	}
	if out, err := runHelm("repo", "add", "sourced", server.URL+"/helm/helm-sourced", "--username", "token", "--password-stdin"); err != nil {
		t.Fatal("helm repo add", err, out)
	}
	for name, body := range map[string][]byte{"stored": stored, "moved": moved} {
		mustHelm("pull", "sourced/"+name, "--version", "1.0.0", "--destination", pulls)
		if raw, err := os.ReadFile(filepath.Join(pulls, name+"-1.0.0.tgz")); err != nil || !bytes.Equal(raw, body) {
			t.Fatal("stock helm pulled changed bytes from storage", name, err)
		}
	}
	if storageCalls.Load() != 2 || storageAuth.Load() != 0 {
		t.Fatal("storage requests", storageCalls.Load(), storageAuth.Load())
	}
}

// A Helm proxy whose admitted catalog is never fresh, because the origin
// answers max-age=0 or the proxy configures no fresh window, serves the index
// and archives revalidated on each request, and within the configured stale
// window keeps serving them while the origin fails (ADR 0081). Without a
// stale window, or after an origin's no-cache, which forbids any use without
// revalidation, an offline origin is a gateway failure.
func TestHelmProxyServesRevalidatedAndStaleCatalogsWithStockHelm(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Fatal("stock helm is required; integration never silently skips", err)
	}
	s, _, owner, admin := schemaServer(t)
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	private := t.TempDir()
	run := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(helm, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(helm), "HOME=" + private, "HELM_CONFIG_HOME=" + filepath.Join(private, "config"),
			"HELM_CACHE_HOME=" + filepath.Join(private, "cache"), "HELM_DATA_HOME=" + filepath.Join(private, "data"), "NO_PROXY=*", "no_proxy=*"}
		cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.Stdin = private, &out, &out, strings.NewReader(owner)
		err := cmd.Run()
		return out.String(), err
	}
	must := func(args ...string) string {
		t.Helper()
		out, err := run(args...)
		if err != nil {
			t.Fatal("helm", args, err, out)
		}
		return out
	}
	origin := filepath.Join(private, "origin")
	chart := filepath.Join(private, "src", "web")
	for file, body := range map[string]string{"Chart.yaml": "apiVersion: v2\nname: web\nversion: 1.0.0\ndescription: revalidated web\ntype: application\n", "values.yaml": "replicas: 1\n"} {
		if err := os.MkdirAll(chart, 0700); err != nil || os.WriteFile(filepath.Join(chart, file), []byte(body), 0600) != nil {
			t.Fatal("chart source", file, err)
		}
	}
	must("package", chart, "--destination", origin)
	must("repo", "index", origin)
	web := mustRead(t, filepath.Join(origin, "web-1.0.0.tgz"))
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	// One origin directory is served under three cache policies.
	policies := map[string]string{"revalidate": "max-age=0", "plain": "", "nocache": "no-cache"}
	var offline atomic.Bool
	var originCalls atomic.Int64
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest, ok := strings.CutPrefix(r.URL.Path, "/cratectl-helm-origin/")
		if !ok {
			s.ServeHTTP(w, r)
			return
		}
		originCalls.Add(1)
		mode, _, _ := strings.Cut(rest, "/")
		policy, known := policies[mode]
		if !known || offline.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if policy != "" {
			w.Header().Set("Cache-Control", policy)
		}
		http.StripPrefix("/cratectl-helm-origin/"+mode, http.FileServer(http.Dir(origin))).ServeHTTP(w, r)
	})}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	proxy := func(name, mode string, cache store.CacheSettings) store.Repository {
		config := upstream.Config{URL: server.URL + "/cratectl-helm-origin/" + mode + "/", Networks: s.PrivateUpstreamNetworks}
		return store.Repository{Name: name, Format: store.HelmFormat, Mode: "proxy", Access: "tenant",
			Settings: store.RepositorySettings{Upstream: &config, Cache: cache}}
	}
	// The origin's max-age=0 overrides the first proxy's fresh window and the
	// second configures none; both may serve a copy stale. The third has no
	// stale window, and the fourth's origin forbids stale use.
	mavenRepositories(t, s, admin, proxy("revalidated", "revalidate", store.CacheSettings{FreshSeconds: 300, StaleSeconds: 600}),
		proxy("unfresh", "plain", store.CacheSettings{StaleSeconds: 600}), proxy("strict", "plain", store.CacheSettings{}),
		proxy("uncacheable", "nocache", store.CacheSettings{FreshSeconds: 300, StaleSeconds: 600}))
	pull := func(repo string) error {
		t.Helper()
		destination, err := os.MkdirTemp(private, "pull-*")
		if err != nil {
			t.Fatal(err)
		}
		if out, err := run("pull", repo+"/web", "--version", "1.0.0", "--destination", destination); err != nil {
			return errors.New(out)
		}
		if got := mustRead(t, filepath.Join(destination, "web-1.0.0.tgz")); !bytes.Equal(got, web) {
			t.Fatal("pulled bytes differ", repo)
		}
		return nil
	}
	repos := []string{"revalidated", "unfresh", "strict", "uncacheable"}
	for _, repo := range repos {
		must("repo", "add", repo, server.URL+"/helm/"+repo, "--username", "token", "--password-stdin")
		before := originCalls.Load()
		for range 2 {
			if err := pull(repo); err != nil {
				t.Fatal("pull through a proxy whose catalog is never fresh", repo, err)
			}
		}
		// Two pulls read the index and the archive twice; each read revalidates.
		if got := originCalls.Load() - before; got < 4 {
			t.Fatal("a never-fresh copy was served without revalidation", repo, got)
		}
	}
	// Offline, the stale window serves the admitted catalog and the cached
	// archive; otherwise the proxy fails as a gateway, never as a changed
	// source configuration.
	offline.Store(true)
	for _, repo := range repos[:2] {
		must("repo", "update", repo)
		if err := pull(repo); err != nil {
			t.Fatal("pull within the stale window with the origin offline", repo, err)
		}
	}
	for _, repo := range repos[2:] {
		if w := nugetHTTP(t, s, owner, "GET", "/helm/"+repo+"/index.yaml", nil, ""); w.Code != http.StatusBadGateway {
			t.Fatal("an offline origin without a usable stale copy", repo, w.Code, w.Body.String())
		}
	}
	// A failed fill is retried once its short retry window ends.
	offline.Store(false)
	for _, repo := range repos[2:] {
		state, err := s.DB.Retrieval(context.Background(), admin, repo, store.HelmProxyCatalogPath)
		if err != nil || state.State != "failed" || state.LastError != "transient_upstream_failure" {
			t.Fatal("the offline catalog fill", repo, state.State, state.LastError, err)
		}
		time.Sleep(state.FreshUntil.Sub(state.Now) + 100*time.Millisecond)
		if err := pull(repo); err != nil {
			t.Fatal("pull after the origin returned", repo, err)
		}
	}
}
