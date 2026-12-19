//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/pubpkg"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock dart resolves and runs an application through a Pub proxy. Only
// versions whose archive URL lies inside the configured source are
// advertised, every advertised archive URL pins the upstream SHA-256, and
// cached exact bytes survive an offline origin and a restart. Changed origin
// bytes, current denial, review, another tenant and publication fail closed.
func TestPubProxyWithStockDartPinsUpstreamDigestsAcrossPolicyAndRestart(t *testing.T) {
	dart, err := exec.LookPath("dart")
	if err != nil {
		t.Fatal("stock dart is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	const repo, reviewRepo = "cratectl-pub-proxy", "cratectl-pub-proxy-review"
	const originBase = "/cratectl-pub-origin/"

	// Owned archives in the layout dart pub publish writes. The tampered
	// archive keeps the pubspec and differs only in its README, so only the
	// advertised digest can tell the origin changed it.
	pubspecs := map[string]string{
		"words-1.0.0":       "name: words\nversion: 1.0.0\ndescription: Owned cratectl qualification words.\nenvironment:\n  sdk: ^3.0.0\n",
		"words-1.1.0":       "name: words\nversion: 1.1.0\ndescription: Owned cratectl qualification words.\nenvironment:\n  sdk: ^3.0.0\n",
		"words-1.2.0":       "name: words\nversion: 1.2.0\ndescription: Owned cratectl qualification words.\nenvironment:\n  sdk: ^3.0.0\n",
		"words-2.0.0-dev.1": "name: words\nversion: 2.0.0-dev.1\ndescription: Owned cratectl qualification words.\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  greeter: ^1.0.0\n",
		"greeter-1.0.0":     "name: greeter\nversion: 1.0.0\ndescription: Owned cratectl qualification greeter.\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  words: ^1.0.0\n",
		"stored-1.0.0":      "name: stored\nversion: 1.0.0\ndescription: Owned cratectl qualification package kept on separate storage.\nenvironment:\n  sdk: ^3.0.0\n",
	}
	libraries := map[string]string{
		"words":   "/// The salutation.\nString salutation() => 'Hello';\n",
		"greeter": "import 'package:words/words.dart';\n\n/// Greets [name].\nString greet(String name) => '${salutation()}, $name!';\n",
		"stored":  "/// Kept on separate storage.\nconst stored = true;\n",
	}
	pack := func(key, readme string) []byte {
		t.Helper()
		name, _, _ := strings.Cut(key, "-")
		var raw bytes.Buffer
		z := gzip.NewWriter(&raw)
		tw := tar.NewWriter(z)
		for _, file := range []struct{ name, body string }{
			{"pubspec.yaml", pubspecs[key]}, {"LICENSE", "Owned test fixture; no rights are granted.\n"},
			{"README.md", readme}, {"CHANGELOG.md", "## " + strings.TrimPrefix(key, name+"-") + "\n"}, {"lib/" + name + ".dart", libraries[name]},
		} {
			if tw.WriteHeader(&tar.Header{Name: file.name, Mode: 0644, Size: int64(len(file.body)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}) != nil {
				t.Fatal("tar header")
			}
			if _, err := tw.Write([]byte(file.body)); err != nil {
				t.Fatal(err)
			}
		}
		if tw.Close() != nil || z.Close() != nil {
			t.Fatal("archive")
		}
		return raw.Bytes()
	}
	archives := map[string][]byte{}
	for key := range pubspecs {
		archives[key] = pack(key, "# "+key+"\n")
	}
	changed := pack("words-1.1.0", "# words-1.1.0, changed\n")

	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	address := "http://" + listener.Addr().String()
	// The origin advertises words 2.0.0-dev.1 without the dependency its
	// archive declares, so the archive is not the version it listed.
	advertisedSpecs := map[string]string{"words-2.0.0-dev.1": strings.TrimSuffix(pubspecs["words-2.0.0-dev.1"], "dependencies:\n  greeter: ^1.0.0\n")}
	pubspecJSON := func(key string) map[string]any {
		document := pubspecs[key]
		if advertisedSpecs[key] != "" {
			document = advertisedSpecs[key]
		}
		spec, err := pubpkg.ParsePubspec([]byte(document))
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		if err := json.Unmarshal(spec.Document, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	entry := func(key, url string, retracted bool) map[string]any {
		_, version, _ := strings.Cut(key, "-")
		out := map[string]any{"version": version, "pubspec": pubspecJSON(key), "archive_url": url,
			"archive_sha256": crypt.Digest(archives[key]), "published": "2026-12-01T00:00:00.000Z"}
		if retracted {
			out["retracted"] = true
		}
		return out
	}
	// words 1.2.0 lives on another host: it is never advertised and no
	// credential is sent there.
	listings := map[string][]byte{}
	for name, versions := range map[string][]map[string]any{
		"words": {entry("words-1.0.0", address+originBase+"archives/words-1.0.0.tar.gz", false),
			entry("words-1.1.0", address+originBase+"archives/words-1.1.0.tar.gz", true),
			entry("words-1.2.0", "https://pub.invalid/archives/words-1.2.0.tar.gz", false),
			entry("words-2.0.0-dev.1", address+originBase+"archives/words-2.0.0-dev.1.tar.gz", false)},
		"greeter": {entry("greeter-1.0.0", address+originBase+"archives/greeter-1.0.0.tar.gz", false)},
		// stored's archive redirects to signed storage outside the source.
		"stored": {entry("stored-1.0.0", address+originBase+"archives/stored-1.0.0.tar.gz", false)},
	} {
		raw, err := json.Marshal(map[string]any{"name": name, "latest": versions[len(versions)-1], "versions": versions})
		if err != nil {
			t.Fatal(err)
		}
		listings[name] = raw
	}

	credential, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	var offline, tamper atomic.Bool
	var listingCalls, archiveCalls, foreignAuth, storageCalls, storageAuth atomic.Int64
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/pub/") {
			s.ServeHTTP(w, r)
			return
		}
		// Separate storage takes its own signed query and no credential.
		if r.URL.Path == "/cratectl-pub-storage/stored-1.0.0.tar.gz" {
			storageCalls.Add(1)
			if r.Header.Get("Authorization") != "" {
				storageAuth.Add(1)
			}
			if r.URL.RawQuery != "signature=owned" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = w.Write(archives["stored-1.0.0"])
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
		file, _ := strings.CutPrefix(r.URL.Path, originBase)
		if name, ok := strings.CutPrefix(file, "api/packages/"); ok && listings[name] != nil {
			listingCalls.Add(1)
			w.Header().Set("Content-Type", pubMedia)
			_, _ = w.Write(listings[name])
			return
		}
		key, ok := strings.CutPrefix(strings.TrimSuffix(file, ".tar.gz"), "archives/")
		if !ok || archives[key] == nil || key == "words-1.2.0" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if key == "stored-1.0.0" {
			http.Redirect(w, r, address+"/cratectl-pub-storage/stored-1.0.0.tar.gz?signature=owned", http.StatusFound)
			return
		}
		archiveCalls.Add(1)
		body := archives[key]
		if tamper.Load() && key == "words-1.1.0" {
			body = changed
		}
		_, _ = w.Write(body)
	})}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	config := upstream.Config{URL: server.URL + originBase, Networks: s.PrivateUpstreamNetworks, CredentialRef: "cratectl-pub-origin"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	cache := store.CacheSettings{FreshSeconds: 180, StaleSeconds: 120, NegativeSeconds: 20}
	mavenRepositories(t, s, admin,
		store.Repository{Name: repo, Format: store.PubFormat, Mode: "proxy", Access: "restricted", Settings: store.RepositorySettings{Upstream: &config, Cache: cache}},
		store.Repository{Name: reviewRepo, Format: store.PubFormat, Mode: "proxy", Access: "restricted", RequireReview: true,
			Settings: store.RepositorySettings{Upstream: &config, Cache: cache}})
	proxy := server.URL + "/pub/" + repo

	call := func(token, method, path string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Accept", pubMedia)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	get := func(name, path string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := call(owner, http.MethodGet, "/pub/"+name+"/"+path)
		if w.Code != want {
			t.Fatalf("Pub proxy %s %s: got %d, want %d: %.300s", name, path, w.Code, want, w.Body.String())
		}
		return w
	}
	type listing struct {
		Name   string `json:"name"`
		Latest struct {
			Version string `json:"version"`
		} `json:"latest"`
		Versions []struct {
			Version       string         `json:"version"`
			ArchiveURL    string         `json:"archive_url"`
			ArchiveSHA256 string         `json:"archive_sha256"`
			Retracted     bool           `json:"retracted"`
			Published     string         `json:"published"`
			Pubspec       map[string]any `json:"pubspec"`
		} `json:"versions"`
	}
	read := func(name, pkg string) listing {
		t.Helper()
		w := get(name, "api/packages/"+pkg, 200)
		var out listing
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Name != pkg || w.Header().Get("Content-Type") != pubMedia {
			t.Fatal("proxy listing", err, w.Body.String())
		}
		return out
	}
	// advertised lists the versions a listing offers; none for a 404.
	advertised := func(name, pkg string) string {
		t.Helper()
		if w := call(owner, http.MethodGet, "/pub/"+name+"/api/packages/"+pkg); w.Code == 404 {
			return ""
		}
		out := []string{}
		for _, v := range read(name, pkg).Versions {
			out = append(out, v.Version)
		}
		return strings.Join(out, ",")
	}
	pinned := func(key string) string {
		name, version, _ := strings.Cut(key, "-")
		return pubpkg.PinnedPath(name, version, crypt.Digest(archives[key]))
	}

	words := read(repo, "words")
	if len(words.Versions) != 3 || words.Versions[0].Version != "1.0.0" || words.Versions[1].Version != "1.1.0" || !words.Versions[1].Retracted ||
		words.Versions[2].Version != "2.0.0-dev.1" ||
		words.Versions[0].Retracted || words.Latest.Version != "1.1.0" || words.Versions[0].Published != "2026-12-01T00:00:00.000Z" {
		t.Fatalf("proxy advertised the wrong versions: %#v", words)
	}
	for _, version := range words.Versions {
		key := "words-" + version.Version
		if version.ArchiveURL != proxy+"/"+pinned(key) || version.ArchiveSHA256 != crypt.Digest(archives[key]) || version.Pubspec["name"] != "words" {
			t.Fatalf("proxy listing did not pin the upstream digest: %#v", version)
		}
	}
	if archiveCalls.Load() != 0 || listingCalls.Load() != 1 || foreignAuth.Load() != 0 {
		t.Fatal("listing read fetched archives or presented another credential", archiveCalls.Load(), listingCalls.Load(), foreignAuth.Load())
	}
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		if w := call(owner, method, "/pub/"+repo+"/api/packages/versions/new"); w.Code != 405 {
			t.Fatal("proxy accepted publication", method, w.Code)
		}
	}
	get(repo, pubpkg.PinnedPath("words", "1.0.0", crypt.Digest(archives["words-1.1.0"])), 404)
	get(repo, pubpkg.PinnedPath("words", "1.2.0", crypt.Digest(archives["words-1.2.0"])), 404)
	get(repo, pubpkg.ArchivePath("words", "1.0.0"), 404)
	get(repo, "api/packages/absent", 404)

	// Stock dart resolves the graph, fetches pinned archives from the proxy
	// with the proxy credential, checks their SHA-256 and runs the program.
	private := t.TempDir()
	run := func(cache, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(dart, append([]string{"--suppress-analytics"}, args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(dart) + ":/usr/bin:/bin", "HOME=" + private, "TMPDIR=" + private, "PUB_CACHE=" + filepath.Join(private, cache),
			"PUB_HOSTED_URL=" + proxy, "CRATECTL_PUB_TOKEN=" + owner, "NO_PROXY=*", "no_proxy=*", "DART_SUPPRESS_ANALYTICS=true", "CI=true"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(cache, dir string, args ...string) string {
		t.Helper()
		out, err := run(cache, dir, args...)
		if err != nil {
			t.Fatal("dart", args, err, out)
		}
		return out
	}
	t.Logf("stock %s", strings.TrimSpace(must("pub-cache", private, "--version")))
	must("pub-cache", private, "pub", "token", "add", proxy, "--env-var", "CRATECTL_PUB_TOKEN")
	app := func(name, dependencies string) string {
		t.Helper()
		dir := filepath.Join(private, name)
		for file, body := range map[string]string{
			"pubspec.yaml": "name: " + name + "\npublish_to: none\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n" + dependencies,
			"bin/app.dart": "import 'package:greeter/greeter.dart';\n\nvoid main() => print(greet('registry'));\n",
		} {
			if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(file)), 0700); err != nil || os.WriteFile(filepath.Join(dir, file), []byte(body), 0600) != nil {
				t.Fatal("write", file, err)
			}
		}
		return dir
	}
	locked := func(dir string) string {
		t.Helper()
		lock, err := os.ReadFile(filepath.Join(dir, "pubspec.lock"))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(lock), "\n") {
			if value, ok := strings.CutPrefix(line, "      url: "); ok && strings.TrimSuffix(strings.Trim(value, `"`), "/") != proxy {
				t.Fatal("resolved from another server", line)
			}
		}
		return string(lock)
	}
	// words 1.1.0 is retracted, so dart prefers 1.0.0.
	consumer := app("consumer", "  greeter: ^1.0.0\n")
	must("pub-cache", consumer, "pub", "get")
	lock := locked(consumer)
	if !strings.Contains(lock, `version: "1.0.0"`) || strings.Contains(lock, `version: "1.1.0"`) {
		t.Fatal("stock dart resolved the wrong graph", lock)
	}
	if out := must("pub-cache", consumer, "run", "consumer:app"); !strings.Contains(out, "Hello, registry!") {
		t.Fatal("stock dart program output", out)
	}
	if archiveCalls.Load() != 2 || foreignAuth.Load() != 0 {
		t.Fatal("origin archive requests", archiveCalls.Load(), foreignAuth.Load())
	}
	if w := get(repo, pinned("words-1.0.0"), 200); !bytes.Equal(w.Body.Bytes(), archives["words-1.0.0"]) || w.Header().Get("X-Checksum-Sha256") != crypt.Digest(archives["words-1.0.0"]) {
		t.Fatal("cached archive changed")
	}
	if archiveCalls.Load() != 2 {
		t.Fatal("cache hit contacted the origin")
	}

	// Origin bytes that do not match the advertised digest are never cached,
	// and stock dart cannot resolve through them.
	tamper.Store(true)
	get(repo, pinned("words-1.1.0"), 502)
	exact := app("exact", "  greeter: ^1.0.0\n  words: 1.1.0\n")
	if out, err := run("pub-cache-exact", exact, "pub", "get"); err == nil {
		t.Fatal("stock dart resolved through changed origin bytes", out)
	}
	tamper.Store(false)
	// An archive whose pubspec differs from the advertised one is refused.
	get(repo, pinned("words-2.0.0-dev.1"), 409)
	// Failed fills withdraw their versions until the negative window ends.
	if got := advertised(repo, "words"); got != "1.0.0" {
		t.Fatal("failed fill remained advertised", got)
	}

	// Current denial withdraws the exact digest from the listing and download.
	decide := func(name, path, digest, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, name, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide(repo, pinned("words-1.0.0"), crypt.Digest(archives["words-1.0.0"]), "denied")
	get(repo, pinned("words-1.0.0"), 403)
	if got := advertised(repo, "words"); strings.Contains(got, "1.0.0") {
		t.Fatal("denied digest remained in the proxy listing", got)
	}
	decide(repo, pinned("words-1.0.0"), crypt.Digest(archives["words-1.0.0"]), "allowed")

	// Under review nothing is advertised until exact cached bytes are allowed.
	get(reviewRepo, "api/packages/greeter", 404)
	if w := call(owner, http.MethodGet, "/pub/"+reviewRepo+"/"+pinned("greeter-1.0.0")); w.Code == 200 {
		t.Fatal("review proxy served unreviewed bytes")
	}
	decide(reviewRepo, pinned("greeter-1.0.0"), crypt.Digest(archives["greeter-1.0.0"]), "allowed")
	if !bytes.Equal(get(reviewRepo, pinned("greeter-1.0.0"), 200).Body.Bytes(), archives["greeter-1.0.0"]) {
		t.Fatal("approved review proxy changed bytes")
	}
	if got := read(reviewRepo, "greeter").Versions; len(got) != 1 || got[0].Version != "1.0.0" {
		t.Fatal("review proxy listing after approval", got)
	}

	// Another tenant cannot see this tenant's proxy or its cached bytes.
	otherToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "cratectl-pub-proxy-other", "operator", "admin", otherToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if w := call(otherToken, http.MethodGet, "/pub/"+repo+"/"+pinned("words-1.0.0")); w.Code == 200 || bytes.Equal(w.Body.Bytes(), archives["words-1.0.0"]) {
		t.Fatal("another tenant read the cached archive", w.Code)
	}

	// A proxy over the same origin that keeps nothing fresh serves every
	// read from a revalidated listing (ADR 0093).
	unfresh := repo + "-unfresh"
	mavenRepositories(t, s, admin, store.Repository{Name: unfresh, Format: store.PubFormat, Mode: "proxy", Access: "restricted",
		Settings: store.RepositorySettings{Upstream: &config, Cache: store.CacheSettings{StaleSeconds: 600}}})
	proxy = server.URL + "/pub/" + unfresh
	must("pub-cache", private, "pub", "token", "add", proxy, "--env-var", "CRATECTL_PUB_TOKEN")
	for _, name := range []string{"unfresh_first", "unfresh_second"} {
		must("pub-cache-"+name, app(name, "  greeter: ^1.0.0\n"), "pub", "get")
	}
	proxy = server.URL + "/pub/" + repo

	// An offline origin and a restarted server keep serving the admitted
	// listing and exact cached archives to a fresh stock dart cache; an
	// uncached archive stays unavailable.
	offline.Store(true)
	db, blobs := s.DB, s.Blobs
	s = New(db, blobs, server.URL)
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	if got := advertised(repo, "words"); !strings.HasPrefix(got, "1.0.0") || advertised(repo, "greeter") != "1.0.0" {
		t.Fatal("restarted proxy lost its admitted listing", got)
	}
	fresh := app("offline", "  greeter: ^1.0.0\n")
	must("pub-cache-offline", fresh, "pub", "get")
	if out := must("pub-cache-offline", fresh, "run", "offline:app"); !strings.Contains(out, "Hello, registry!") {
		t.Fatal("restarted offline proxy program output", out)
	}
	get(repo, pinned("words-1.1.0"), 502)
	// Within its stale window the never-fresh proxy serves its admitted
	// listing and cached archives too.
	proxy = server.URL + "/pub/" + unfresh
	stale := app("unfresh_offline", "  greeter: ^1.0.0\n")
	must("pub-cache-unfresh-offline", stale, "pub", "get")
	if out := must("pub-cache-unfresh-offline", stale, "run", "unfresh_offline:app"); !strings.Contains(out, "Hello, registry!") {
		t.Fatal("stale offline proxy program output", out)
	}
	proxy = server.URL + "/pub/" + repo

	// An archive that redirects to signed storage outside the source is
	// followed only into a configured download source, which receives no
	// credential.
	offline.Store(false)
	get(repo, pinned("stored-1.0.0"), 502)
	const sourced = "cratectl-pub-sourced"
	mavenRepositories(t, s, admin, store.Repository{Name: sourced, Format: store.PubFormat, Mode: "proxy", Access: "restricted",
		Settings: store.RepositorySettings{Upstream: &config, Cache: cache, DownloadSources: []upstream.Config{
			{URL: address + "/cratectl-pub-storage/", Networks: s.PrivateUpstreamNetworks, AllowSignedQuery: true}}}})
	if w := get(sourced, pinned("stored-1.0.0"), 200); !bytes.Equal(w.Body.Bytes(), archives["stored-1.0.0"]) || storageCalls.Load() != 1 || storageAuth.Load() != 0 {
		t.Fatal("archive through a download source", storageCalls.Load(), storageAuth.Load())
	}
	proxy = server.URL + "/pub/" + sourced
	must("pub-cache", private, "pub", "token", "add", proxy, "--env-var", "CRATECTL_PUB_TOKEN")
	storedApp := app("sourced", "  stored: ^1.0.0\n")
	must("pub-cache-sourced", storedApp, "pub", "get")
	if lock := locked(storedApp); !strings.Contains(lock, "stored:") || !strings.Contains(lock, `version: "1.0.0"`) {
		t.Fatal("stock dart resolved stored", lock)
	}

	// Groups: a proxy member answers only for a package no hosted member
	// owns, so the remote never shadows a private package, whatever the
	// member order; a namespace owner and the group's review bind it too.
	const local = "cratectl-pub-local"
	mavenRepositories(t, s, admin, store.Repository{Name: local, Format: store.PubFormat, Mode: "hosted", Access: "restricted"})
	hosted := server.URL + "/pub/" + local
	must("pub-cache", private, "pub", "token", "add", hosted, "--env-var", "CRATECTL_PUB_TOKEN")
	words105 := filepath.Join(private, "src", "words-1.0.5")
	for file, body := range map[string]string{
		"pubspec.yaml": "name: words\nversion: 1.0.5\ndescription: An owned cratectl qualification package a hosted group member keeps private.\n" +
			"repository: https://example.test/words\npublish_to: " + hosted + "\nenvironment:\n  sdk: ^3.0.0\n",
		"LICENSE":        "Owned test fixture; no rights are granted.\n",
		"README.md":      "# words\n\nAn owned cratectl qualification package.\n",
		"CHANGELOG.md":   "## 1.0.5\n\n- Qualification release.\n",
		"lib/words.dart": "/// The salutation.\nString salutation() => 'Howdy';\n",
	} {
		if err := os.MkdirAll(filepath.Join(words105, filepath.Dir(file)), 0700); err != nil || os.WriteFile(filepath.Join(words105, file), []byte(body), 0600) != nil {
			t.Fatal("write", file, err)
		}
	}
	if out := must("pub-cache", words105, "pub", "publish", "--force"); !strings.Contains(out, "Published") {
		t.Fatal("publish to the hosted member", out)
	}
	members := []string{repo, local}
	mavenRepositories(t, s, admin,
		store.Repository{Name: "cratectl-pub-all", Format: store.PubFormat, Mode: "group", Access: "restricted", Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: "cratectl-pub-pinned", Format: store.PubFormat, Mode: "group", Access: "restricted",
			Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{"greeter/": local}}},
		store.Repository{Name: "cratectl-pub-reviewed", Format: store.PubFormat, Mode: "group", Access: "restricted", RequireReview: true,
			Settings: store.RepositorySettings{Members: []string{repo}}})
	through := func(group, consumer string) (string, error) {
		t.Helper()
		proxy = server.URL + "/pub/" + group
		must("pub-cache", private, "pub", "token", "add", proxy, "--env-var", "CRATECTL_PUB_TOKEN")
		dir := app(consumer, "  greeter: ^1.0.0\n")
		if out, err := run("pub-cache-"+consumer, dir, "pub", "get"); err != nil {
			return out, err
		}
		locked(dir)
		return run("pub-cache-"+consumer, dir, "run", consumer+":app")
	}
	if out, err := through("cratectl-pub-all", "grouped"); err != nil || !strings.Contains(out, "Howdy, registry!") {
		t.Fatal("stock dart through a group listing the proxy before the hosted member", err, out)
	}
	if got := advertised("cratectl-pub-all", "words"); got != "1.0.5" {
		t.Fatal("the proxy member shadowed the hosted member's package", got)
	}
	if got := advertised("cratectl-pub-all", "greeter"); got != "1.0.0" {
		t.Fatal("the group did not list the proxy member's package", got)
	}
	if out, err := through("cratectl-pub-pinned", "pinned"); err == nil {
		t.Fatal("a package owned by the hosted member was served from the proxy", out)
	}
	if out, err := through("cratectl-pub-reviewed", "reviewed"); err == nil {
		t.Fatal("a reviewed group served an unreviewed proxy version", out)
	}
	decide(repo, pinned("greeter-1.0.0"), crypt.Digest(archives["greeter-1.0.0"]), "allowed")
	if out, err := through("cratectl-pub-reviewed", "approved"); err != nil || !strings.Contains(out, "Hello, registry!") {
		t.Fatal("a reviewed group after the proxy version was allowed", err, out)
	}
}
