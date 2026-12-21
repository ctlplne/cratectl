//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/swiftpkg"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// swiftOriginEdits changes what the test's remote registry answers: static
// bodies and edits to JSON documents, keyed by the path under the origin.
type swiftOriginEdits struct {
	static map[string][]byte
	edit   map[string]func(map[string]any)
}

// Stock SwiftPM resolves, builds and runs a registry graph through a Swift
// proxy of a remote registry with the remote's exact bytes. A release whose
// archive does not match its checksum, a signed release, an archive that
// fails the publication rules and a release the remote marks unavailable are
// never listed; a remote that later serves other bytes cannot replace a
// cached release. Denial, deletion and review withdraw releases, cached
// releases are served with the remote down, and publication and another
// tenant fail closed.
func TestSwiftProxyWithStockSwiftPMVerifiesReleasesAcrossPolicyAndOutage(t *testing.T) {
	swift, err := exec.LookPath("swift")
	if err != nil {
		t.Fatal("stock swift is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	const origin, proxy, review = "cratectl-swift-origin", "cratectl-swift-proxy", "cratectl-swift-proxy-review"
	provision := func(actor string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, actor, "reader", token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	reader, credential := provision("swift-proxy-reader"), provision("swift-proxy-origin")

	// The remote is a hosted repository behind an origin path that answers
	// without cratectl's private cache headers, and can go offline or change
	// what it answers.
	const originBase = "/origin/"
	var offline atomic.Bool
	var calls, foreignAuth atomic.Int64
	var edits atomic.Pointer[swiftOriginEdits]
	edits.Store(&swiftOriginEdits{})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest, ok := strings.CutPrefix(r.URL.Path, originBase)
		if !ok {
			s.ServeHTTP(w, r)
			return
		}
		calls.Add(1)
		if offline.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+credential {
			foreignAuth.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		e := edits.Load()
		if body, ok := e.static[rest]; ok {
			_, _ = w.Write(body)
			return
		}
		forwarded := r.Clone(r.Context())
		forwarded.URL.Path = "/swift/" + origin + "/" + rest
		forwarded.RequestURI = ""
		recorded := httptest.NewRecorder()
		s.ServeHTTP(recorded, forwarded)
		for k, v := range recorded.Header() {
			switch k {
			case "Cache-Control", "Pragma", "Expires", "Content-Length":
			default:
				w.Header()[k] = v
			}
		}
		body := recorded.Body.Bytes()
		if edit, ok := e.edit[rest]; ok && recorded.Code == 200 {
			var document map[string]any
			if json.Unmarshal(body, &document) != nil {
				t.Error("edit a document that is not JSON", rest)
			}
			edit(document)
			body, _ = json.Marshal(document)
		}
		w.WriteHeader(recorded.Code)
		_, _ = w.Write(body)
	})}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	registry := func(name string) string { return server.URL + "/swift/" + name + "/" }
	config := upstream.Config{URL: server.URL + originBase, Networks: s.PrivateUpstreamNetworks, CredentialRef: "swift-proxy-origin"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	cache := store.CacheSettings{FreshSeconds: 1, StaleSeconds: 600, NegativeSeconds: 1}
	mavenRepositories(t, s, admin,
		store.Repository{Name: origin, Format: store.SwiftFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: proxy, Format: store.SwiftFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{Upstream: &config, Cache: cache}},
		store.Repository{Name: review, Format: store.SwiftFormat, Mode: "proxy", Access: "tenant", RequireReview: true,
			Settings: store.RepositorySettings{Upstream: &config, Cache: cache}})
	// Groups admit the proxy as a member next to a hosted repository: an
	// open group, one whose namespace owner pins example.greeter to the hosted
	// member, and one under review.
	const local, mixed, pinned, reviewed = "cratectl-swift-local", "cratectl-swift-mixed-group", "cratectl-swift-pinned-group", "cratectl-swift-reviewed-group"
	mavenRepositories(t, s, admin, store.Repository{Name: local, Format: store.SwiftFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: mixed, Format: store.SwiftFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{local, proxy}}},
		store.Repository{Name: pinned, Format: store.SwiftFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{local, proxy}, NamespaceOwners: map[string]string{"example/greeter/": local}}},
		store.Repository{Name: reviewed, Format: store.SwiftFormat, Mode: "group", Access: "tenant", RequireReview: true, Settings: store.RepositorySettings{Members: []string{local, proxy}}})

	// Each home is one SwiftPM user: its own configuration, credential,
	// fingerprint store and cache.
	private := t.TempDir()
	home := func(user string) string { return filepath.Join(private, "home", user) }
	global := func(user string) []string {
		return []string{"--disable-keychain", "--netrc", "--netrc-file", filepath.Join(home(user), ".netrc"), "--config-path", filepath.Join(home(user), "config"),
			"--security-path", filepath.Join(home(user), "security"), "--cache-path", filepath.Join(home(user), "cache")}
	}
	runSwift := func(user, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(swift, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(swift), "HOME=" + home(user), "TMPDIR=" + filepath.Join(private, "tmp"), "NO_PROXY=*", "no_proxy=*"}
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	mustSwift := func(user, dir string, args ...string) string {
		t.Helper()
		out, err := runSwift(user, dir, args...)
		if err != nil {
			t.Fatal("swift", args, err, out)
		}
		return out
	}
	login := func(user, token, name string) {
		t.Helper()
		config, err := json.Marshal(map[string]any{"version": 1,
			"registries":     map[string]any{"[default]": map[string]any{"url": registry(name), "supportsAvailability": false}},
			"authentication": map[string]any{"127.0.0.1": map[string]any{"type": "token"}}})
		if err != nil || os.MkdirAll(filepath.Join(home(user), "config"), 0700) != nil || os.MkdirAll(filepath.Join(private, "tmp"), 0700) != nil ||
			os.WriteFile(filepath.Join(home(user), "config", "registries.json"), config, 0600) != nil ||
			os.WriteFile(filepath.Join(home(user), ".netrc"), []byte("machine 127.0.0.1 login token password "+token+"\n"), 0600) != nil {
			t.Fatal("registry credential configuration", err)
		}
	}
	write := func(dir string, files map[string]string) string {
		t.Helper()
		for file, body := range files {
			path := filepath.Join(dir, file)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
				t.Fatal("package source", path, err)
			}
		}
		return dir
	}
	const greeterURL = "https://git.example.test/origin/greeter.git"
	words := func(greeting string) map[string]string {
		return map[string]string{
			"Package.swift":             "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Words\", products: [.library(name: \"Words\", targets: [\"Words\"])], targets: [.target(name: \"Words\")])\n",
			"Sources/Words/Words.swift": "public let salutation = \"" + greeting + "\"\n",
		}
	}
	greeter := func(punctuation string) map[string]string {
		return map[string]string{
			"Package.swift":                 "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Greeter\", products: [.library(name: \"Greeter\", targets: [\"Greeter\"])],\n  dependencies: [.package(id: \"example.words\", from: \"1.0.0\")],\n  targets: [.target(name: \"Greeter\", dependencies: [.product(name: \"Words\", package: \"example.words\")])])\n",
			"Sources/Greeter/Greeter.swift": "import Words\npublic func greet(_ name: String) -> String { \"\\(salutation), \\(name)" + punctuation + "\" }\n",
			"package-metadata.json":         `{"description":"Origin greeter","repositoryURLs":["` + greeterURL + `"]}`,
		}
	}
	publish := func(name, id, version string, files map[string]string) (string, error) {
		t.Helper()
		dir := write(filepath.Join(private, "source", name, id+"-"+version), files)
		scratch := filepath.Join(private, "scratch", name, id+"-"+version)
		if err := os.MkdirAll(scratch, 0700); err != nil {
			t.Fatal(err)
		}
		login("publisher", owner, name)
		args := append([]string{"package-registry"}, global("publisher")...)
		return runSwift("publisher", dir, append(args, "publish", id, version, "--url", registry(name), "--scratch-directory", scratch, "--allow-insecure-http")...)
	}
	mustPublish := func(id, version string, files map[string]string) []byte {
		t.Helper()
		if out, err := publish(origin, id, version, files); err != nil {
			t.Fatal("publish", id, version, err, out)
		}
		raw, err := os.ReadFile(filepath.Join(private, "scratch", origin, id+"-"+version, id+"-"+version+".zip"))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	wordsZip := mustPublish("example.words", "1.0.0", words("Hello"))
	greeterOld := mustPublish("example.greeter", "1.0.0", greeter("!"))
	greeterZip := mustPublish("example.greeter", "1.1.0", greeter("!!"))
	t.Logf("stock %s", strings.SplitN(mustSwift("publisher", private, "--version"), "\n", 2)[0])

	get := func(token, name, path string, headers ...string) *httptest.ResponseRecorder {
		t.Helper()
		return nugetHTTP(t, s, token, http.MethodGet, "/swift/"+name+"/"+path, nil, "", append([]string{"Accept", "application/vnd.swift.registry.v1+json"}, headers...)...)
	}
	// releases lists the proxy's versions of one package, checking each
	// release URL names the proxy; nil for a 404.
	releases := func(token, name, id string, headers ...string) []string {
		t.Helper()
		path := strings.Replace(id, ".", "/", 1)
		w := get(token, name, path, headers...)
		if w.Code == 404 {
			return nil
		}
		var listing struct {
			Releases map[string]struct {
				URL string `json:"url"`
			} `json:"releases"`
		}
		if w.Code != 200 || w.Header().Get("Content-Version") != "1" || json.Unmarshal(w.Body.Bytes(), &listing) != nil {
			t.Fatal("proxy listing", name, id, w.Code, w.Body.String())
		}
		var out []string
		for version, release := range listing.Releases {
			if release.URL != registry(name)+path+"/"+version {
				t.Fatal("proxy release URL", release.URL)
			}
			out = append(out, version)
		}
		slices.Sort(out)
		return out
	}
	checksum := func(token, name, path string) string {
		t.Helper()
		var metadata struct {
			ID        string `json:"id"`
			Resources []struct {
				Checksum string `json:"checksum"`
			} `json:"resources"`
			Metadata struct {
				RepositoryURLs []string `json:"repositoryURLs"`
			} `json:"metadata"`
		}
		w := get(token, name, path)
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &metadata) != nil || len(metadata.Resources) != 1 {
			t.Fatal("release metadata", name, path, w.Code, w.Body.String())
		}
		return metadata.Resources[0].Checksum
	}

	// The proxy lists the remote's releases and fills each read release with
	// the remote's exact bytes, checksum and publisher metadata.
	if got := releases(reader, proxy, "example.greeter"); !slices.Equal(got, []string{"1.0.0", "1.1.0"}) {
		t.Fatal("proxy listing", got)
	}
	if got := checksum(reader, proxy, "example/greeter/1.1.0"); got != crypt.Digest(greeterZip) {
		t.Fatal("proxy checksum", got)
	}
	if w := get(reader, proxy, "Example/Greeter/1.1.0.zip"); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), greeterZip) || w.Header().Get("Digest") == "" {
		t.Fatal("proxy archive bytes", w.Code)
	}
	if w := get(reader, proxy, "example/greeter/1.1.0/Package.swift"); w.Code != 200 || !strings.Contains(w.Body.String(), `.package(id: "example.words"`) {
		t.Fatal("proxy manifest", w.Code, w.Body.String())
	}
	var lookup struct {
		Identifiers []string `json:"identifiers"`
	}
	if w := get(reader, proxy, "identifiers?url="+greeterURL); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &lookup) != nil || !slices.Equal(lookup.Identifiers, []string{"example.greeter"}) {
		t.Fatal("cached identifier lookup", w.Code, w.Body.String())
	}
	if got := releases(reader, proxy, "example.absent"); got != nil {
		t.Fatal("absent package listed", got)
	}
	// Login only confirms the credential, for readers too.
	for _, name := range []string{proxy, origin} {
		if w := nugetHTTP(t, s, reader, http.MethodPost, "/swift/"+name+"/login", nil, ""); w.Code != 200 {
			t.Fatal("reader login", name, w.Code, w.Body.String())
		}
	}

	// Stock SwiftPM resolves, builds and runs through the proxy.
	app := func(dir string) string {
		return write(filepath.Join(private, "app", dir), map[string]string{
			"Package.swift":          "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"App\",\n  dependencies: [.package(id: \"example.greeter\", from: \"1.0.0\")],\n  targets: [.executableTarget(name: \"App\", dependencies: [.product(name: \"Greeter\", package: \"example.greeter\")])])\n",
			"Sources/App/main.swift": "import Greeter\nprint(greet(\"registry\"))\n",
		})
	}
	consumer := app("first")
	login("reader", reader, proxy)
	mustSwift("reader", consumer, append([]string{"package"}, append(global("reader"), "resolve")...)...)
	wantPins := map[string]string{"example.greeter": "1.1.0", "example.words": "1.0.0"}
	t.Run("SwiftPM-proxy", func(t *testing.T) {
		checkSwiftPins(t, filepath.Join(consumer, "Package.resolved"), wantPins)
	})
	if out := mustSwift("reader", consumer, append([]string{"run"}, append(global("reader"), "App")...)...); !strings.Contains(out, "Hello, registry!!") {
		t.Fatal("stock SwiftPM program", out)
	}

	if runtime.GOOS == "darwin" {
		login("xcode", reader, proxy)
		dir := app("xcode")
		t.Run("Xcode-proxy", func(t *testing.T) {
			resolveSwiftWithXcode(t, home("xcode"), dir, registry(proxy), reader, wantPins)
		})
	}

	// In a group, the hosted member owns the identities it holds and the
	// proxy answers only for those no hosted member owns: example.words comes
	// from the hosted member though the remote has it too, example.greeter
	// from the proxy, and stock SwiftPM builds the graph drawn from both.
	if out, err := publish(local, "example.words", "1.0.0", words("Howdy")); err != nil {
		t.Fatal("publish to the hosted member", err, out)
	}
	localWords, err := os.ReadFile(filepath.Join(private, "scratch", local, "example.words-1.0.0", "example.words-1.0.0.zip"))
	if err != nil {
		t.Fatal(err)
	}
	if got := releases(reader, mixed, "example.greeter"); !slices.Equal(got, []string{"1.0.0", "1.1.0"}) {
		t.Fatal("group listing from its proxy member", got)
	}
	if got := releases(reader, mixed, "example.words"); !slices.Equal(got, []string{"1.0.0"}) {
		t.Fatal("group listing from its hosted member", got)
	}
	if got := checksum(reader, mixed, "example/words/1.0.0"); got != crypt.Digest(localWords) || got == crypt.Digest(wordsZip) {
		t.Fatal("the proxy member answered for an identity the hosted member owns", got)
	}
	if got := checksum(reader, mixed, "example/greeter/1.1.0"); got != crypt.Digest(greeterZip) {
		t.Fatal("group release from its proxy member", got)
	}
	if w := get(reader, mixed, "example/greeter/1.1.0.zip"); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), greeterZip) {
		t.Fatal("group archive from its proxy member", w.Code)
	}
	if w := get(reader, mixed, "identifiers?url="+greeterURL); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &lookup) != nil || !slices.Equal(lookup.Identifiers, []string{"example.greeter"}) {
		t.Fatal("group identifier lookup through its proxy member", w.Code, w.Body.String())
	}
	// A separate SwiftPM user: SwiftPM caches archives by identity and version
	// across registries, so the reader's cache already holds the remote's
	// example.words.
	grouped := app("group")
	login("group-reader", reader, mixed)
	if out := mustSwift("group-reader", grouped, append([]string{"run"}, append(global("group-reader"), "App")...)...); !strings.Contains(out, "Howdy, registry!!") {
		t.Fatal("stock SwiftPM through a group with a proxy member", out)
	}
	// A namespace owner confines an identity to its member, even one that
	// does not hold it; the group's review applies to its proxy member.
	if got := releases(reader, pinned, "example.greeter"); got != nil {
		t.Fatal("a pinned identity came from the proxy member", got)
	}
	if w := get(reader, pinned, "example/greeter/1.1.0"); w.Code != 404 {
		t.Fatal("a pinned release came from the proxy member", w.Code)
	}
	if got := releases(reader, reviewed, "example.greeter"); got != nil {
		t.Fatal("a reviewed group listed unassessed proxy releases", got)
	}
	if w := get(reader, reviewed, "example/greeter/1.1.0.zip"); w.Code != 403 {
		t.Fatal("a reviewed group served an unassessed proxy release", w.Code)
	}
	if w := get(reader, proxy, "example/words/1.0.0.zip"); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), wordsZip) {
		t.Fatal("proxy words archive", w.Code)
	}

	// Releases that do not verify are filled but never listed: a checksum
	// the archive does not match, a signed release, an archive that fails
	// the publication rules and metadata naming another package; a release
	// the remote marks unavailable is not listed at all.
	mustPublish("example.words", "1.1.0", words("Hi"))
	mustPublish("example.words", "1.2.0", words("Hey"))
	junk := []byte("PK\x05\x06" + strings.Repeat("\x00", 18) + "not a source archive")
	mustPublish("example.words", "1.3.0", words("Yo"))
	mustPublish("example.words", "1.4.0", words("Hiya"))
	mustPublish("example.words", "1.5.0", words("Howdy"))
	mustPublish("example.words", "2.0.0", words("Greetings"))
	setChecksum := func(sum string) func(map[string]any) {
		return func(document map[string]any) { document["resources"].([]any)[0].(map[string]any)["checksum"] = sum }
	}
	edits.Store(&swiftOriginEdits{
		static: map[string][]byte{"example/words/1.3.0.zip": junk},
		edit: map[string]func(map[string]any){
			"example/words/1.1.0": setChecksum(crypt.Digest(wordsZip)),
			"example/words/1.2.0": func(document map[string]any) {
				document["resources"].([]any)[0].(map[string]any)["signing"] = map[string]any{"signatureBase64Encoded": "AAAA", "signatureFormat": "cms-1.0.0"}
			},
			"example/words/1.3.0": setChecksum(crypt.Digest(junk)),
			"example/words/1.5.0": func(document map[string]any) { document["id"] = "example.other" },
			"example/words/2.0.0": func(document map[string]any) {
				document["metadata"] = map[string]any{"description": "Leaky", "repositoryURLs": []any{"https://user:secret@git.example.test/words.git"}}
			},
			"example/words": func(document map[string]any) {
				document["releases"].(map[string]any)["1.4.0"].(map[string]any)["problem"] = map[string]any{"status": 410, "title": "Gone"}
			},
		},
	})
	time.Sleep(1100 * time.Millisecond)
	if got := releases(reader, proxy, "example.words"); !slices.Equal(got, []string{"1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.5.0", "2.0.0"}) {
		t.Fatal("listing before fills", got)
	}
	for path, want := range map[string]int{"example/words/1.1.0": 502, "example/words/1.2.0": 502, "example/words/1.3.0.zip": 502, "example/words/1.5.0": 502, "example/words/1.4.0": 404} {
		if w := get(reader, proxy, path); w.Code < 400 || want == 404 && w.Code != 404 {
			t.Fatal("unverified release read", path, w.Code, want, w.Body.String())
		}
	}
	// Publisher metadata that fails the publication rules is dropped; the
	// verified release is still served.
	if w := get(reader, proxy, "example/words/2.0.0"); w.Code != 200 || strings.Contains(w.Body.String(), "secret") || strings.Contains(w.Body.String(), "Leaky") {
		t.Fatal("unchecked publisher metadata", w.Code, w.Body.String())
	}
	time.Sleep(2100 * time.Millisecond)
	if got := releases(reader, proxy, "example.words"); !slices.Equal(got, []string{"1.0.0", "2.0.0"}) {
		t.Fatal("unverified releases stayed listed after their retry window", got)
	}
	// Once the remote serves verifying bytes, a direct read fills the release
	// and it is listed again.
	edits.Store(&swiftOriginEdits{})
	if got := checksum(reader, proxy, "example/words/1.1.0"); got == crypt.Digest(wordsZip) {
		t.Fatal("refilled release kept the forged checksum")
	}
	if got := releases(reader, proxy, "example.words"); !slices.Contains(got, "1.1.0") || slices.Contains(got, "1.2.0") {
		t.Fatal("listing after a verified refill", got)
	}

	// A remote that later serves other bytes for a cached release cannot
	// replace it, even on a forced refresh.
	moved := mustPublish("example.moved", "1.0.0", words("Moved"))
	edits.Store(&swiftOriginEdits{
		static: map[string][]byte{"example/greeter/1.1.0.zip": moved},
		edit:   map[string]func(map[string]any){"example/greeter/1.1.0": setChecksum(crypt.Digest(moved))},
	})
	for _, headers := range [][]string{nil, {"Cache-Control", "no-cache"}} {
		if w := get(reader, proxy, "example/greeter/1.1.0.zip", headers...); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), greeterZip) {
			t.Fatal("cached release replaced", headers, w.Code)
		}
	}
	edits.Store(&swiftOriginEdits{})

	// Denial and deletion withdraw cached releases.
	greeterPath := swiftpkg.ArchivePath(swiftpkg.Identity{Scope: "example", Name: "greeter"}, "1.1.0")
	decide := func(repo, path, digest, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, repo, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide(proxy, greeterPath, crypt.Digest(greeterZip), "denied")
	if got := releases(reader, proxy, "example.greeter"); !slices.Equal(got, []string{"1.0.0"}) {
		t.Fatal("denied release listed", got)
	}
	for _, path := range []string{"example/greeter/1.1.0.zip", "example/greeter/1.1.0", "example/greeter/1.1.0/Package.swift"} {
		if w := get(reader, proxy, path); w.Code != 403 {
			t.Fatal("denied release read", path, w.Code)
		}
	}
	decide(proxy, greeterPath, crypt.Digest(greeterZip), "allowed")
	wordsPath := swiftpkg.ArchivePath(swiftpkg.Identity{Scope: "example", Name: "words"}, "1.0.0")
	api := lifecycleHTTP(t, s, owner)
	lifecycle := func(action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, admin, proxy, wordsPath)
		if err != nil {
			t.Fatal(err)
		}
		request := store.ArtifactStateRequest{Path: wordsPath, Digest: crypt.Digest(wordsZip), Action: action, ExpectedRevision: state.Revision,
			Reason: "Owned Swift proxy lifecycle proof"}
		if w := api("PUT", "/api/v1/repositories/"+proxy+"/artifacts/lifecycle", request, "swift-proxy-"+action); w.Code != 200 {
			t.Fatalf("%s Swift proxy release: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	lifecycle("delete")
	if got := releases(reader, proxy, "example.words"); slices.Contains(got, "1.0.0") {
		t.Fatal("deleted release listed", got)
	}
	if w := get(reader, proxy, "example/words/1.0.0.zip"); w.Code != 404 {
		t.Fatal("deleted release read", w.Code)
	}
	lifecycle("restore")
	if w := get(reader, proxy, "example/words/1.0.0.zip"); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), wordsZip) {
		t.Fatal("restored release", w.Code)
	}

	// Under review only cached, allowed releases are listed; a direct read
	// fills a release so it can be assessed.
	if got := releases(reader, review, "example.greeter"); got != nil {
		t.Fatal("review proxy listed unassessed releases", got)
	}
	for _, path := range []string{"example/greeter/1.0.0", "example/greeter/1.0.0.zip"} {
		if w := get(reader, review, path); w.Code != 403 {
			t.Fatal("review proxy served an unassessed release", path, w.Code)
		}
	}
	decide(review, swiftpkg.ArchivePath(swiftpkg.Identity{Scope: "example", Name: "greeter"}, "1.0.0"), crypt.Digest(greeterOld), "allowed")
	if got := releases(reader, review, "example.greeter"); !slices.Equal(got, []string{"1.0.0"}) {
		t.Fatal("review proxy after approval", got)
	}

	// With the remote down, catalogs within the stale window and cached
	// releases are served: stock SwiftPM resolves and builds from scratch,
	// now with the refilled example.words 1.1.0.
	offline.Store(true)
	time.Sleep(1100 * time.Millisecond)
	// The stale catalog offers only cached releases: greeter 1.0.0 was never
	// filled by this proxy.
	if got := releases(reader, proxy, "example.greeter"); !slices.Equal(got, []string{"1.1.0"}) {
		t.Fatal("offline listing", got)
	}
	if got := releases(reader, proxy, "example.words"); !slices.Equal(got, []string{"1.0.0", "1.1.0", "2.0.0"}) {
		t.Fatal("offline listing offers uncached releases", got)
	}
	login("offline", reader, proxy)
	offlineApp := app("offline")
	mustSwift("offline", offlineApp, append([]string{"package"}, append(global("offline"), "resolve")...)...)
	if out := mustSwift("offline", offlineApp, append([]string{"run"}, append(global("offline"), "App")...)...); !strings.Contains(out, "Hi, registry!!") {
		t.Fatal("offline stock SwiftPM program", out)
	}
	if w := get(reader, proxy, "example/words/1.3.0"); w.Code == 200 {
		t.Fatal("an uncached release was served with the remote down")
	}
	offline.Store(false)

	// The proxy is read-only, and another tenant sees nothing.
	if out, err := publish(proxy, "example.words", "9.0.0", words("Proxy")); err == nil {
		t.Fatal("stock publication to a proxy accepted", out)
	}
	if w := nugetHTTP(t, s, owner, http.MethodPut, "/swift/"+proxy+"/example/words/9.0.0", []byte("--x--\r\n"), "multipart/form-data; boundary=x"); w.Code != 405 {
		t.Fatal("proxy publication", w.Code)
	}
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "cratectl-swift-proxy-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"example/greeter", "example/greeter/1.1.0.zip", "identifiers?url=" + greeterURL} {
		if w := get(other, proxy, path); w.Code == 200 {
			t.Fatal("another tenant read the proxy", path)
		}
	}
	if foreignAuth.Load() != 0 || calls.Load() == 0 {
		t.Fatal("origin credential use", foreignAuth.Load(), calls.Load())
	}
}
