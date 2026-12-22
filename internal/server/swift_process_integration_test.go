//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/swiftpkg"
	"ctlplne.dev/cratectl/internal/testnet"
	"github.com/jackc/pgx/v5"
)

// Stock SwiftPM publishes three releases to a hosted Swift registry, then a
// consumer resolves an application whose registry dependency has its own
// registry dependency, builds it and runs it. Reader publication, changed
// bytes for a published version, signed publication, review, denial, delete
// and restore, and another tenant's equal identifier all fail closed.
func TestSwiftRegistryWithStockSwiftPMAcrossPolicyLifecycleAndTenants(t *testing.T) {
	swift, err := exec.LookPath("swift")
	if err != nil {
		t.Fatal("stock swift is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	const repo, reviewRepo = "swift-packages", "swift-review"
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "swift-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.SwiftFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: reviewRepo, Format: store.SwiftFormat, Mode: "hosted", Access: "tenant", RequireReview: true})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.ServeHTTP(w, r)
	})}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	registry := func(name string) string { return server.URL + "/swift/" + name + "/" }

	private := t.TempDir()
	tokens := map[string]string{"admin": owner, "reader": reader}
	swiftEnv := func(user string) []string {
		home := filepath.Join(private, "home", user)
		return []string{"PATH=/usr/bin:/bin:" + filepath.Dir(swift), "HOME=" + home, "TMPDIR=" + filepath.Join(private, "tmp"), "NO_PROXY=*", "no_proxy=*"}
	}
	global := func(user string) []string {
		home := filepath.Join(private, "home", user)
		return []string{"--disable-keychain", "--netrc", "--netrc-file", filepath.Join(home, ".netrc"), "--config-path", filepath.Join(home, "config"),
			"--security-path", filepath.Join(home, "security"), "--cache-path", filepath.Join(home, "cache")}
	}
	runSwift := func(user, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(swift, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = swiftEnv(user), dir, &out, &out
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
	for _, user := range []string{"admin", "reader"} {
		home := filepath.Join(private, "home", user)
		for _, dir := range []string{home, filepath.Join(private, "tmp")} {
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(home, ".netrc"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, "token"), []byte(tokens[user]), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("stock %s", strings.SplitN(mustSwift("admin", private, "--version"), "\n", 2)[0])
	// Stock login refuses a non-HTTPS registry URL, so write what login records
	// for a token credential: the registry's token authentication in the
	// shared configuration and the token in the netrc file SwiftPM reads.
	login := func(user, name string) {
		t.Helper()
		home := filepath.Join(private, "home", user)
		config, err := json.Marshal(map[string]any{"version": 1,
			"registries":     map[string]any{"[default]": map[string]any{"url": registry(name), "supportsAvailability": false}},
			"authentication": map[string]any{"127.0.0.1": map[string]any{"type": "token"}}})
		if err != nil || os.MkdirAll(filepath.Join(home, "config"), 0700) != nil ||
			os.WriteFile(filepath.Join(home, "config", "registries.json"), config, 0600) != nil ||
			os.WriteFile(filepath.Join(home, ".netrc"), []byte("machine 127.0.0.1 login token password "+tokens[user]+"\n"), 0600) != nil {
			t.Fatal("registry credential configuration", err)
		}
	}
	write := func(dir string, files map[string]string) {
		t.Helper()
		for file, body := range files {
			path := filepath.Join(dir, file)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
				t.Fatal("package source", path, err)
			}
		}
	}
	source := func(name, version, greeting string) string {
		dir := filepath.Join(private, "source", name+"-"+version)
		files := map[string]string{}
		switch name {
		case "Words":
			files["Package.swift"] = "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Words\", products: [.library(name: \"Words\", targets: [\"Words\"])], targets: [.target(name: \"Words\")])\n"
			files["Sources/Words/Words.swift"] = "public let salutation = \"" + greeting + "\"\n"
		case "Greeter":
			files["Package.swift"] = "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Greeter\", products: [.library(name: \"Greeter\", targets: [\"Greeter\"])],\n  dependencies: [.package(id: \"example.words\", from: \"1.0.0\")],\n  targets: [.target(name: \"Greeter\", dependencies: [.product(name: \"Words\", package: \"example.words\")])])\n"
			files["Sources/Greeter/Greeter.swift"] = "import Words\npublic func greet(_ name: String) -> String { \"\\(salutation), \\(name)" + greeting + "\" }\n"
			files["package-metadata.json"] = `{"description":"Owned greeter","repositoryURLs":["https://git.example.test/owned/greeter.git"],"author":{"name":"Owned platform"}}`
		}
		write(dir, files)
		return dir
	}
	publish := func(user, name, id, version, dir string, extra ...string) (string, error) {
		t.Helper()
		scratch := filepath.Join(private, "scratch", id+"-"+version+"-"+user)
		if err := os.MkdirAll(scratch, 0700); err != nil {
			t.Fatal(err)
		}
		args := append([]string{"package-registry"}, global(user)...)
		args = append(args, "publish", id, version, "--url", registry(name), "--scratch-directory", scratch, "--allow-insecure-http")
		return runSwift(user, dir, append(args, extra...)...)
	}
	archive := func(id, version, user string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(private, "scratch", id+"-"+version+"-"+user, id+"-"+version+".zip"))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	get := func(token, name, path string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := nugetHTTP(t, s, token, http.MethodGet, "/swift/"+name+"/"+path, nil, "", "Accept", "application/vnd.swift.registry.v1+json")
		if w.Code != want {
			t.Fatalf("Swift registry %s %s: got %d, want %d: %.300s", name, path, w.Code, want, w.Body.String())
		}
		return w
	}
	releases := func(token, name, id string) []string {
		t.Helper()
		var out struct {
			Releases map[string]struct {
				URL string `json:"url"`
			} `json:"releases"`
		}
		w := nugetHTTP(t, s, token, http.MethodGet, "/swift/"+name+"/"+strings.Replace(id, ".", "/", 1), nil, "")
		if w.Code == 404 {
			return nil
		}
		if w.Code != 200 || w.Header().Get("Content-Version") != "1" || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("release list %d %s", w.Code, w.Body.String())
		}
		var versions []string
		for version, release := range out.Releases {
			if release.URL != registry(name)+strings.Replace(id, ".", "/", 1)+"/"+version {
				t.Fatal("release URL", release.URL)
			}
			versions = append(versions, version)
		}
		return versions
	}

	// Publication with stock SwiftPM.
	login("admin", repo)
	for _, release := range []struct{ name, id, version, greeting string }{
		{"Words", "example.words", "1.0.0", "Hello"}, {"Greeter", "example.greeter", "1.0.0", "!"}, {"Greeter", "example.greeter", "1.1.0", "!!"}} {
		if out, err := publish("admin", repo, release.id, release.version, source(release.name, release.version, release.greeting)); err != nil {
			t.Fatal("publish", release.id, release.version, err, out)
		}
	}
	greeter := archive("example.greeter", "1.1.0", "admin")
	var metadata struct {
		ID        string `json:"id"`
		Version   string `json:"version"`
		Resources []struct {
			Name     string `json:"name"`
			Type     string `json:"type"`
			Checksum string `json:"checksum"`
		} `json:"resources"`
		Metadata struct {
			Description    string   `json:"description"`
			RepositoryURLs []string `json:"repositoryURLs"`
		} `json:"metadata"`
		PublishedAt string `json:"publishedAt"`
	}
	if err := json.Unmarshal(get(reader, repo, "example/greeter/1.1.0", 200).Body.Bytes(), &metadata); err != nil || metadata.ID != "example.greeter" ||
		metadata.Version != "1.1.0" || len(metadata.Resources) != 1 || metadata.Resources[0].Checksum != crypt.Digest(greeter) ||
		metadata.Resources[0].Name != "source-archive" || metadata.Metadata.Description != "Owned greeter" || !regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`).MatchString(metadata.PublishedAt) {
		t.Fatalf("release metadata %v %#v", err, metadata)
	}
	if w := get(reader, repo, "EXAMPLE/Greeter/1.1.0.zip", 200); !bytes.Equal(w.Body.Bytes(), greeter) || w.Header().Get("Digest") == "" {
		t.Fatal("case-insensitive archive download changed bytes")
	}
	if manifest := get(reader, repo, "example/greeter/1.1.0/Package.swift", 200); !strings.Contains(manifest.Body.String(), `.package(id: "example.words"`) ||
		manifest.Header().Get("Content-Type") != "text/x-swift" {
		t.Fatal("manifest", manifest.Body.String())
	}
	var lookup struct {
		Identifiers []string `json:"identifiers"`
	}
	if err := json.Unmarshal(get(reader, repo, "identifiers?url=https://git.example.test/owned/greeter.git", 200).Body.Bytes(), &lookup); err != nil ||
		len(lookup.Identifiers) != 1 || lookup.Identifiers[0] != "example.greeter" {
		t.Fatal("identifier lookup", lookup, err)
	}

	// Stock consumption: resolve, build and run an application.
	app := filepath.Join(private, "source", "App")
	appFiles := map[string]string{
		"Package.swift":          "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"App\",\n  dependencies: [.package(id: \"example.greeter\", from: \"1.0.0\")],\n  targets: [.executableTarget(name: \"App\", dependencies: [.product(name: \"Greeter\", package: \"example.greeter\")])])\n",
		"Sources/App/main.swift": "import Greeter\nprint(greet(\"registry\"))\n",
	}
	write(app, appFiles)
	login("reader", repo)
	consumer := append([]string{"package"}, global("reader")...)
	mustSwift("reader", app, append(consumer, "resolve")...)
	resolved, err := os.ReadFile(filepath.Join(app, "Package.resolved"))
	if err != nil || !bytes.Contains(resolved, []byte(`"identity" : "example.greeter"`)) || !bytes.Contains(resolved, []byte(`"version" : "1.1.0"`)) ||
		!bytes.Contains(resolved, []byte(`"identity" : "example.words"`)) || !bytes.Contains(resolved, []byte(`"kind" : "registry"`)) {
		t.Fatal("Package.resolved", err, string(resolved))
	}
	if out := mustSwift("reader", app, append([]string{"run"}, append(global("reader"), "App")...)...); !strings.Contains(out, "Hello, registry!!") {
		t.Fatal("built application output", out)
	}
	// A reader credential revoked through credential administration stops
	// stock SwiftPM's next resolution at once; each attempt starts from an
	// empty cache and package directory.
	revocable, revoke := issuedReader(t, s, owner, "swift-revoked")
	resolveAs := func(user string) (string, error) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(private, "home", user), 0700); err != nil {
			t.Fatal(err)
		}
		tokens[user] = revocable
		login(user, repo)
		dir := filepath.Join(private, "source", "App-"+user)
		write(dir, appFiles)
		return runSwift(user, dir, append(append([]string{"package"}, global(user)...), "resolve")...)
	}
	if out, err := resolveAs("revoked-before"); err != nil {
		t.Fatal("resolve with an issued reader credential", err, out)
	}
	revoke()
	if out, err := resolveAs("revoked-after"); err == nil {
		t.Fatal("stock SwiftPM resolved with a revoked credential", out)
	}

	// Publication failures.
	if out, err := publish("reader", repo, "example.greeter", "1.2.0", source("Greeter", "1.2.0", "?")); err == nil {
		t.Fatal("reader publication accepted", out)
	}
	if out, err := publish("admin", repo, "example.greeter", "1.1.0", source("Greeter", "1.1.0-changed", "?!")); err == nil {
		t.Fatal("changed bytes accepted for a published version", out)
	}
	if !bytes.Equal(get(reader, repo, "example/greeter/1.1.0.zip", 200).Body.Bytes(), greeter) {
		t.Fatal("published bytes changed")
	}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	part, _ := form.CreateFormFile("source-archive", "x.zip")
	_, _ = part.Write(greeter)
	signature, _ := form.CreateFormFile("source-archive-signature", "x.sig")
	_, _ = signature.Write([]byte("unverified"))
	_ = form.Close()
	if w := nugetHTTP(t, s, owner, http.MethodPut, "/swift/"+repo+"/example/signed/1.0.0", body.Bytes(), form.FormDataContentType()); w.Code != 422 {
		t.Fatal("signed publication without verification", w.Code, w.Body.String())
	}
	broken := filepath.Join(private, "source", "Broken")
	write(broken, map[string]string{"Package.swift": "import PackageDescription\n", "Sources/B/B.swift": "let b = 1\n"})
	if out, err := publish("admin", repo, "example.broken", "1.0.0", broken); err == nil {
		t.Fatal("manifest without tools version accepted", out)
	}

	// Policy: denial, lifecycle and review all act on exact bytes.
	path := swiftpkg.ArchivePath(swiftpkg.Identity{Scope: "example", Name: "greeter"}, "1.1.0")
	decide := func(name, decision string, digest string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, name, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide(repo, "denied", crypt.Digest(greeter))
	if got := releases(reader, repo, "example.greeter"); len(got) != 1 || got[0] != "1.0.0" {
		t.Fatal("denied release listed", got)
	}
	get(reader, repo, "example/greeter/1.1.0.zip", 403)
	get(reader, repo, "example/greeter/1.1.0", 403)
	decide(repo, "allowed", crypt.Digest(greeter))
	api := lifecycleHTTP(t, s, owner)
	lifecycle := func(action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, admin, repo, path)
		if err != nil {
			t.Fatal(err)
		}
		request := store.ArtifactStateRequest{Path: path, Digest: crypt.Digest(greeter), Action: action, ExpectedRevision: state.Revision,
			Reason: "Owned Swift registry lifecycle proof"}
		if w := api("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", request, "swift-"+action); w.Code != 200 {
			t.Fatalf("%s Swift release: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	lifecycle("delete")
	if got := releases(reader, repo, "example.greeter"); len(got) != 1 {
		t.Fatal("deleted release listed", got)
	}
	get(reader, repo, "example/greeter/1.1.0.zip", 404)
	if out, err := publish("admin", repo, "example.greeter", "1.1.0", source("Greeter", "1.1.0", "!!")); err == nil {
		t.Fatal("deleted version republished", out)
	}
	lifecycle("restore")
	if !bytes.Equal(get(reader, repo, "example/greeter/1.1.0.zip", 200).Body.Bytes(), greeter) {
		t.Fatal("restored release changed bytes")
	}
	login("admin", reviewRepo)
	if out, err := publish("admin", reviewRepo, "example.words", "1.0.0", source("Words", "1.0.0", "Hello")); err != nil {
		t.Fatal("publish under review", err, out)
	}
	if got := releases(reader, reviewRepo, "example.words"); len(got) != 0 {
		t.Fatal("unreviewed release listed", got)
	}
	words := archive("example.words", "1.0.0", "admin")
	path = swiftpkg.ArchivePath(swiftpkg.Identity{Scope: "example", Name: "words"}, "1.0.0")
	get(reader, reviewRepo, "example/words/1.0.0.zip", 403)
	decide(reviewRepo, "allowed", crypt.Digest(words))
	if got := releases(reader, reviewRepo, "example.words"); len(got) != 1 || !bytes.Equal(get(reader, reviewRepo, "example/words/1.0.0.zip", 200).Body.Bytes(), words) {
		t.Fatal("approved release", got)
	}

	// Retention keeps each package's newest release (ADR 0155): stock
	// SwiftPM cannot resolve a retired release until it is restored.
	const retainedRepo = "swift-retained"
	mavenRepositories(t, s, admin, store.Repository{Name: retainedRepo, Format: store.SwiftFormat, Mode: "hosted", Access: "tenant"})
	tokens["retention-admin"] = owner
	login("retention-admin", retainedRepo)
	for _, release := range [][2]string{{"1.0.0", "Hello"}, {"1.1.0", "Hello again"}, {"2.0.0", "Hello there"}} {
		if out, err := publish("retention-admin", retainedRepo, "example.words", release[0], source("Words", release[0], release[1])); err != nil {
			t.Fatal("publish", release[0], err, out)
		}
	}
	items, progress := retainNewest(t, s, database.OwnerDSN, owner, admin, retainedRepo, 1)
	release := func(version string) store.RetentionItem { return items["packages/example/words/"+version+".zip"] }
	if progress["retired"] != int64(2) || release("2.0.0").Status != "newest" || release("1.1.0").Status != "eligible" || release("1.0.0").Status != "eligible" {
		t.Fatal("release retention", progress, items)
	}
	if got := releases(reader, retainedRepo, "example.words"); !slices.Equal(got, []string{"2.0.0"}) {
		t.Fatal("releases after retention", got)
	}
	consumers := 0
	resolveExact := func(version string) (string, error) {
		t.Helper()
		consumers++
		user := "retention-consumer-" + strconv.Itoa(consumers)
		tokens[user] = reader
		if err := os.MkdirAll(filepath.Join(private, "home", user), 0700); err != nil {
			t.Fatal(err)
		}
		login(user, retainedRepo)
		dir := filepath.Join(private, "source", "Consumer-"+user)
		write(dir, map[string]string{
			"Package.swift": "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Consumer\",\n  dependencies: [.package(id: \"example.words\", exact: \"" + version +
				"\")],\n  targets: [.executableTarget(name: \"Consumer\", dependencies: [.product(name: \"Words\", package: \"example.words\")])])\n",
			"Sources/Consumer/main.swift": "import Words\nprint(salutation)\n",
		})
		out, err := runSwift(user, dir, append(append([]string{"package"}, global(user)...), "resolve")...)
		if err != nil {
			return out, err
		}
		resolved, err := os.ReadFile(filepath.Join(dir, "Package.resolved"))
		if err != nil || !bytes.Contains(resolved, []byte(`"version" : "`+version+`"`)) {
			t.Fatal("Package.resolved", version, err, string(resolved))
		}
		return out, nil
	}
	if out, err := resolveExact("2.0.0"); err != nil {
		t.Fatal("the newest release after retention", err, out)
	}
	if out, err := resolveExact("1.1.0"); err == nil {
		t.Fatal("stock SwiftPM resolved a retired release", out)
	}
	restoreRetired(t, s, owner, retainedRepo, release("1.1.0"))
	if out, err := resolveExact("1.1.0"); err != nil {
		t.Fatal("a restored release", err, out)
	}

	// Another tenant's equal identifier is its own package.
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "swift-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	otherIdentity, err := s.DB.Authenticate(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, otherIdentity, store.Repository{Name: repo, Format: store.SwiftFormat, Mode: "hosted", Access: "tenant"})
	if got := releases(other, repo, "example.greeter"); len(got) != 0 {
		t.Fatal("another tenant saw this tenant's releases", got)
	}
	get(other, repo, "example/greeter/1.1.0.zip", 404)
}

// swiftClientImage is the official Swift 6.4 image (Ubuntu 24.04). Stock
// SwiftPM trusts only the platform's trust store (the keychain on macOS, the
// system bundle on Linux, with no variable to name another CA), so journeys
// that need the operator's CA run it in this image.
const swiftClientImage = "docker.io/library/swift@sha256:bebbd782deedca01bba833c13bc9c59fdedfe021d6ef297d257e2ea316998a64"

// The Swift template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: over HTTPS, a writer sets the
// registry, logs in with a writer's token file and publishes an unsigned
// release with the template's lines, and a reader sets the registry, logs
// in with a reader's token file and resolves a package that depends on the
// release by identity. The template asks for the operator's CA in the
// system trust store, so SwiftPM runs in the official Swift image, whose
// script installs the CA there first; the container reaches the
// installation as example.com, which the test certificate names. Without
// that CA the same resolution is refused before any request reaches the
// server.
func TestClientConfigurationSwiftTemplateWorksWithStockSwiftPM(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("docker is required to run stock SwiftPM with the operator's CA; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "swift-template-other", true)
	defer done()
	_, port, _ := strings.Cut(strings.TrimPrefix(p.base, "https://"), ":")
	p.s.PublicURL = "https://example.com:" + port
	const repo = "swift-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.SwiftFormat, Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "template-reader")
	var copied struct {
		Templates map[string]string
		Errors    []string
		Page      string
	}
	if err := json.Unmarshal(runBrowserScript(t, clientTemplatesBrowserScript, p.base, p.sourceOwner, repo), &copied); err != nil {
		t.Fatal(err)
	}
	template := copied.Templates[repo]
	if len(copied.Errors) != 0 || strings.Contains(copied.Page, p.sourceOwner) || strings.Contains(template, p.sourceOwner) || strings.Contains(template, reader) {
		t.Fatal("copied template", template, copied.Errors)
	}
	t.Logf("%s template:\n%s", repo, template)
	var set, login, resolve, publish string
	for _, line := range strings.Split(template, "\n") {
		switch {
		case strings.HasPrefix(line, "swift package-registry set "):
			set = line
		case strings.HasPrefix(line, "swift package-registry login "):
			login = line
		case line == "swift package resolve":
			resolve = line
		case strings.HasPrefix(line, "swift package-registry publish "):
			publish = line
		}
	}
	if set == "" || login == "" || resolve == "" || publish == "" || !strings.Contains(template, "Trust the operator CA in the system trust store first") {
		t.Fatal("the Swift template changed shape", template)
	}
	work := filepath.Join(t.TempDir(), "work")
	for name, body := range map[string]string{
		"ca.crt":                          string(mustRead(t, p.caFile)),
		"writer.token":                    p.sourceOwner,
		"reader.token":                    reader,
		"words/Package.swift":             "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Words\", products: [.library(name: \"Words\", targets: [\"Words\"])], targets: [.target(name: \"Words\")])\n",
		"words/Sources/Words/Words.swift": "public let salutation = \"Hello from the Swift template\"\n",
		"app/Package.swift": "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"App\", dependencies: [.package(id: \"example.words\", from: \"1.0.0\")],\n" +
			"  targets: [.target(name: \"App\", dependencies: [.product(name: \"Words\", package: \"example.words\")])])\n",
		"app/Sources/App/App.swift": "import Words\npublic let message = salutation\n",
	} {
		path := filepath.Join(work, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil || os.WriteFile(path, []byte(body), 0o644) != nil {
			t.Fatal("write", name, err)
		}
	}
	run := func(label, dir, token, last string, trusted bool) (string, error) {
		t.Helper()
		script := "mkdir -p \"$HOME\"\n" + set + "\n" + strings.ReplaceAll(login, "/private/path/reader.token", "/work/"+token) + "\n" + last + "\n"
		if trusted {
			script = "cp /work/ca.crt /usr/local/share/ca-certificates/cratectl-operator.crt\nupdate-ca-certificates >/dev/null\n" + script
		}
		// SwiftPM on Linux builds a release's source archive with zip, which
		// the official image leaves out.
		if strings.Contains(last, "package-registry publish") {
			script = "apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends zip >/dev/null\n" + script
		}
		// The container runs as root to change its trust store; on exit it
		// hands what it wrote back to the test's user, who removes it
		// afterwards.
		script = "trap 'chown -R " + strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid()) + " /work 2>/dev/null || true' EXIT\n" + script
		var out bytes.Buffer
		cmd := exec.Command(docker, "run", "--rm", "--pull", "never", "--name", "cratectl-swift-template-"+label, "--add-host", "example.com:host-gateway",
			"-v", work+":/work", "-w", "/work/"+dir, "-e", "HOME=/work/home-"+label, "-e", "NO_PROXY=*", "-e", "no_proxy=*",
			swiftClientImage, "sh", "-eu", "-c", script)
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	if out, err := exec.Command(docker, "images", "-q", swiftClientImage).Output(); err != nil || strings.TrimSpace(string(out)) == "" {
		if out, err := exec.Command(docker, "pull", swiftClientImage).CombinedOutput(); err != nil {
			t.Fatal("docker pull", err, string(out))
		}
	}
	if out, err := run("writer", "words", "writer.token", strings.NewReplacer("SCOPE.NAME", "example.words", "VERSION", "1.0.0").Replace(publish), true); err != nil {
		t.Fatal("swift package-registry publish through the template", err, out)
	}
	var reached atomic.Int64
	count := func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/swift/") {
			reached.Add(1)
		}
		return false
	}
	p.intercept.Store(&count)
	out, err := run("untrusted", "app", "reader.token", resolve, false)
	p.intercept.Store(nil)
	if err == nil || reached.Load() != 0 {
		t.Fatal("SwiftPM sent a request to a server it could not verify", err, reached.Load(), out)
	}
	os.RemoveAll(filepath.Join(work, "app", ".build"))
	if out, err := run("reader", "app", "reader.token", resolve, true); err != nil {
		t.Fatal("swift package resolve through the template", err, out)
	}
	found := false
	filepath.WalkDir(filepath.Join(work, "app", ".build"), func(name string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && entry.Name() == "Words.swift" && strings.Contains(string(mustRead(t, name)), "Hello from the Swift template") {
			found = true
		}
		return nil
	})
	if !found {
		t.Fatal("SwiftPM did not fetch the published release")
	}
}
