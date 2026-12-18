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
	"slices"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/swiftpkg"
	"ctlplne.dev/cratectl/internal/testnet"
	"github.com/jackc/pgx/v5"
)

// Stock SwiftPM publishes to two hosted members and resolves, builds and runs
// an application through ordered Swift groups. The first member holding a
// package identity owns every release of it, explicit scope owners override
// order, and identifier lookup answers only for owners. A denied or deleted
// owner release is never replaced by a lower member's bytes. Review, a
// restricted member, another tenant and publication to the group fail closed.
func TestSwiftGroupWithStockSwiftPMOwnsIdentitiesAcrossPolicyAndTenants(t *testing.T) {
	swift, err := exec.LookPath("swift")
	if err != nil {
		t.Fatal("stock swift is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	const team, shared, secret = "cratectl-swift-team", "cratectl-swift-shared", "cratectl-swift-secret"
	const all, sharedFirst, explicit, review, guarded = "cratectl-swift-all", "cratectl-swift-shared-first", "cratectl-swift-explicit", "cratectl-swift-review", "cratectl-swift-guarded"
	members := []string{team, shared}
	mavenRepositories(t, s, admin,
		store.Repository{Name: team, Format: store.SwiftFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: shared, Format: store.SwiftFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: secret, Format: store.SwiftFormat, Mode: "hosted", Access: "restricted"},
		store.Repository{Name: all, Format: store.SwiftFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: sharedFirst, Format: store.SwiftFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{shared, team}}},
		store.Repository{Name: explicit, Format: store.SwiftFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{"example/": shared}}},
		store.Repository{Name: review, Format: store.SwiftFormat, Mode: "group", Access: "tenant", RequireReview: true,
			Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: guarded, Format: store.SwiftFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{secret}}})
	for label, invalid := range map[string]store.Repository{
		"group of groups":     {Name: "cratectl-swift-nested", Format: store.SwiftFormat, Mode: "group", Settings: store.RepositorySettings{Members: []string{all}}},
		"uppercase owner":     {Name: "cratectl-swift-upper", Format: store.SwiftFormat, Mode: "group", Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{"Example/": shared}}},
		"dotted owner":        {Name: "cratectl-swift-dotted", Format: store.SwiftFormat, Mode: "group", Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{"example.words/": shared}}},
		"too deep owner":      {Name: "cratectl-swift-deep", Format: store.SwiftFormat, Mode: "group", Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{"example/words/x/": shared}}},
		"other format member": {Name: "cratectl-swift-mixed", Format: store.SwiftFormat, Mode: "group", Settings: store.RepositorySettings{Members: []string{"cratectl-swift-pub"}}},
	} {
		if label == "other format member" {
			mavenRepositories(t, s, admin, store.Repository{Name: "cratectl-swift-pub", Format: store.PubFormat, Mode: "hosted", Access: "tenant"})
		}
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error { return store.CreateRepository(ctx, tx, admin, invalid) }); err == nil {
			t.Fatal("accepted", label)
		}
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "swift-group-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	registry := func(name string) string { return server.URL + "/swift/" + name + "/" }

	// Each home is one SwiftPM user: its own configuration, credential,
	// fingerprint store and cache.
	private := t.TempDir()
	tokens := map[string]string{}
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
	// Stock login refuses a non-HTTPS registry URL, so write what login
	// records for a token credential.
	login := func(user, token, name string) {
		t.Helper()
		tokens[user] = token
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
	const wordsURL, greeterURL = "https://git.example.test/shared/words.git", "https://git.example.test/shared/greeter.git"
	words := func(greeting, metadata string) map[string]string {
		files := map[string]string{
			"Package.swift":             "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Words\", products: [.library(name: \"Words\", targets: [\"Words\"])], targets: [.target(name: \"Words\")])\n",
			"Sources/Words/Words.swift": "public let salutation = \"" + greeting + "\"\n",
		}
		if metadata != "" {
			files["package-metadata.json"] = metadata
		}
		return files
	}
	greeter := map[string]string{
		"Package.swift":                 "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Greeter\", products: [.library(name: \"Greeter\", targets: [\"Greeter\"])],\n  dependencies: [.package(id: \"example.words\", from: \"1.0.0\")],\n  targets: [.target(name: \"Greeter\", dependencies: [.product(name: \"Words\", package: \"example.words\")])])\n",
		"Sources/Greeter/Greeter.swift": "import Words\npublic func greet(_ name: String) -> String { \"\\(salutation), \\(name)!\" }\n",
		"package-metadata.json":         `{"description":"Shared greeter","repositoryURLs":["` + greeterURL + `"]}`,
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
	mustPublish := func(name, id, version string, files map[string]string) {
		t.Helper()
		if out, err := publish(name, id, version, files); err != nil {
			t.Fatal("publish", name, id, version, err, out)
		}
	}
	// team holds example.words 1.0.0 without a source URL; shared holds
	// example.words 1.0.0, 1.1.0 and 2.0.0 with other bytes declaring
	// wordsURL, and example.greeter, which depends on example.words from
	// 1.0.0.
	mustPublish(team, "example.words", "1.0.0", words("Hello", ""))
	for _, version := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		mustPublish(shared, "example.words", version, words("Howdy", `{"repositoryURLs":["`+wordsURL+`"]}`))
	}
	mustPublish(shared, "example.greeter", "1.0.0", greeter)
	mustPublish(secret, "example.hidden", "1.0.0", words("Secret", ""))
	t.Logf("stock %s", strings.SplitN(mustSwift("publisher", private, "--version"), "\n", 2)[0])

	get := func(token, name, path string) *httptest.ResponseRecorder {
		t.Helper()
		return nugetHTTP(t, s, token, http.MethodGet, "/swift/"+name+"/"+path, nil, "", "Accept", "application/vnd.swift.registry.v1+json")
	}
	digestOf := func(name, path string) string {
		t.Helper()
		w := get(owner, name, path)
		if w.Code != 200 {
			t.Fatal("hosted archive", name, path, w.Code)
		}
		return crypt.Digest(w.Body.Bytes())
	}
	teamWords, sharedWords := digestOf(team, "example/words/1.0.0.zip"), digestOf(shared, "example/words/1.0.0.zip")
	if teamWords == sharedWords {
		t.Fatal("members hold identical words archives")
	}
	// releases lists VERSION@CHECKSUM through a group, checking each release
	// URL is the group's own and each checksum is the group's archive digest;
	// none for a 404.
	releases := func(token, name, id string) string {
		t.Helper()
		path := strings.Replace(id, ".", "/", 1)
		w := get(token, name, path)
		if w.Code == 404 {
			return ""
		}
		var listing struct {
			Releases map[string]struct {
				URL string `json:"url"`
			} `json:"releases"`
		}
		if w.Code != 200 || w.Header().Get("Content-Version") != "1" || json.Unmarshal(w.Body.Bytes(), &listing) != nil {
			t.Fatal("group listing", name, id, w.Code, w.Body.String())
		}
		var out []string
		for version, release := range listing.Releases {
			if release.URL != registry(name)+path+"/"+version {
				t.Fatal("group release URL", release.URL)
			}
			var metadata struct {
				Resources []struct {
					Checksum string `json:"checksum"`
				} `json:"resources"`
			}
			m := get(token, name, path+"/"+version)
			if m.Code != 200 || json.Unmarshal(m.Body.Bytes(), &metadata) != nil || len(metadata.Resources) != 1 {
				t.Fatal("group release metadata", m.Code, m.Body.String())
			}
			archive := get(token, name, path+"/"+version+".zip")
			if archive.Code != 200 || crypt.Digest(archive.Body.Bytes()) != metadata.Resources[0].Checksum {
				t.Fatal("group archive does not match its advertised checksum", archive.Code)
			}
			out = append(out, version+"@"+metadata.Resources[0].Checksum)
		}
		slices.Sort(out)
		return strings.Join(out, ",")
	}
	if got := releases(reader, all, "example.words"); got != "1.0.0@"+teamWords {
		t.Fatal("first member does not own example.words", got)
	}
	if got := releases(reader, all, "Example.Words"); got != "1.0.0@"+teamWords {
		t.Fatal("identity case changed the owner", got)
	}
	if got := releases(reader, all, "example.greeter"); !strings.HasPrefix(got, "1.0.0@") {
		t.Fatal("unclaimed identity not served from the lower member", got)
	}
	sharedAll := "1.0.0@" + sharedWords + ",1.1.0@" + digestOf(shared, "example/words/1.1.0.zip") + ",2.0.0@" + digestOf(shared, "example/words/2.0.0.zip")
	for _, group := range []string{sharedFirst, explicit} {
		if got := releases(reader, group, "example.words"); got != sharedAll {
			t.Fatal("reordered or explicit scope ownership", group, got)
		}
	}
	if got := releases(reader, all, "example.absent"); got != "" {
		t.Fatal("absent package listed", got)
	}
	for path, want := range map[string]int{
		"example/words/1.1.0.zip":           404,
		"example/words/1.1.0":               404,
		"example/words/1.1.0/Package.swift": 404,
		"example/words/1.0.0/Package.swift": 200,
		"example/hidden/1.0.0.zip":          404,
	} {
		if w := get(reader, all, path); w.Code != want {
			t.Fatal("group read", path, w.Code, want)
		}
	}

	// Identifier lookup answers only for the identity's owner.
	lookup := func(token, name, url string) []string {
		t.Helper()
		w := get(token, name, "identifiers?url="+url)
		if w.Code == 404 {
			return nil
		}
		var out struct {
			Identifiers []string `json:"identifiers"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal("identifier lookup", name, w.Code, w.Body.String())
		}
		return out.Identifiers
	}
	if got := lookup(reader, all, greeterURL); !slices.Equal(got, []string{"example.greeter"}) {
		t.Fatal("owner identifier lookup", got)
	}
	if got := lookup(reader, all, wordsURL); got != nil {
		t.Fatal("a member that does not own example.words answered its lookup", got)
	}
	if got := lookup(reader, sharedFirst, wordsURL); !slices.Equal(got, []string{"example.words"}) {
		t.Fatal("reordered owner identifier lookup", got)
	}

	// Stock SwiftPM resolves greeter from the shared member and words from the
	// team member that owns the identity, then builds and runs the program.
	app := func(dir string) string {
		return write(filepath.Join(private, "app", dir), map[string]string{
			"Package.swift":          "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"App\",\n  dependencies: [.package(id: \"example.greeter\", from: \"1.0.0\")],\n  targets: [.executableTarget(name: \"App\", dependencies: [.product(name: \"Greeter\", package: \"example.greeter\")])])\n",
			"Sources/App/main.swift": "import Greeter\nprint(greet(\"registry\"))\n",
		})
	}
	consumer := app("all")
	login("reader", reader, all)
	mustSwift("reader", consumer, append([]string{"package"}, append(global("reader"), "resolve")...)...)
	resolved, err := os.ReadFile(filepath.Join(consumer, "Package.resolved"))
	if err != nil || !bytes.Contains(resolved, []byte(`"identity" : "example.words"`)) || !bytes.Contains(resolved, []byte(`"version" : "1.0.0"`)) ||
		bytes.Contains(resolved, []byte(`"version" : "1.1.0"`)) || !bytes.Contains(resolved, []byte(`"kind" : "registry"`)) {
		t.Fatal("stock SwiftPM resolved the wrong graph", err, string(resolved))
	}
	if out := mustSwift("reader", consumer, append([]string{"run"}, append(global("reader"), "App")...)...); !strings.Contains(out, "Hello, registry!") {
		t.Fatal("stock SwiftPM program did not use the owner's words", out)
	}
	login("reader-shared", reader, sharedFirst)
	reordered := app("shared-first")
	mustSwift("reader-shared", reordered, append([]string{"package"}, append(global("reader-shared"), "resolve")...)...)
	if resolved, err := os.ReadFile(filepath.Join(reordered, "Package.resolved")); err != nil || !bytes.Contains(resolved, []byte(`"version" : "1.1.0"`)) {
		t.Fatal("reordered group did not resolve the shared owner's newest compatible words", err, string(resolved))
	}

	// The group is read-only, but login only confirms a reader's credential.
	if w := nugetHTTP(t, s, reader, http.MethodPost, "/swift/"+all+"/login", nil, ""); w.Code != 200 {
		t.Fatal("reader login to a group", w.Code, w.Body.String())
	}
	if out, err := publish(all, "example.words", "3.0.0", words("Group", "")); err == nil {
		t.Fatal("stock publication to a group accepted", out)
	}
	if w := nugetHTTP(t, s, owner, http.MethodPut, "/swift/"+all+"/example/words/3.0.0", []byte("--x--\r\n"), "multipart/form-data; boundary=x"); w.Code != 405 {
		t.Fatal("group publication", w.Code, w.Body.String())
	}
	if releases(owner, team, "example.words") != "1.0.0@"+teamWords {
		t.Fatal("group publication reached a member")
	}

	// A denied or deleted owner release withdraws the identity rather than
	// falling through to the lower member's different bytes.
	wordsPath := swiftpkg.ArchivePath(swiftpkg.Identity{Scope: "example", Name: "words"}, "1.0.0")
	decide := func(repo, path, digest, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, repo, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide(team, wordsPath, teamWords, "denied")
	if got := releases(reader, all, "example.words"); got != "" {
		t.Fatal("denied owner release fell through to a lower member", got)
	}
	for _, path := range []string{"example/words/1.0.0.zip", "example/words/1.0.0", "example/words/1.0.0/Package.swift"} {
		if w := get(reader, all, path); w.Code != 403 {
			t.Fatal("denied owner release through the group", path, w.Code)
		}
	}
	login("reader-denied", reader, all)
	if out, err := runSwift("reader-denied", app("denied"), append([]string{"package"}, append(global("reader-denied"), "resolve")...)...); err == nil {
		t.Fatal("stock SwiftPM resolved without the denied owner release", out)
	}
	decide(team, wordsPath, teamWords, "allowed")
	api := lifecycleHTTP(t, s, owner)
	lifecycle := func(action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, admin, team, wordsPath)
		if err != nil {
			t.Fatal(err)
		}
		request := store.ArtifactStateRequest{Path: wordsPath, Digest: teamWords, Action: action, ExpectedRevision: state.Revision,
			Reason: "Owned Swift group lifecycle proof"}
		if w := api("PUT", "/api/v1/repositories/"+team+"/artifacts/lifecycle", request, "swift-group-"+action); w.Code != 200 {
			t.Fatalf("%s Swift release: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	lifecycle("delete")
	if got := releases(reader, all, "example.words"); got != "" {
		t.Fatal("deleted owner release fell through to a lower member", got)
	}
	if w := get(reader, all, "example/words/1.0.0.zip"); w.Code != 404 {
		t.Fatal("deleted owner archive through the group", w.Code)
	}
	lifecycle("restore")
	if got := releases(reader, all, "example.words"); got != "1.0.0@"+teamWords {
		t.Fatal("restored owner release", got)
	}

	// A group under review lists only allowed owner releases.
	greeterDigest := digestOf(shared, "example/greeter/1.0.0.zip")
	if got := releases(reader, review, "example.greeter"); got != "" {
		t.Fatal("review group listed unassessed bytes", got)
	}
	for _, path := range []string{"example/greeter/1.0.0.zip", "example/greeter/1.0.0", "example/greeter/1.0.0/Package.swift"} {
		if w := get(reader, review, path); w.Code != 403 {
			t.Fatal("review group served an unassessed release", path, w.Code)
		}
	}
	if got := lookup(reader, review, greeterURL); got != nil {
		t.Fatal("review group looked up an unassessed release", got)
	}
	decide(shared, swiftpkg.ArchivePath(swiftpkg.Identity{Scope: "example", Name: "greeter"}, "1.0.0"), greeterDigest, "allowed")
	if got := releases(reader, review, "example.greeter"); got != "1.0.0@"+greeterDigest {
		t.Fatal("review group after approval", got)
	}

	// A group never widens access to a restricted member, and another tenant
	// sees nothing.
	if w := get(reader, guarded, "example/hidden"); w.Code == 200 {
		t.Fatal("group widened access to a restricted member")
	}
	if w := get(reader, guarded, "example/hidden/1.0.0.zip"); w.Code == 200 {
		t.Fatal("group widened archive access to a restricted member")
	}
	if got := releases(owner, guarded, "example.hidden"); !strings.HasPrefix(got, "1.0.0@") {
		t.Fatal("administrator could not read the restricted member through the group", got)
	}
	otherToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "cratectl-swift-group-other", "operator", "admin", otherToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"example/words", "example/words/1.0.0.zip", "identifiers?url=" + greeterURL} {
		if w := get(otherToken, all, path); w.Code == 200 {
			t.Fatal("another tenant read the group", path)
		}
	}
}
