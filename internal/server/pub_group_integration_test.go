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
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/pubpkg"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"github.com/jackc/pgx/v5"
)

// Stock dart publishes to two hosted members and resolves an application
// through ordered Pub groups. The first member holding a package name owns
// every version of it, explicit namespace owners override order, and archive
// URLs pin the owner's digest. A denied owner version is never replaced by a
// lower member's bytes. Review, a restricted member, another tenant and
// publication to the group fail closed.
func TestPubGroupWithStockDartOwnsNamesAcrossPolicyAndTenants(t *testing.T) {
	dart, err := exec.LookPath("dart")
	if err != nil {
		t.Fatal("stock dart is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	const team, shared, secret = "cratectl-pub-team", "cratectl-pub-shared", "cratectl-pub-secret"
	members := []string{team, shared}
	mavenRepositories(t, s, admin,
		store.Repository{Name: team, Format: store.PubFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: shared, Format: store.PubFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: secret, Format: store.PubFormat, Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "cratectl-pub-all", Format: store.PubFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: "cratectl-pub-shared-first", Format: store.PubFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{shared, team}}},
		store.Repository{Name: "cratectl-pub-explicit", Format: store.PubFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{"words/": shared}}},
		store.Repository{Name: "cratectl-pub-review", Format: store.PubFormat, Mode: "group", Access: "tenant", RequireReview: true,
			Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: "cratectl-pub-guarded", Format: store.PubFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{secret}}})
	for _, invalid := range []store.Repository{
		{Name: "cratectl-pub-nested", Format: store.PubFormat, Mode: "group", Settings: store.RepositorySettings{Members: []string{"cratectl-pub-all"}}},
	} {
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error { return store.CreateRepository(ctx, tx, admin, invalid) }); err == nil {
			t.Fatal("accepted a group of groups")
		}
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "pub-group-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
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
	url := func(repo string) string { return server.URL + "/pub/" + repo }

	private := t.TempDir()
	run := func(hosted, token, cache, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(dart, append([]string{"--suppress-analytics"}, args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(dart) + ":/usr/bin:/bin", "HOME=" + private, "TMPDIR=" + private, "PUB_CACHE=" + filepath.Join(private, cache),
			"PUB_HOSTED_URL=" + hosted, "CRATECTL_PUB_TOKEN=" + token, "NO_PROXY=*", "no_proxy=*", "DART_SUPPRESS_ANALYTICS=true", "CI=true"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(hosted, token, cache, dir string, args ...string) string {
		t.Helper()
		out, err := run(hosted, token, cache, dir, args...)
		if err != nil {
			t.Fatal("dart", args, err, out)
		}
		return out
	}
	t.Logf("stock %s", strings.TrimSpace(must(url(team), owner, "pub-cache", private, "--version")))
	for _, repo := range []string{team, shared, secret, "cratectl-pub-all", "cratectl-pub-shared-first", "cratectl-pub-explicit", "cratectl-pub-review", "cratectl-pub-guarded"} {
		must(url(repo), owner, "pub-cache", private, "pub", "token", "add", url(repo), "--env-var", "CRATECTL_PUB_TOKEN")
	}
	write := func(dir string, files map[string]string) string {
		t.Helper()
		for name, body := range files {
			if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0700); err != nil || os.WriteFile(filepath.Join(dir, name), []byte(body), 0600) != nil {
				t.Fatal("write", name, err)
			}
		}
		return dir
	}
	publish := func(repo, name, version, dependencies, library string) {
		t.Helper()
		dir := write(filepath.Join(private, "src", repo, name+"-"+version), map[string]string{
			"pubspec.yaml": "name: " + name + "\nversion: " + version + "\ndescription: An owned cratectl qualification package that exercises Pub groups.\n" +
				"repository: https://example.test/" + name + "\npublish_to: " + url(repo) + "\nenvironment:\n  sdk: ^3.0.0\n" + dependencies,
			"LICENSE":               "Owned test fixture; no rights are granted.\n",
			"README.md":             "# " + name + "\n\nAn owned cratectl qualification package in " + repo + ".\n",
			"CHANGELOG.md":          "## " + version + "\n\n- Qualification release.\n",
			"lib/" + name + ".dart": library,
		})
		if out := must(url(repo), owner, "pub-cache", dir, "pub", "publish", "--force"); !strings.Contains(out, "Published") {
			t.Fatal("publish", repo, name, version, out)
		}
	}
	salutation := func(word string) string { return "/// The salutation.\nString salutation() => '" + word + "';\n" }
	// team holds words 1.0.0; shared holds words 1.0.0, 1.1.0 and 2.0.0 with
	// other bytes, and greeter, which depends on words ^1.0.0.
	publish(team, "words", "1.0.0", "", salutation("Hello"))
	for _, version := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		publish(shared, "words", version, "", salutation("Howdy"))
	}
	publish(shared, "greeter", "1.0.0", "dependencies:\n  words: ^1.0.0\n",
		"import 'package:words/words.dart';\n\n/// Greets [name].\nString greet(String name) => '${salutation()}, $name!';\n")
	publish(secret, "hidden", "1.0.0", "", salutation("Secret"))

	call := func(token, method, path string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Accept", pubMedia)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	digestOf := func(token, repo, name, version string) string {
		t.Helper()
		w := call(token, http.MethodGet, "/pub/"+repo+"/"+pubpkg.ArchivePath(name, version))
		if w.Code != 200 {
			t.Fatal("hosted archive", repo, name, version, w.Code)
		}
		return crypt.Digest(w.Body.Bytes())
	}
	teamWords, sharedWords := digestOf(owner, team, "words", "1.0.0"), digestOf(owner, shared, "words", "1.0.0")
	if teamWords == sharedWords {
		t.Fatal("members hold identical words archives")
	}
	// advertised lists VERSION@DIGEST for a group listing, checking each
	// archive URL is the group's pinned locator; none for a 404.
	advertised := func(token, group, name string) string {
		t.Helper()
		w := call(token, http.MethodGet, "/pub/"+group+"/api/packages/"+name)
		if w.Code == 404 {
			return ""
		}
		var listing struct {
			Name     string `json:"name"`
			Versions []struct {
				Version       string `json:"version"`
				ArchiveURL    string `json:"archive_url"`
				ArchiveSHA256 string `json:"archive_sha256"`
			} `json:"versions"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &listing) != nil || listing.Name != name {
			t.Fatal("group listing", group, name, w.Code, w.Body.String())
		}
		out := []string{}
		for _, v := range listing.Versions {
			if v.ArchiveURL != url(group)+"/"+pubpkg.PinnedPath(name, v.Version, v.ArchiveSHA256) {
				t.Fatal("group archive URL is not pinned", v.ArchiveURL)
			}
			out = append(out, v.Version+"@"+v.ArchiveSHA256)
		}
		return strings.Join(out, ",")
	}
	if got := advertised(reader, "cratectl-pub-all", "words"); got != "1.0.0@"+teamWords {
		t.Fatal("first member does not own words", got)
	}
	if got := advertised(reader, "cratectl-pub-all", "greeter"); !strings.HasPrefix(got, "1.0.0@") {
		t.Fatal("unclaimed name not served from the lower member", got)
	}
	sharedAll := "1.0.0@" + sharedWords + ",1.1.0@" + digestOf(owner, shared, "words", "1.1.0") + ",2.0.0@" + digestOf(owner, shared, "words", "2.0.0")
	for _, group := range []string{"cratectl-pub-shared-first", "cratectl-pub-explicit"} {
		if got := advertised(reader, group, "words"); got != sharedAll {
			t.Fatal("reordered or explicit ownership", group, got)
		}
	}
	if got := advertised(reader, "cratectl-pub-all", "absent"); got != "" {
		t.Fatal("absent package listed", got)
	}

	// Stock dart resolves greeter from the shared member and words from the
	// team member that owns the name, then runs the program.
	app := write(filepath.Join(private, "app"), map[string]string{
		"pubspec.yaml": "name: app\npublish_to: none\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  greeter: ^1.0.0\n",
		"bin/app.dart": "import 'package:greeter/greeter.dart';\n\nvoid main() => print(greet('registry'));\n",
	})
	must(url("cratectl-pub-all"), reader, "pub-cache-app", app, "pub", "get")
	lock, err := os.ReadFile(filepath.Join(app, "pubspec.lock"))
	if err != nil || !strings.Contains(string(lock), `version: "1.0.0"`) || strings.Contains(string(lock), `version: "1.1.0"`) ||
		strings.Contains(string(lock), "/pub/"+team) || strings.Contains(string(lock), "/pub/"+shared+"\"") {
		t.Fatal("stock dart resolved the wrong graph", err, string(lock))
	}
	if out := must(url("cratectl-pub-all"), reader, "pub-cache-app", app, "run", "app:app"); !strings.Contains(out, "Hello, registry!") {
		t.Fatal("stock dart program did not use the owner's words", out)
	}

	// Pinned locators bind the owner's exact digest; the group is read-only.
	if w := call(reader, http.MethodGet, "/pub/cratectl-pub-all/"+pubpkg.PinnedPath("words", "1.0.0", teamWords)); w.Code != 200 || crypt.Digest(w.Body.Bytes()) != teamWords {
		t.Fatal("pinned owner archive", w.Code)
	}
	for path, want := range map[string]int{
		pubpkg.PinnedPath("words", "1.0.0", sharedWords):                                 409,
		pubpkg.PinnedPath("words", "1.1.0", sharedWords):                                 404,
		pubpkg.ArchivePath("words", "1.0.0"):                                             404,
		pubpkg.PinnedPath("hidden", "1.0.0", digestOf(owner, secret, "hidden", "1.0.0")): 404,
	} {
		if w := call(reader, http.MethodGet, "/pub/cratectl-pub-all/"+path); w.Code != want {
			t.Fatal("group locator", path, w.Code, want)
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		if w := call(owner, method, "/pub/cratectl-pub-all/api/packages/versions/new"); w.Code != 405 {
			t.Fatal("group accepted publication", method, w.Code)
		}
	}

	// A denied owner version withdraws the name rather than falling through
	// to the lower member's different bytes.
	decide := func(repo, path, digest, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, repo, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide(team, pubpkg.ArchivePath("words", "1.0.0"), teamWords, "denied")
	if got := advertised(reader, "cratectl-pub-all", "words"); got != "" {
		t.Fatal("denied owner version fell through to a lower member", got)
	}
	if w := call(reader, http.MethodGet, "/pub/cratectl-pub-all/"+pubpkg.PinnedPath("words", "1.0.0", teamWords)); w.Code != 403 {
		t.Fatal("denied owner archive through the group", w.Code)
	}
	fresh := write(filepath.Join(private, "denied-app"), map[string]string{
		"pubspec.yaml": "name: denied_app\npublish_to: none\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  greeter: ^1.0.0\n",
	})
	if out, err := run(url("cratectl-pub-all"), reader, "pub-cache-denied", fresh, "pub", "get"); err == nil {
		t.Fatal("stock dart resolved without the denied owner version", out)
	}
	decide(team, pubpkg.ArchivePath("words", "1.0.0"), teamWords, "allowed")
	if got := advertised(reader, "cratectl-pub-all", "words"); got != "1.0.0@"+teamWords {
		t.Fatal("allowed owner version", got)
	}

	// A group under review lists only allowed owner versions.
	greeterDigest := digestOf(owner, shared, "greeter", "1.0.0")
	if got := advertised(reader, "cratectl-pub-review", "greeter"); got != "" {
		t.Fatal("review group listed unassessed bytes", got)
	}
	if w := call(reader, http.MethodGet, "/pub/cratectl-pub-review/"+pubpkg.PinnedPath("greeter", "1.0.0", greeterDigest)); w.Code == 200 {
		t.Fatal("review group served unassessed bytes")
	}
	decide(shared, pubpkg.ArchivePath("greeter", "1.0.0"), greeterDigest, "allowed")
	if got := advertised(reader, "cratectl-pub-review", "greeter"); got != "1.0.0@"+greeterDigest {
		t.Fatal("review group after approval", got)
	}

	// A group never widens access to a restricted member, and another tenant
	// sees nothing.
	if w := call(reader, http.MethodGet, "/pub/cratectl-pub-guarded/api/packages/hidden"); w.Code == 200 {
		t.Fatal("group widened access to a restricted member")
	}
	if got := advertised(owner, "cratectl-pub-guarded", "hidden"); !strings.HasPrefix(got, "1.0.0@") {
		t.Fatal("administrator could not read the restricted member through the group", got)
	}
	otherToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "cratectl-pub-group-other", "operator", "admin", otherToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if w := call(otherToken, http.MethodGet, "/pub/cratectl-pub-all/"+pubpkg.PinnedPath("words", "1.0.0", teamWords)); w.Code == 200 {
		t.Fatal("another tenant read the group archive")
	}
	if w := call(otherToken, http.MethodGet, "/pub/cratectl-pub-all/api/packages/words"); w.Code == 200 {
		t.Fatal("another tenant read the group listing")
	}
}
