//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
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

	"ctlplne.dev/cratectl/internal/conanpkg"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock Conan 2 uploads to two hosted members, and a reader installs through
// ordered Conan groups. The first member holding a recipe name owns every
// revision of it, explicit namespace owners override order, and listings,
// search, package search and downloads all come from the owner. A denied or
// incomplete owner revision is never replaced by a lower member's revision.
// Review, a restricted member, another tenant and uploads to the group fail
// closed.
func TestConanGroupWithStockClientOwnsRecipeNamesAcrossPolicyAndTenants(t *testing.T) {
	conan, err := exec.LookPath("conan")
	if err != nil {
		t.Fatal("stock conan is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	const team, shared, secret = "cratectl-conan-team", "cratectl-conan-shared", "cratectl-conan-secret"
	const all, sharedFirst, explicit, review, guarded = "cratectl-conan-all", "cratectl-conan-shared-first", "cratectl-conan-explicit", "cratectl-conan-review", "cratectl-conan-guarded"
	members := []string{team, shared}
	mavenRepositories(t, s, admin,
		store.Repository{Name: team, Format: store.ConanFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: shared, Format: store.ConanFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: secret, Format: store.ConanFormat, Mode: "hosted", Access: "restricted"},
		store.Repository{Name: all, Format: store.ConanFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: sharedFirst, Format: store.ConanFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{shared, team}}},
		store.Repository{Name: explicit, Format: store.ConanFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{store.ConanGroupKey("words"): shared}}},
		store.Repository{Name: review, Format: store.ConanFormat, Mode: "group", Access: "tenant", RequireReview: true, Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: guarded, Format: store.ConanFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{secret}}})
	for label, refused := range map[string]store.Repository{
		"a group of groups":              {Name: "cratectl-conan-invalid", Format: store.ConanFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{team, all}}},
		"a member of another format":     {Name: "cratectl-conan-invalid", Format: store.ConanFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{team, "cratectl-conan-gems"}}},
		"a Conan proxy with no upstream": {Name: "cratectl-conan-invalid", Format: store.ConanFormat, Mode: "proxy", Access: "tenant"},
	} {
		if label == "a member of another format" {
			mavenRepositories(t, s, admin, store.Repository{Name: "cratectl-conan-gems", Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant"})
		}
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error { return store.CreateRepository(ctx, tx, admin, refused) }); err == nil {
			t.Fatal("accepted", label)
		}
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "conan-group-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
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

	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
	// Each client has its own Conan home, only the repositories under test as
	// remotes, and one fixed profile so package IDs match on every platform.
	type client struct{ home, token string }
	newClient := func(name, token string) client {
		t.Helper()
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
	remote := func(c client, names ...string) {
		t.Helper()
		if out, err := run(c, private, "remote", "remove", "conancenter"); err != nil && !strings.Contains(out, "not found") {
			t.Fatal("remove default remote", err, out)
		}
		for _, name := range names {
			must(c, private, "remote", "add", name, server.URL+"/conan/"+name)
		}
	}

	// team and shared each publish their own words/1.0, whose revisions
	// differ; shared also publishes greeter/1.0, which requires words/1.0,
	// and partial/1.0, which team holds only an incomplete upload of. The
	// restricted member holds hidden/1.0.
	recipe := func(dir, name, body string, requires ...string) {
		t.Helper()
		req := ""
		if len(requires) > 0 {
			req = "    requires = \"" + strings.Join(requires, "\", \"") + "\"\n"
		}
		write(filepath.Join(dir, name, "conanfile.py"), `from conan import ConanFile
from conan.tools.files import save
import os

class Recipe(ConanFile):
    name = "`+name+`"
    version = "1.0"
`+req+`
    def package(self):
        save(self, os.path.join(self.package_folder, "share", "`+name+`.txt"), "`+body+`\n")
`)
	}
	publish := func(c client, repo string, names ...string) {
		t.Helper()
		for _, name := range names {
			must(c, filepath.Join(c.home, "..", "recipes-"+filepath.Base(c.home)), "create", name)
			if out, err := run(c, private, "upload", name+"/1.0", "-r", repo, "--confirm"); err != nil {
				t.Fatal("upload", repo, name, err, out)
			}
		}
	}
	teamPublisher := newClient("team", owner)
	sharedPublisher := newClient("shared", owner)
	remote(teamPublisher, team, secret)
	remote(sharedPublisher, shared)
	t.Log("stock", strings.TrimSpace(must(teamPublisher, private, "--version")))
	recipe(filepath.Join(private, "recipes-team"), "words", "team words")
	recipe(filepath.Join(private, "recipes-team"), "hidden", "secret")
	recipe(filepath.Join(private, "recipes-shared"), "words", "shared words")
	recipe(filepath.Join(private, "recipes-shared"), "greeter", "Hello, group", "words/1.0")
	recipe(filepath.Join(private, "recipes-shared"), "partial", "shared partial")
	publish(teamPublisher, team, "words")
	publish(teamPublisher, secret, "hidden")
	publish(sharedPublisher, shared, "words", "greeter", "partial")

	// Revisions as each publisher's cache holds them.
	type revisions struct{ recipe, pkg, pkgRevision string }
	local := func(c client, ref string) revisions {
		t.Helper()
		var listed map[string]map[string]struct {
			Revisions map[string]struct {
				Packages map[string]struct {
					Revisions map[string]any `json:"revisions"`
				} `json:"packages"`
			} `json:"revisions"`
		}
		if err := json.Unmarshal([]byte(must(c, private, "list", ref+"#*:*#*", "--format=json")), &listed); err != nil {
			t.Fatal("list", err)
		}
		var out revisions
		for _, refs := range listed {
			for rrev, recipe := range refs[ref].Revisions {
				out.recipe = rrev
				for pid, pkg := range recipe.Packages {
					out.pkg = pid
					for prev := range pkg.Revisions {
						out.pkgRevision = prev
					}
				}
			}
		}
		if out.recipe == "" || out.pkg == "" || out.pkgRevision == "" {
			t.Fatal("local revisions", ref, out)
		}
		return out
	}
	teamWords, sharedWords := local(teamPublisher, "words/1.0"), local(sharedPublisher, "words/1.0")
	greeter := local(sharedPublisher, "greeter/1.0")
	if teamWords.recipe == sharedWords.recipe || teamWords.pkgRevision == sharedWords.pkgRevision {
		t.Fatal("the members' words revisions must differ", teamWords, sharedWords)
	}
	wordsRef, _ := conanpkg.ParseReference("words", "1.0", "_", "_")
	call := func(method, path, token string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	base := func(group string) string { return "/conan/" + group + "/v2/conans/" }
	// team holds only the conanfile.py of a partial/1.0 revision: incomplete,
	// never listed, but it holds the name.
	partialRecipe := []byte("from conan import ConanFile\n\nclass Partial(ConanFile):\n    name = \"partial\"\n")
	if w := call("PUT", "/conan/"+team+"/v2/conans/partial/1.0/_/_/revisions/"+md5Hex([]byte("partial"))+"/files/"+conanpkg.RecipeFile, owner, partialRecipe); w.Code != 201 {
		t.Fatal("partial upload", w.Code, w.Body.String())
	}

	// A reader installs greeter through each group; words comes from its owner.
	consumer := newClient("consumer", reader)
	remote(consumer, all, sharedFirst, explicit, review, guarded)
	deploys := 0
	install := func(group string) (string, string, error) {
		t.Helper()
		deploys++
		folder := filepath.Join(private, "deploy", string(rune('a'+deploys)))
		must(consumer, private, "remove", "*", "--confirm")
		out, err := run(consumer, private, "install", "--requires=greeter/1.0", "-r", group, "--deployer=full_deploy", "--deployer-folder="+folder)
		return out, filepath.Join(folder, "full_deploy", "host"), err
	}
	installedWords := func(group string) string {
		t.Helper()
		out, root, err := install(group)
		if err != nil {
			t.Fatal("install through", group, err, out)
		}
		greeting, err := os.ReadFile(filepath.Join(root, "greeter", "1.0", "share", "greeter.txt"))
		if err != nil || string(greeting) != "Hello, group\n" {
			t.Fatal("deployed greeter", group, string(greeting), err)
		}
		words, err := os.ReadFile(filepath.Join(root, "words", "1.0", "share", "words.txt"))
		if err != nil {
			t.Fatal("deployed words", group, err)
		}
		return strings.TrimSpace(string(words))
	}
	if got := installedWords(all); got != "team words" {
		t.Fatal("words through the group came from", got)
	}
	if got := installedWords(sharedFirst); got != "shared words" {
		t.Fatal("words through the reordered group came from", got)
	}
	if got := installedWords(explicit); got != "shared words" {
		t.Fatal("words through the explicit owner came from", got)
	}
	if out := must(consumer, private, "list", "words/1.0#*", "-r", all); !strings.Contains(out, teamWords.recipe) || strings.Contains(out, sharedWords.recipe) {
		t.Fatal("group listed revisions of a member that does not own words", out)
	}
	if out := must(consumer, private, "list", "words/1.0:*", "-r", sharedFirst); !strings.Contains(out, sharedWords.pkg) {
		t.Fatal("package list through the reordered group", out)
	}
	if out := must(consumer, private, "search", "*", "-r", all); !strings.Contains(out, "words/1.0") || !strings.Contains(out, "greeter/1.0") ||
		strings.Contains(out, "partial/1.0") || strings.Contains(out, "hidden/1.0") {
		t.Fatal("search through the group", out)
	}

	// Every read of a name comes only from its owner: the lower member's
	// words revision, and partial, which team holds incomplete, answer 404.
	for path, want := range map[string]int{
		"words/1.0/_/_/latest": 200,
		"words/1.0/_/_/revisions/" + teamWords.recipe + "/files":                                     200,
		"words/1.0/_/_/revisions/" + teamWords.recipe + "/files/" + conanpkg.RecipeFile:              200,
		"words/1.0/_/_/revisions/" + sharedWords.recipe + "/files":                                   404,
		"words/1.0/_/_/revisions/" + sharedWords.recipe + "/files/" + conanpkg.RecipeFile:            404,
		"words/1.0/_/_/revisions/" + sharedWords.recipe + "/packages/" + sharedWords.pkg + "/latest": 404,
		"words/1.0/_/_/revisions/" + sharedWords.recipe + "/search":                                  404,
		"partial/1.0/_/_/latest":    404,
		"partial/1.0/_/_/revisions": 404,
		"hidden/1.0/_/_/latest":     404,
		"greeter/1.0/_/_/latest":    200,
		"greeter/1.0/_/_/revisions/" + greeter.recipe + "/packages/" + greeter.pkg + "/revisions/" + greeter.pkgRevision + "/files/" + conanpkg.PackageArchive: 200,
	} {
		if w := call("GET", base(all)+path, reader, nil); w.Code != want {
			t.Fatal("group path", path, w.Code, want, w.Body.String())
		}
	}
	if w := call("GET", base(all)+"words/1.0/_/_/latest", reader, nil); !strings.Contains(w.Body.String(), teamWords.recipe) {
		t.Fatal("latest words revision through the group", w.Body.String())
	}
	if w := call("GET", base(sharedFirst)+"partial/1.0/_/_/latest", reader, nil); w.Code != 200 {
		t.Fatal("partial through the group led by its owner", w.Code)
	}
	teamArchive := conanpkg.PackagePath(wordsRef, teamWords.recipe, teamWords.pkg, teamWords.pkgRevision, conanpkg.PackageArchive)
	stored, err := s.DB.ArtifactForPublication(ctx, admin, team, teamArchive)
	if err != nil {
		t.Fatal(err)
	}
	if w := call("GET", base(all)+"words/1.0/_/_/revisions/"+teamWords.recipe+"/packages/"+teamWords.pkg+"/revisions/"+teamWords.pkgRevision+"/files/"+conanpkg.PackageArchive, reader, nil); w.Code != 200 || crypt.Digest(w.Body.Bytes()) != stored.Digest {
		t.Fatal("owner archive through the group", w.Code)
	}

	// A group is read-only: uploads and conan remove are refused.
	if w := call("PUT", base(all)+"partial/1.0/_/_/revisions/"+md5Hex([]byte("partial"))+"/files/"+conanpkg.RecipeFile, owner, partialRecipe); w.Code != 405 {
		t.Fatal("group accepted an upload", w.Code)
	}
	if w := call("DELETE", base(all)+"words/1.0/_/_/revisions/"+teamWords.recipe, owner, nil); w.Code != 405 {
		t.Fatal("group accepted a removal", w.Code)
	}
	uploader := newClient("uploader", owner)
	remote(uploader, all)
	must(uploader, filepath.Join(private, "recipes-shared"), "create", "words")
	if out, err := run(uploader, private, "upload", "words/1.0", "-r", all, "--confirm"); err == nil {
		t.Fatal("conan upload to a group succeeded", out)
	}
	if _, err := s.DB.ArtifactForPublication(ctx, admin, all, conanpkg.RecipePath(wordsRef, sharedWords.recipe, conanpkg.ManifestFile)); err == nil {
		t.Fatal("an upload to the group stored a file")
	}

	// A denied owner revision withdraws words instead of falling through to
	// the lower member's revision, and the stock client fails closed.
	decide := func(repo, path, digest, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, repo, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	teamRecipe := conanpkg.RecipePath(wordsRef, teamWords.recipe, conanpkg.RecipeFile)
	teamRecipeFile, err := s.DB.ArtifactForPublication(ctx, admin, team, teamRecipe)
	if err != nil {
		t.Fatal(err)
	}
	decide(team, teamRecipe, teamRecipeFile.Digest, "denied")
	for _, path := range []string{"words/1.0/_/_/latest", "words/1.0/_/_/revisions"} {
		if w := call("GET", base(all)+path, reader, nil); w.Code != 404 {
			t.Fatal("denied owner revision fell through to a lower member", path, w.Code, w.Body.String())
		}
	}
	if out, _, err := install(all); err == nil {
		t.Fatal("installed without the denied owner revision", out)
	}
	decide(team, teamRecipe, teamRecipeFile.Digest, "allowed")
	if got := installedWords(all); got != "team words" {
		t.Fatal("words after allowing the owner revision", got)
	}
	// team's only partial/1.0 file, once denied, still holds the name.
	partialPath := conanpkg.Directory + "partial/1.0/_/_/" + md5Hex([]byte("partial")) + "/export/" + conanpkg.RecipeFile
	decide(team, partialPath, crypt.Digest(partialRecipe), "denied")
	if w := call("GET", base(all)+"partial/1.0/_/_/latest", reader, nil); w.Code != 404 {
		t.Fatal("a denied file no longer held its name; the group fell through", w.Code)
	}
	// A deleted owner binary leaves it missing until it is restored.
	api := lifecycleHTTP(t, s, owner)
	lifecycle := func(action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, admin, team, teamArchive)
		if err != nil {
			t.Fatal(err)
		}
		if w := api("PUT", "/api/v1/repositories/"+team+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: teamArchive, Digest: stored.Digest,
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned Conan group lifecycle proof"}, "conan-group-"+action); w.Code != 200 {
			t.Fatalf("%s: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	lifecycle("delete")
	if w := call("GET", base(all)+"words/1.0/_/_/revisions/"+teamWords.recipe+"/packages/"+teamWords.pkg+"/latest", reader, nil); w.Code != 404 {
		t.Fatal("deleted owner package listed", w.Code)
	}
	if w := call("GET", base(all)+"words/1.0/_/_/revisions/"+sharedWords.recipe+"/packages/"+sharedWords.pkg+"/latest", reader, nil); w.Code != 404 {
		t.Fatal("deleted owner package fell through to a lower member", w.Code)
	}
	if out, _, err := install(all); err == nil {
		t.Fatal("installed with the owner binary deleted", out)
	}
	lifecycle("restore")
	if got := installedWords(all); got != "team words" {
		t.Fatal("words after restore", got)
	}

	// A group under review lists only revisions whose every file is allowed
	// under the group's policy.
	if w := call("GET", base(review)+"greeter/1.0/_/_/latest", reader, nil); w.Code != 404 {
		t.Fatal("review group listed an unassessed revision", w.Code)
	}
	if out := must(consumer, private, "search", "*", "-r", review); strings.Contains(out, "greeter/1.0") {
		t.Fatal("review group search listed an unassessed revision", out)
	}
	if w := call("GET", base(review)+"greeter/1.0/_/_/revisions/"+greeter.recipe+"/files/"+conanpkg.RecipeFile, reader, nil); w.Code == 200 {
		t.Fatal("review group served an unassessed file")
	}
	pending, err := s.DB.Artifacts(ctx, admin, shared, conanpkg.Directory+"greeter/", true)
	if err != nil || len(pending) < 5 {
		t.Fatal("greeter files", err, len(pending))
	}
	// The package archive is approved last: until then the package revision
	// stays unlisted.
	last := func(a store.Artifact) int {
		if strings.HasSuffix(a.Path, conanpkg.PackageArchive) {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(pending, func(a, b store.Artifact) int { return cmp.Compare(last(a), last(b)) })
	packageLatest := base(review) + "greeter/1.0/_/_/revisions/" + greeter.recipe + "/packages/" + greeter.pkg + "/latest"
	for n, a := range pending {
		if n == len(pending)-1 {
			if w := call("GET", packageLatest, reader, nil); w.Code != 404 || !strings.HasSuffix(a.Path, conanpkg.PackageArchive) {
				t.Fatal("review group listed a partly approved package revision", w.Code, a.Path)
			}
		}
		decide(shared, a.Path, a.Digest, "allowed")
	}
	if w := call("GET", packageLatest, reader, nil); w.Code != 200 {
		t.Fatal("approved package revision through the review group", w.Code)
	}
	if w := call("GET", base(review)+"greeter/1.0/_/_/latest", reader, nil); w.Code != 200 || !strings.Contains(w.Body.String(), greeter.recipe) {
		t.Fatal("review group after approval", w.Code, w.Body.String())
	}
	if w := call("GET", base(review)+"greeter/1.0/_/_/revisions/"+greeter.recipe+"/files/"+conanpkg.RecipeFile, reader, nil); w.Code != 200 {
		t.Fatal("approved review group file", w.Code)
	}

	// A group never widens access to a restricted member, and another tenant
	// sees nothing.
	if w := call("GET", base(guarded)+"hidden/1.0/_/_/latest", reader, nil); w.Code == 200 {
		t.Fatal("group widened access to a restricted member")
	}
	if w := call("GET", base(guarded)+"hidden/1.0/_/_/latest", owner, nil); w.Code != 200 {
		t.Fatal("administrator could not read the restricted member through the group", w.Code)
	}
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "cratectl-conan-group-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"words/1.0/_/_/latest", "words/1.0/_/_/revisions/" + teamWords.recipe + "/files/" + conanpkg.RecipeFile, "search?q=*"} {
		if w := call("GET", base(all)+path, other, nil); w.Code == 200 {
			t.Fatal("another tenant read the group", path)
		}
	}

	// team and shared hold one words revision with the same files but
	// different archive bytes. Each group serves its owner's bytes, even where
	// the owner is not the first member holding that path.
	sources := func(at int64) []byte {
		var out bytes.Buffer
		z := gzip.NewWriter(&out)
		tw := tar.NewWriter(z)
		if err := tw.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg, ModTime: time.Unix(at, 0)}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte("a"))
		if tw.Close() != nil || z.Close() != nil {
			t.Fatal("tar.gz")
		}
		return out.Bytes()
	}
	twinRecipe := []byte("from conan import ConanFile\n\nclass Words(ConanFile):\n    name = \"words\"\n")
	twinManifest := []byte("1796347336\nconanfile.py: " + md5Hex(twinRecipe) + "\nexport_source/a.txt: " + md5Hex([]byte("a")) + "\n")
	parsed, err := conanpkg.ParseManifest(twinManifest)
	if err != nil {
		t.Fatal(err)
	}
	twin := parsed.Revision()
	twinSources := map[string][]byte{team: sources(1), shared: sources(2)}
	if bytes.Equal(twinSources[team], twinSources[shared]) {
		t.Fatal("the twin archives must differ")
	}
	twinFile := func(file string) string { return "words/1.0/_/_/revisions/" + twin + "/files/" + file }
	for _, member := range members {
		for _, f := range []struct {
			name string
			data []byte
		}{{conanpkg.RecipeFile, twinRecipe}, {conanpkg.SourcesArchive, twinSources[member]}, {conanpkg.ManifestFile, twinManifest}} {
			if w := call("PUT", base(member)+twinFile(f.name), owner, f.data); w.Code != 201 {
				t.Fatal("twin revision", member, f.name, w.Code, w.Body.String())
			}
		}
	}
	for group, member := range map[string]string{all: team, sharedFirst: shared, explicit: shared} {
		if w := call("GET", base(group)+twinFile(conanpkg.SourcesArchive), reader, nil); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), twinSources[member]) {
			t.Fatal("twin archive through", group, "did not come from its owner", member, w.Code)
		}
	}
}

// conanOneTool finds stock Conan 1.66.0, installed apart from Conan 2.
func conanOneTool(t *testing.T) string {
	t.Helper()
	if found := os.Getenv("CRATECTL_CONAN1"); found != "" {
		return found
	}
	root, _ := filepath.Abs("../..")
	local := filepath.Join(root, ".cache/cratectl-conan1-venv/bin/conan")
	if _, err := os.Stat(local); err != nil {
		t.Fatal("stock Conan 1.66.0 is required (.cache/cratectl-conan1-venv); integration never silently skips", err)
	}
	return local
}

// Stock Conan 1.66.0 with revisions enabled publishes and consumes through
// the same revision API as Conan 2: a writer logs in, creates and uploads a
// recipe with user and channel and one without, and a reader in a fresh
// cache installs them with their dependency from the hosted repository and
// through a group. A reader's upload and a wrong password are refused.
func TestConanOneWithStockClient(t *testing.T) {
	conan := conanOneTool(t)
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	mavenRepositories(t, s, admin,
		store.Repository{Name: "conan-one", Format: store.ConanFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "conan-one-all", Format: store.ConanFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"conan-one"}}})
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "conan-one-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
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
	// A proxy of the hosted repository; cratectl's own API is no-store.
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	origin := upstream.Config{URL: server.URL + "/conan/conan-one/", Networks: s.PrivateUpstreamNetworks, CredentialRef: "conan-one-origin"}
	s.UpstreamCredentials[admin.Tenant+"/conan-one-origin"] = UpstreamCredential{Value: reader, AllowedURL: origin.URL}
	mavenRepositories(t, s, admin, store.Repository{Name: "conan-one-proxy", Format: store.ConanFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &origin, Cache: store.CacheSettings{FreshSeconds: 1, StaleSeconds: 600, NegativeSeconds: 1, AllowNoStore: true}}})
	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
	run := func(home, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(conan, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(conan) + ":/usr/bin:/bin", "HOME=" + private, "CONAN_USER_HOME=" + home, "CONAN_REVISIONS_ENABLED=1",
			"CONAN_NON_INTERACTIVE=1", "NO_PROXY=*", "no_proxy=*", "NO_COLOR=1"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(home, dir string, args ...string) string {
		t.Helper()
		out, err := run(home, dir, args...)
		if err != nil {
			t.Fatal("conan", args, err, out)
		}
		return out
	}
	// A cache with one fixed profile and only cratectl's remotes.
	cache := func(name, token string) string {
		t.Helper()
		home := filepath.Join(private, name)
		write(filepath.Join(home, ".conan", "profiles", "default"), "[settings]\nos=Linux\narch=x86_64\n[options]\n[build_requires]\n[env]\n")
		must(home, private, "config", "init")
		must(home, private, "remote", "clean")
		for _, repo := range []string{"conan-one", "conan-one-all", "conan-one-proxy"} {
			must(home, private, "remote", "add", repo, server.URL+"/conan/"+repo)
			must(home, private, "user", "cratectl", "-r", repo, "-p", token)
		}
		return home
	}
	writer := cache("writer", owner)
	t.Log("stock", strings.TrimSpace(must(writer, private, "--version")))
	recipe := func(name, body string, requires ...string) string {
		dir := filepath.Join(private, "recipes", name)
		req := ""
		if len(requires) > 0 {
			req = "    requires = \"" + strings.Join(requires, "\", \"") + "\"\n"
		}
		write(filepath.Join(dir, "conanfile.py"), `from conan import ConanFile
from conan.tools.files import save
import os

class Recipe(ConanFile):
    name = "`+name+`"
    version = "1.0"
`+req+`
    def package(self):
        save(self, os.path.join(self.package_folder, "share", "`+name+`.txt"), "`+body+`\n")
`)
		return dir
	}
	must(writer, recipe("words", "conan one words"), "create", ".", "demo/stable")
	must(writer, recipe("greeter", "Hello from Conan 1", "words/1.0@demo/stable"), "create", ".", "greeter/1.0@")
	for _, ref := range []string{"words/1.0@demo/stable", "greeter/1.0@"} {
		must(writer, private, "upload", ref, "-r", "conan-one", "--all", "--confirm")
	}
	consumer := cache("reader", reader)
	install := func(remote string) {
		t.Helper()
		dir := filepath.Join(private, "consumer-"+remote)
		write(filepath.Join(dir, "conanfile.txt"), "[requires]\ngreeter/1.0@\n")
		must(consumer, private, "remove", "*", "-f")
		out := must(consumer, dir, "install", ".", "-r", remote)
		for _, want := range []string{"greeter/1.0", "words/1.0@demo/stable"} {
			if !strings.Contains(out, want) {
				t.Fatal("install through", remote, "missed", want, out)
			}
		}
		paths, _ := filepath.Glob(filepath.Join(consumer, ".conan", "data", "words", "1.0", "demo", "stable", "package", "*", "share", "words.txt"))
		if len(paths) != 1 {
			t.Fatal("the words package was not installed through", remote, paths)
		}
		if data, err := os.ReadFile(paths[0]); err != nil || string(data) != "conan one words\n" {
			t.Fatal("installed bytes", remote, string(data), err)
		}
	}
	install("conan-one")
	install("conan-one-all")
	install("conan-one-proxy")
	// A reader cannot publish a new recipe; a wrong password cannot log in.
	must(consumer, recipe("intruder", "not allowed"), "create", ".", "intruder/1.0@")
	if out, err := run(consumer, private, "upload", "intruder/1.0@", "-r", "conan-one", "--all", "--confirm"); err == nil || !strings.Contains(out, "Permission denied") {
		t.Fatal("a reader uploaded", err, out)
	}
	if out, err := run(consumer, private, "user", "cratectl", "-r", "conan-one", "-p", "not-a-valid-token-for-this-registry-0000"); err == nil {
		t.Fatal("a wrong password logged in", out)
	}
}
