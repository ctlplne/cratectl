//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/conanpkg"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"github.com/jackc/pgx/v5"
)

// Stock Conan 2 uploads recipes and binaries to a hosted repository with a
// writer's token, then a reader's client lists, searches and installs a
// package and its dependency, deploying the exact packaged files. Readers and
// anonymous callers cannot publish; manifests that do not verify against the
// stored files, unsafe archives, foreign package IDs and changed bytes never
// complete a revision. Denial, delete and restore, review and another
// tenant's equal repository all apply to the client.
func TestConanWithStockClientAcrossPolicyLifecycleAndTenants(t *testing.T) {
	conan, err := exec.LookPath("conan")
	if err != nil {
		t.Fatal("stock conan is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	const repo, reviewRepo = "cpp", "cpp-review"
	provision := func(actor, role string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	reader := provision("conan-reader", "reader")
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.ConanFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: reviewRepo, Format: store.ConanFormat, Mode: "hosted", Access: "tenant", RequireReview: true})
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
	// Each client has its own Conan home with only the repositories under
	// test as remotes and one fixed profile: the recipes declare no settings,
	// so every platform yields the same package IDs.
	type client struct{ home, token string }
	newClient := func(name, token string) client {
		t.Helper()
		c := client{home: filepath.Join(private, name), token: token}
		write(filepath.Join(c.home, "profiles", "default"), "[settings]\nos=Linux\narch=x86_64\n")
		write(filepath.Join(c.home, "global.conf"), "core:non_interactive=True\n")
		return c
	}
	runs := 0
	run := func(c client, dir string, args ...string) (string, error) {
		t.Helper()
		runs++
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
	remotes := func(c client) {
		t.Helper()
		for _, name := range []string{repo, reviewRepo} {
			must(c, private, "remote", "add", name, server.URL+"/conan/"+name)
		}
		if out, err := run(c, private, "remote", "remove", "conancenter"); err != nil && !strings.Contains(out, "not found") {
			t.Fatal("remove default remote", err, out)
		}
	}
	publisher := newClient("publisher", owner)
	consumer := newClient("consumer", reader)
	remotes(publisher)
	remotes(consumer)
	t.Log("stock", strings.TrimSpace(must(publisher, private, "--version")))

	// words exports a file and sources and packages a file and a symlink;
	// greeter requires it, so its package ID derives from a non-empty
	// conaninfo.txt.
	recipes := filepath.Join(private, "recipes")
	wordsRecipe := `from conan import ConanFile
from conan.tools.files import copy, save
import os

class Words(ConanFile):
    name = "words"
    version = "1.0"
    exports = "LICENSE.txt"
    exports_sources = "src/*"

    def package(self):
        share = os.path.join(self.package_folder, "share")
        copy(self, "*.txt", os.path.join(self.source_folder, "src"), share)
        os.symlink("words.txt", os.path.join(share, "alias.txt"))
`
	write(filepath.Join(recipes, "words", "conanfile.py"), wordsRecipe)
	write(filepath.Join(recipes, "words", "LICENSE.txt"), "MIT\n")
	write(filepath.Join(recipes, "words", "src", "words.txt"), "hello\n")
	write(filepath.Join(recipes, "greeter", "conanfile.py"), `from conan import ConanFile
from conan.tools.files import save
import os

class Greeter(ConanFile):
    name = "greeter"
    version = "1.0"
    requires = "words/1.0"

    def package(self):
        save(self, os.path.join(self.package_folder, "share", "greeting.txt"), "Hello, registry\n")
`)
	must(publisher, recipes, "create", "words")
	must(publisher, recipes, "create", "greeter")
	if out, err := run(publisher, private, "upload", "*", "-r", repo, "--confirm"); err != nil || !strings.Contains(out, "Uploading recipe 'words/1.0") {
		t.Fatal("upload", err, out)
	}

	// The stored files are the client's: every manifest equals the cache's.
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
	words, greeter := local(publisher, "words/1.0"), local(publisher, "greeter/1.0")
	wordsRef, _ := conanpkg.ParseReference("words", "1.0", "_", "_")
	greeterRef, _ := conanpkg.ParseReference("greeter", "1.0", "_", "_")
	if words.pkg != "da39a3ee5e6b4b0d3255bfef95601890afd80709" || greeter.pkg == words.pkg {
		t.Fatal("package IDs", words, greeter)
	}
	cachePath := func(c client, ref string) string {
		t.Helper()
		return strings.TrimSpace(must(c, private, "cache", "path", ref))
	}
	bytesOf := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	held := func(name, path string, data []byte) bool {
		t.Helper()
		a, err := s.DB.ArtifactForPublication(ctx, admin, name, path)
		return err == nil && a.Digest == crypt.Digest(data) && a.Size == int64(len(data))
	}
	recipeManifest := bytesOf(filepath.Join(cachePath(publisher, "words/1.0#"+words.recipe), conanpkg.ManifestFile))
	packageManifest := bytesOf(filepath.Join(cachePath(publisher, "words/1.0#"+words.recipe+":"+words.pkg+"#"+words.pkgRevision), conanpkg.ManifestFile))
	if !held(repo, conanpkg.RecipePath(wordsRef, words.recipe, conanpkg.ManifestFile), recipeManifest) ||
		!held(repo, conanpkg.PackagePath(wordsRef, words.recipe, words.pkg, words.pkgRevision, conanpkg.ManifestFile), packageManifest) {
		t.Fatal("stored manifests differ from the client's")
	}
	for _, file := range []string{conanpkg.ExportArchive, conanpkg.SourcesArchive} {
		if _, err := s.DB.ArtifactForPublication(ctx, admin, repo, conanpkg.RecipePath(wordsRef, words.recipe, file)); err != nil {
			t.Fatal("recipe archive not stored", file, err)
		}
	}

	// A reader lists, searches and installs; the deployed files are exact.
	deploys := 0
	install := func(c client, remote string, args ...string) (string, string, error) {
		t.Helper()
		deploys++
		folder := filepath.Join(private, "deploy", string(rune('a'+deploys)))
		must(c, private, "remove", "*", "--confirm")
		out, err := run(c, private, append([]string{"install", "--requires=greeter/1.0", "-r", remote, "--deployer=full_deploy", "--deployer-folder=" + folder}, args...)...)
		return out, filepath.Join(folder, "full_deploy", "host"), err
	}
	deployed := func(root string) {
		t.Helper()
		if got := string(bytesOf(filepath.Join(root, "greeter", "1.0", "share", "greeting.txt"))); got != "Hello, registry\n" {
			t.Fatal("deployed greeter", got)
		}
		words := filepath.Join(root, "words", "1.0", "share")
		if got := string(bytesOf(filepath.Join(words, "words.txt"))); got != "hello\n" {
			t.Fatal("deployed words", got)
		}
		if link, err := os.Readlink(filepath.Join(words, "alias.txt")); err != nil || link != "words.txt" {
			t.Fatal("deployed symlink", link, err)
		}
	}
	out, root, err := install(consumer, repo)
	if err != nil {
		t.Fatal("install", err, out)
	}
	deployed(root)
	// A reader credential revoked through credential administration stops
	// stock conan's next install at once.
	revocable, revoke := issuedReader(t, s, owner, "conan-revoked")
	revokedClient := newClient("revoked", revocable)
	remotes(revokedClient)
	if out, _, err := install(revokedClient, repo); err != nil {
		t.Fatal("install with an issued reader credential", err, out)
	}
	revoke()
	if out, _, err := install(revokedClient, repo); err == nil {
		t.Fatal("stock conan installed with a revoked credential", out)
	}
	if out := must(consumer, private, "list", "*", "-r", repo); !strings.Contains(out, "words/1.0") || !strings.Contains(out, "greeter/1.0") {
		t.Fatal("list", out)
	}
	if out := must(consumer, private, "list", "words/1.0:*", "-r", repo); !strings.Contains(out, words.pkg) {
		t.Fatal("package list", out)
	}
	if out := must(consumer, private, "search", "gree*", "-r", repo); !strings.Contains(out, "greeter/1.0") || strings.Contains(out, "words/1.0") {
		t.Fatal("search", out)
	}
	if out := must(consumer, private, "list", "greeter/1.0:*", "-r", repo, "--format=json"); !strings.Contains(out, `"words/1.Y.Z"`) {
		t.Fatal("package information lacks the conaninfo requirements", out)
	}

	// Reader and anonymous callers cannot publish; conan remove is refused.
	if out, err := run(consumer, private, "upload", "words/1.0", "-r", repo, "--confirm", "--force"); err == nil {
		t.Fatal("reader uploaded", out)
	}
	call := func(method, path, token string, body []byte, header map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		for k, v := range header {
			r.Header.Set(k, v)
		}
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	base := "/conan/" + repo + "/v2/conans/"
	if w := call("GET", "/conan/"+repo+"/v1/ping", "", nil, nil); w.Code != 401 || w.Header().Get("X-Conan-Server-Capabilities") != "" {
		t.Fatal("anonymous ping", w.Code)
	}
	if w := call("GET", "/conan/"+repo+"/v1/ping", reader, nil, nil); w.Code != 200 || w.Header().Get("X-Conan-Server-Capabilities") != "revisions" {
		t.Fatal("ping", w.Code, w.Header())
	}
	if w := call("GET", base+"words/1.0/_/_/latest", "", nil, nil); w.Code != 401 {
		t.Fatal("anonymous read", w.Code)
	}
	if out, err := run(consumer, private, "remove", "words/1.0", "-r", repo, "--confirm"); err == nil {
		t.Fatal("a reader's conan remove was accepted", out)
	}
	if w := call("DELETE", base+"words/1.0/_/_/revisions/"+words.recipe, reader, nil, nil); w.Code != 403 {
		t.Fatal("a reader's delete", w.Code)
	}
	if !held(repo, conanpkg.RecipePath(wordsRef, words.recipe, conanpkg.ManifestFile), recipeManifest) {
		t.Fatal("a refused remove changed the repository")
	}
	// A writer's conan remove withdraws files through the artifact lifecycle:
	// removing a recipe's packages keeps the recipe, removing the recipe
	// hides it, and each removed file is a journaled, restorable deletion.
	write(filepath.Join(recipes, "scratch", "conanfile.py"), "from conan import ConanFile\n\nclass Scratch(ConanFile):\n    name = \"scratch\"\n    version = \"1.0\"\n")
	must(publisher, recipes, "create", "scratch")
	must(publisher, private, "upload", "scratch/1.0", "-r", repo, "--confirm")
	scratch := local(publisher, "scratch/1.0")
	scratchRef, _ := conanpkg.ParseReference("scratch", "1.0", "_", "_")
	// A hold on one of the recipe's files refuses removing the recipe, and
	// releasing it lets the removal proceed.
	holdAPI := lifecycleHTTP(t, s, owner)
	scratchManifest := conanpkg.RecipePath(scratchRef, scratch.recipe, conanpkg.ManifestFile)
	holdState := func(action, key string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, admin, repo, scratchManifest)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := s.DB.ArtifactForPublication(ctx, admin, repo, scratchManifest)
		if err != nil {
			t.Fatal(err)
		}
		if w := holdAPI("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: scratchManifest, Digest: stored.Digest,
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned Conan removal hold"}, key); w.Code != 200 {
			t.Fatalf("%s: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	holdState("hold", "conan-scratch-hold")
	if out, err := run(publisher, private, "remove", "scratch/1.0", "-r", repo, "--confirm"); err == nil || !strings.Contains(out, "409") {
		t.Fatal("a held recipe was removed", err, out)
	}
	if w := call("GET", base+"scratch/1.0/_/_/latest", reader, nil, nil); w.Code != 200 {
		t.Fatal("a refused removal changed the recipe", w.Code)
	}
	holdState("release_hold", "conan-scratch-release")
	must(publisher, private, "remove", "scratch/1.0:*", "-r", repo, "--confirm")
	if w := call("GET", base+"scratch/1.0/_/_/revisions/"+scratch.recipe+"/packages/"+scratch.pkg+"/latest", reader, nil, nil); w.Code != 404 {
		t.Fatal("a removed package stayed listed", w.Code)
	}
	if w := call("GET", base+"scratch/1.0/_/_/latest", reader, nil, nil); w.Code != 200 {
		t.Fatal("removing the packages removed the recipe", w.Code)
	}
	must(publisher, private, "remove", "scratch/1.0", "-r", repo, "--confirm")
	if w := call("GET", base+"scratch/1.0/_/_/latest", reader, nil, nil); w.Code != 404 {
		t.Fatal("a removed recipe stayed listed", w.Code)
	}
	if state, err := s.DB.ArtifactState(ctx, admin, repo, conanpkg.RecipePath(scratchRef, scratch.recipe, conanpkg.ManifestFile)); err != nil || !state.Deleted || state.Reason != "native conan remove" {
		t.Fatal("conan remove did not record a lifecycle deletion", state, err)
	}
	if !held(repo, conanpkg.RecipePath(wordsRef, words.recipe, conanpkg.ManifestFile), recipeManifest) {
		t.Fatal("removing another recipe changed words")
	}
	// A removed revision is not republished until restored, so the publisher
	// drops it from its own cache before uploading everything again.
	must(publisher, private, "remove", "scratch/1.0", "--confirm")

	// Identical bytes are accepted again; a revision's files never change.
	if out, err := run(publisher, private, "upload", "words/1.0", "-r", repo, "--confirm", "--force"); err != nil {
		t.Fatal("identical re-upload", err, out)
	}
	recipeFile := func(ref string, rev, file string) string {
		return base + ref + "/_/_/revisions/" + rev + "/files/" + file
	}
	put := func(path string, data []byte) *httptest.ResponseRecorder {
		t.Helper()
		return call("PUT", path, owner, data, map[string]string{"X-Checksum-Sha1": crypt.SHA1(data)})
	}
	if w := put(recipeFile("words/1.0", words.recipe, conanpkg.RecipeFile), []byte(wordsRecipe+"# changed\n")); w.Code != 409 {
		t.Fatal("changed recipe bytes", w.Code, w.Body.String())
	}
	// A manifest completes a revision only when it hashes to the revision in
	// the URL and lists exactly the stored files. These revisions belong to
	// their own reference, forged/1.0.
	conanfile := []byte("from conan import ConanFile\n\nclass Forged(ConanFile):\n    name = \"forged\"\n")
	manifest := func(files map[string][]byte) []byte {
		lines := []string{}
		for name, data := range files {
			lines = append(lines, name+": "+md5Hex(data))
		}
		slices.Sort(lines)
		return []byte("1796347336\n" + strings.Join(lines, "\n") + "\n")
	}
	revisionOf := func(m []byte) string {
		parsed, err := conanpkg.ParseManifest(m)
		if err != nil {
			t.Fatal(err)
		}
		return parsed.Revision()
	}
	forged := manifest(map[string][]byte{conanpkg.RecipeFile: conanfile})
	forgedRev := revisionOf(forged)
	if w := put(recipeFile("forged/1.0", forgedRev, conanpkg.ManifestFile), forged); w.Code != 409 {
		t.Fatal("manifest before its files", w.Code, w.Body.String())
	}
	if w := call("PUT", recipeFile("forged/1.0", forgedRev, conanpkg.RecipeFile), owner, conanfile, map[string]string{"X-Checksum-Sha1": crypt.SHA1([]byte("other"))}); w.Code != 400 {
		t.Fatal("checksum mismatch", w.Code, w.Body.String())
	}
	if w := put(recipeFile("forged/1.0", forgedRev, conanpkg.RecipeFile), conanfile); w.Code != 201 {
		t.Fatal("recipe file", w.Code, w.Body.String())
	}
	if w := call("GET", recipeFile("forged/1.0", forgedRev, conanpkg.RecipeFile), reader, nil, nil); w.Code != 404 {
		t.Fatal("a file of an incomplete revision was served", w.Code)
	}
	for _, bad := range [][]byte{
		manifest(map[string][]byte{conanpkg.RecipeFile: append(slices.Clone(conanfile), '#')}),
		[]byte("1796347336\nconanfile.py: " + strings.ToUpper(md5Hex(conanfile)) + "\n"),
	} {
		if w := put(recipeFile("forged/1.0", forgedRev, conanpkg.ManifestFile), bad); w.Code != 422 {
			t.Fatal("a manifest of other content or form completed the revision", w.Code, w.Body.String())
		}
	}
	// Sources the manifest lists must be the archive's exact members.
	listed := manifest(map[string][]byte{conanpkg.RecipeFile: conanfile, "export_source/a.txt": []byte("a")})
	listedRev := revisionOf(listed)
	if w := put(recipeFile("forged/1.0", listedRev, conanpkg.RecipeFile), conanfile); w.Code != 201 {
		t.Fatal("recipe file", w.Code, w.Body.String())
	}
	if w := put(recipeFile("forged/1.0", listedRev, conanpkg.ManifestFile), listed); w.Code != 422 {
		t.Fatal("a manifest listing sources that were never uploaded", w.Code, w.Body.String())
	}
	if w := put(recipeFile("forged/1.0", listedRev, conanpkg.SourcesArchive), tarGz(t, map[string]string{"a.txt": "b"})); w.Code != 201 {
		t.Fatal("sources archive", w.Code, w.Body.String())
	}
	if w := put(recipeFile("forged/1.0", listedRev, conanpkg.ManifestFile), listed); w.Code != 422 {
		t.Fatal("a manifest over changed sources", w.Code, w.Body.String())
	}
	if w := call("GET", base+"forged/1.0/_/_/revisions", reader, nil, nil); w.Code != 404 {
		t.Fatal("an unverified revision was listed", w.Code, w.Body.String())
	}
	for label, data := range map[string][]byte{
		"escaping member":  tarGz(t, map[string]string{"../escape.txt": "x"}),
		"absolute symlink": tarGzLink(t, "share/l", "/etc/passwd"),
		"not gzip":         []byte("plain bytes, certainly not an archive"),
	} {
		if w := put(recipeFile("forged/1.0", forgedRev, conanpkg.SourcesArchive), data); w.Code != 422 {
			t.Fatal(label, "archive accepted", w.Code, w.Body.String())
		}
	}
	// The verifying manifest completes the revision.
	if w := put(recipeFile("forged/1.0", forgedRev, conanpkg.ManifestFile), forged); w.Code != 201 {
		t.Fatal("verifying manifest", w.Code, w.Body.String())
	}
	if w := call("GET", recipeFile("forged/1.0", forgedRev, conanpkg.RecipeFile), reader, nil, nil); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), conanfile) {
		t.Fatal("completed revision file", w.Code)
	}
	if w := call("GET", base+"forged/1.0/_/_/revisions", reader, nil, nil); w.Code != 200 || !strings.Contains(w.Body.String(), forgedRev) || strings.Contains(w.Body.String(), listedRev) {
		t.Fatal("revisions of forged/1.0", w.Code, w.Body.String())
	}
	// A package revision completes only under a complete recipe revision.
	info := []byte{}
	pkgArchive := tarGz(t, map[string]string{"share/a.txt": "a"})
	pkgManifest := manifest(map[string][]byte{conanpkg.InfoFile: info, "share/a.txt": []byte("a")})
	pkgRev := revisionOf(pkgManifest)
	pkgFile := func(rrev, file string) string {
		return base + "forged/1.0/_/_/revisions/" + rrev + "/packages/" + crypt.SHA1(info) + "/revisions/" + pkgRev + "/files/" + file
	}
	for _, rrev := range []string{listedRev, forgedRev} {
		if w := put(pkgFile(rrev, conanpkg.PackageArchive), pkgArchive); w.Code != 201 {
			t.Fatal("package archive", w.Code, w.Body.String())
		}
		if w := put(pkgFile(rrev, conanpkg.InfoFile), info); w.Code != 201 {
			t.Fatal("conaninfo.txt", w.Code, w.Body.String())
		}
	}
	if w := put(pkgFile(listedRev, conanpkg.ManifestFile), pkgManifest); w.Code != 409 {
		t.Fatal("a package manifest under an incomplete recipe revision", w.Code, w.Body.String())
	}
	if w := put(pkgFile(forgedRev, conanpkg.ManifestFile), pkgManifest); w.Code != 201 {
		t.Fatal("package manifest", w.Code, w.Body.String())
	}
	if w := call("GET", base+"forged/1.0/_/_/revisions/"+forgedRev+"/search", reader, nil, nil); w.Code != 200 || !strings.Contains(w.Body.String(), crypt.SHA1(info)) {
		t.Fatal("package search", w.Code, w.Body.String())
	}
	foreign := base + "words/1.0/_/_/revisions/" + words.recipe + "/packages/" + strings.Repeat("0", 40) + "/revisions/" + words.pkgRevision + "/files/" + conanpkg.InfoFile
	if w := put(foreign, []byte{}); w.Code != 422 {
		t.Fatal("conaninfo.txt under a foreign package ID", w.Code, w.Body.String())
	}

	// Policy: a denied file withdraws its revision; a deleted package binary
	// leaves the binary missing until it is restored.
	decide := func(name, path string, data []byte, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, name, path, crypt.Digest(data), decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Denying the recipe file, not the manifest, withdraws the revision.
	greeterRecipe := conanpkg.RecipePath(greeterRef, greeter.recipe, conanpkg.RecipeFile)
	greeterRecipeBytes := bytesOf(filepath.Join(cachePath(publisher, "greeter/1.0#"+greeter.recipe), conanpkg.RecipeFile))
	decide(repo, greeterRecipe, greeterRecipeBytes, "denied")
	if w := call("GET", base+"greeter/1.0/_/_/latest", reader, nil, nil); w.Code != 404 {
		t.Fatal("denied revision listed", w.Code, w.Body.String())
	}
	if w := call("GET", base+"greeter/1.0/_/_/revisions/"+greeter.recipe+"/packages/"+greeter.pkg+"/latest", reader, nil, nil); w.Code != 404 {
		t.Fatal("a package of a withdrawn recipe revision listed", w.Code, w.Body.String())
	}
	if out, _, err := install(consumer, repo); err == nil {
		t.Fatal("installed a denied recipe revision", out)
	}
	decide(repo, greeterRecipe, greeterRecipeBytes, "allowed")
	api := lifecycleHTTP(t, s, owner)
	archive := conanpkg.PackagePath(wordsRef, words.recipe, words.pkg, words.pkgRevision, conanpkg.PackageArchive)
	stored, err := s.DB.ArtifactForPublication(ctx, admin, repo, archive)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := func(action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, admin, repo, archive)
		if err != nil {
			t.Fatal(err)
		}
		if w := api("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: archive, Digest: stored.Digest,
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned Conan lifecycle proof"}, "conan-"+action); w.Code != 200 {
			t.Fatalf("%s: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	lifecycle("delete")
	if w := call("GET", base+"words/1.0/_/_/revisions/"+words.recipe+"/packages/"+words.pkg+"/latest", reader, nil, nil); w.Code != 404 {
		t.Fatal("deleted package listed", w.Code)
	}
	if out, _, err := install(consumer, repo); err == nil || !strings.Contains(out, "words/1.0") {
		t.Fatal("installed with the words binary deleted", err, out)
	}
	lifecycle("restore")
	if out, root, err := install(consumer, repo); err != nil {
		t.Fatal("install after restore", err, out)
	} else {
		deployed(root)
	}

	// A new recipe revision becomes the latest; the earlier one remains.
	write(filepath.Join(recipes, "words", "conanfile.py"), wordsRecipe+"# revised\n")
	must(publisher, recipes, "create", "words")
	must(publisher, recipes, "create", "greeter", "--build=missing")
	must(publisher, private, "upload", "*", "-r", repo, "--confirm")
	if out := must(consumer, private, "list", "words/1.0#*", "-r", repo); !strings.Contains(out, words.recipe) || strings.Count(out, "(20") < 2 {
		t.Fatal("revisions", out)
	}
	var latest struct{ Revision string }
	if w := call("GET", base+"words/1.0/_/_/latest", reader, nil, nil); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &latest) != nil || latest.Revision == words.recipe {
		t.Fatal("latest after a new revision", w.Code, w.Body.String())
	}
	// Withdrawing the earlier recipe revision withdraws its packages too,
	// while the newer revision stays listed.
	earlier := conanpkg.RecipePath(wordsRef, words.recipe, conanpkg.RecipeFile)
	earlierBytes := bytesOf(filepath.Join(cachePath(publisher, "words/1.0#"+words.recipe), conanpkg.RecipeFile))
	earlierPackage := base + "words/1.0/_/_/revisions/" + words.recipe + "/packages/" + words.pkg + "/latest"
	if w := call("GET", earlierPackage, reader, nil, nil); w.Code != 200 {
		t.Fatal("package of the earlier revision", w.Code, w.Body.String())
	}
	decide(repo, earlier, earlierBytes, "denied")
	if w := call("GET", earlierPackage, reader, nil, nil); w.Code != 404 {
		t.Fatal("a package of a withdrawn recipe revision listed", w.Code, w.Body.String())
	}
	if w := call("GET", base+"words/1.0/_/_/revisions/"+latest.Revision+"/packages/"+words.pkg+"/latest", reader, nil, nil); w.Code != 200 {
		t.Fatal("package of the newer revision", w.Code, w.Body.String())
	}
	decide(repo, earlier, earlierBytes, "allowed")

	// Review: nothing is listed until every file of a revision is allowed.
	must(publisher, private, "upload", "words/1.0#"+words.recipe, "-r", reviewRepo, "--confirm")
	if w := call("GET", "/conan/"+reviewRepo+"/v2/conans/words/1.0/_/_/latest", reader, nil, nil); w.Code != 404 {
		t.Fatal("unreviewed revision listed", w.Code)
	}
	pending, err := s.DB.Artifacts(ctx, admin, reviewRepo, conanpkg.Directory, true)
	if err != nil || len(pending) < 4 {
		t.Fatal("review repository files", err, len(pending))
	}
	// Manifests first: an allowed manifest alone must not list its revision.
	slices.SortStableFunc(pending, func(a, b store.Artifact) int {
		ma, mb := strings.HasSuffix(a.Path, conanpkg.ManifestFile), strings.HasSuffix(b.Path, conanpkg.ManifestFile)
		switch {
		case ma && !mb:
			return -1
		case mb && !ma:
			return 1
		}
		return strings.Compare(a.Path, b.Path)
	})
	for n, a := range pending {
		if n == len(pending)-1 {
			if w := call("GET", "/conan/"+reviewRepo+"/v2/conans/words/1.0/_/_/revisions/"+words.recipe+"/packages/"+words.pkg+"/latest", reader, nil, nil); w.Code == 200 {
				t.Fatal("a partly reviewed package revision was listed")
			}
		}
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, reviewRepo, a.Path, a.Digest, "allowed")
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if out := must(consumer, private, "list", "words/1.0:*", "-r", reviewRepo); !strings.Contains(out, words.pkg) {
		t.Fatal("approved package", out)
	}

	// Retention keeps each reference's newest version (ADR 0155) and
	// retires every recipe and package revision of older versions together.
	const retainedRepo = "conan-retained"
	mavenRepositories(t, s, admin, store.Repository{Name: retainedRepo, Format: store.ConanFormat, Mode: "hosted", Access: "tenant"})
	for _, c := range []client{publisher, consumer} {
		must(c, private, "remote", "add", retainedRepo, server.URL+"/conan/"+retainedRepo)
	}
	write(filepath.Join(recipes, "keeper", "conanfile.py"), `from conan import ConanFile
from conan.tools.files import save
import os

class Keeper(ConanFile):
    name = "keeper"

    def package(self):
        save(self, os.path.join(self.package_folder, "share", "version.txt"), self.version + "\n")
`)
	for _, version := range []string{"1.0", "1.1", "2.0"} {
		must(publisher, recipes, "create", "keeper", "--version="+version)
	}
	if out, err := run(publisher, private, "upload", "keeper/*", "-r", retainedRepo, "--confirm"); err != nil || !strings.Contains(out, "Uploading recipe 'keeper/2.0") {
		t.Fatal("upload keeper", err, out)
	}
	items, progress := retainNewest(t, s, database.OwnerDSN, owner, admin, retainedRepo, 1)
	eligible := 0
	for path, item := range items {
		want := "eligible"
		if strings.HasPrefix(path, "conan/keeper/2.0/") {
			want = "newest"
		}
		if item.Status != want {
			t.Fatal("conan retention plan", path, items)
		}
		if want == "eligible" {
			eligible++
		}
	}
	if eligible < 6 || progress["retired"] != int64(eligible) {
		t.Fatal("conan retention", eligible, progress)
	}
	retainedDeploys := 0
	installVersion := func(version string) (string, error) {
		t.Helper()
		retainedDeploys++
		folder := filepath.Join(private, "deploy-retained", strconv.Itoa(retainedDeploys))
		must(consumer, private, "remove", "*", "--confirm")
		out, err := run(consumer, private, "install", "--requires=keeper/"+version, "-r", retainedRepo, "--deployer=full_deploy", "--deployer-folder="+folder)
		if err != nil {
			return out, err
		}
		if got := string(bytesOf(filepath.Join(folder, "full_deploy", "host", "keeper", version, "share", "version.txt"))); got != version+"\n" {
			t.Fatal("deployed keeper", version, got)
		}
		return out, nil
	}
	if listed := must(consumer, private, "list", "keeper/*", "-r", retainedRepo); !strings.Contains(listed, "keeper/2.0") || strings.Contains(listed, "keeper/1.") {
		t.Fatal("conan list after retention", listed)
	}
	if out, err := installVersion("2.0"); err != nil {
		t.Fatal("the newest version after retention", err, out)
	}
	if out, err := installVersion("1.1"); err == nil {
		t.Fatal("stock conan installed a retired version", out)
	}
	for path, item := range items {
		if strings.HasPrefix(path, "conan/keeper/1.1/") {
			restoreRetired(t, s, owner, retainedRepo, item)
		}
	}
	if out, err := installVersion("1.1"); err != nil {
		t.Fatal("a restored version", err, out)
	}

	// Another tenant's equal repository is its own.
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "conan-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	otherIdentity, err := s.DB.Authenticate(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, otherIdentity, store.Repository{Name: repo, Format: store.ConanFormat, Mode: "hosted", Access: "tenant"})
	if w := call("GET", base+"words/1.0/_/_/latest", other, nil, nil); w.Code != 404 {
		t.Fatal("another tenant read this tenant's revision", w.Code)
	}
	stranger := newClient("stranger", other)
	remotes(stranger)
	if out, _, err := install(stranger, repo); err == nil {
		t.Fatal("another tenant installed this tenant's package", out)
	}
}

func md5Hex(data []byte) string {
	h := crypt.CompatibilityHash("md5")
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func tarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	w := tar.NewWriter(z)
	for name, body := range files {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	if w.Close() != nil || z.Close() != nil {
		t.Fatal("tar.gz")
	}
	return out.Bytes()
}

func tarGzLink(t *testing.T, name, target string) []byte {
	t.Helper()
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	w := tar.NewWriter(z)
	if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: target}); err != nil {
		t.Fatal(err)
	}
	if w.Close() != nil || z.Close() != nil {
		t.Fatal("tar.gz")
	}
	return out.Bytes()
}
