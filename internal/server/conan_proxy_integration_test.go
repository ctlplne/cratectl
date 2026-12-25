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

	"ctlplne.dev/cratectl/internal/conanpkg"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock Conan 2 uploads to a remote, and a reader installs through a Conan
// proxy of it. The proxy fills each revision as a client uploads one, binds
// the manifest to the files it cached, lists the remote's revisions under
// current policy, never lets the remote change bytes a manifest bound, and
// serves its cache while the remote is down. Review, another tenant and
// uploads to the proxy fail closed.
func TestConanProxyWithStockClientFillsVerifiedRevisionsAcrossPolicyAndOutage(t *testing.T) {
	conan, err := exec.LookPath("conan")
	if err != nil {
		t.Fatal("stock conan is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	const origin, proxy, review = "cratectl-conan-origin", "cratectl-conan-proxy", "cratectl-conan-proxy-review"
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "conan-proxy-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	credential, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "conan-proxy-origin", "reader", credential, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	// The remote is a hosted repository behind an origin path that can go
	// offline or substitute the bytes of one file.
	const originBase = "/origin/"
	var offline atomic.Bool
	var calls, foreignAuth atomic.Int64
	var substitute atomic.Pointer[map[string][]byte]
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
		if swap := substitute.Load(); swap != nil {
			if body, ok := (*swap)[rest]; ok {
				_, _ = w.Write(body)
				return
			}
		}
		// The remote answers as a Conan server does: without the private
		// no-store caching of cratectl's own API.
		forwarded := r.Clone(r.Context())
		forwarded.URL.Path = "/conan/" + origin + "/" + rest
		forwarded.RequestURI = ""
		recorded := httptest.NewRecorder()
		s.ServeHTTP(recorded, forwarded)
		for k, v := range recorded.Header() {
			if k != "Cache-Control" && k != "Pragma" && k != "Expires" {
				w.Header()[k] = v
			}
		}
		w.WriteHeader(recorded.Code)
		_, _ = w.Write(recorded.Body.Bytes())
	})}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	config := upstream.Config{URL: server.URL + originBase, Networks: s.PrivateUpstreamNetworks, CredentialRef: "cratectl-conan-origin"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	cache := store.CacheSettings{FreshSeconds: 1, StaleSeconds: 600, NegativeSeconds: 1}
	mavenRepositories(t, s, admin,
		store.Repository{Name: origin, Format: store.ConanFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: proxy, Format: store.ConanFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{Upstream: &config, Cache: cache}},
		store.Repository{Name: review, Format: store.ConanFormat, Mode: "proxy", Access: "tenant", RequireReview: true, Settings: store.RepositorySettings{Upstream: &config, Cache: cache}})

	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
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
	recipes := filepath.Join(private, "recipes")
	recipe := func(name, body string, requires ...string) {
		t.Helper()
		req := ""
		if len(requires) > 0 {
			req = "    requires = \"" + strings.Join(requires, "\", \"") + "\"\n"
		}
		write(filepath.Join(recipes, name, "conanfile.py"), `from conan import ConanFile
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
	publisher := newClient("publisher", owner)
	remote(publisher, origin)
	t.Log("stock", strings.TrimSpace(must(publisher, private, "--version")))
	publish := func(names ...string) {
		t.Helper()
		for _, name := range names {
			must(publisher, recipes, "create", name)
			if out, err := run(publisher, private, "upload", name+"/1.0", "-r", origin, "--confirm"); err != nil {
				t.Fatal("upload", name, err, out)
			}
		}
	}
	type revisions struct{ recipe, pkg, pkgRevision string }
	latestLocal := func(ref string) revisions {
		t.Helper()
		var listed map[string]map[string]struct {
			Revisions map[string]struct {
				Timestamp float64 `json:"timestamp"`
				Packages  map[string]struct {
					Revisions map[string]any `json:"revisions"`
				} `json:"packages"`
			} `json:"revisions"`
		}
		if err := json.Unmarshal([]byte(must(publisher, private, "list", ref+"#latest:*#latest", "--format=json")), &listed); err != nil {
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
	recipe("words", "words one")
	recipe("greeter", "Hello, proxy", "words/1.0")
	recipe("tampered", "tampered one")
	publish("words", "greeter", "tampered")
	verified := latestLocal("tampered/1.0")
	recipe("tampered", "tampered two")
	publish("tampered")
	first := latestLocal("words/1.0")
	latestLocal("greeter/1.0")
	tampered := latestLocal("tampered/1.0")
	wordsRef, _ := conanpkg.ParseReference("words", "1.0", "_", "_")
	tamperedRef, _ := conanpkg.ParseReference("tampered", "1.0", "_", "_")

	call := func(method, path, token string, body []byte, header ...string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		for k := 0; k+1 < len(header); k += 2 {
			r.Header.Set(header[k], header[k+1])
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	base := func(repo string) string { return "/conan/" + repo + "/v2/conans/" }

	// A reader installs greeter and words through the proxy; each revision is
	// filled, verified and cached with the remote's exact bytes.
	consumer := newClient("consumer", reader)
	remote(consumer, proxy, review)
	deploys := 0
	install := func(repo, ref string) (string, string, error) {
		t.Helper()
		deploys++
		folder := filepath.Join(private, "deploy", string(rune('a'+deploys)))
		must(consumer, private, "remove", "*", "--confirm")
		out, err := run(consumer, private, "install", "--requires="+ref, "-r", repo, "--deployer=full_deploy", "--deployer-folder="+folder)
		return out, filepath.Join(folder, "full_deploy", "host"), err
	}
	installedWords := func(repo string) string {
		t.Helper()
		out, root, err := install(repo, "greeter/1.0")
		if err != nil {
			t.Fatal("install through", repo, err, out)
		}
		greeting, err := os.ReadFile(filepath.Join(root, "greeter", "1.0", "share", "greeter.txt"))
		if err != nil || string(greeting) != "Hello, proxy\n" {
			t.Fatal("deployed greeter", repo, string(greeting), err)
		}
		words, err := os.ReadFile(filepath.Join(root, "words", "1.0", "share", "words.txt"))
		if err != nil {
			t.Fatal("deployed words", repo, err)
		}
		return strings.TrimSpace(string(words))
	}
	if got := installedWords(proxy); got != "words one" {
		t.Fatal("words through the proxy", got)
	}
	for _, file := range []string{conanpkg.RecipeFile, conanpkg.ManifestFile, conanpkg.ExportArchive} {
		p := conanpkg.RecipePath(wordsRef, first.recipe, file)
		want, err := s.DB.ArtifactForPublication(ctx, admin, origin, p)
		if err != nil {
			continue
		}
		if got, err := s.DB.ConanProxyCached(ctx, admin, proxy, p); err != nil || got.Digest != want.Digest {
			t.Fatal("cached recipe file differs from the remote", file, err)
		}
	}
	archive := conanpkg.PackagePath(wordsRef, first.recipe, first.pkg, first.pkgRevision, conanpkg.PackageArchive)
	remoteArchive, err := s.DB.ArtifactForPublication(ctx, admin, origin, archive)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.DB.ConanProxyCached(ctx, admin, proxy, archive); err != nil || got.Digest != remoteArchive.Digest {
		t.Fatal("cached package archive differs from the remote", err)
	}
	// Search through the proxy merges the remote's own search answer with the
	// cached recipes, so a recipe not cached yet is found too.
	if out := must(consumer, private, "search", "*", "-r", proxy); !strings.Contains(out, "words/1.0") || !strings.Contains(out, "greeter/1.0") || !strings.Contains(out, "tampered/1.0") {
		t.Fatal("search through the proxy", out)
	}
	if out := must(consumer, private, "search", "tamp*", "-r", proxy); !strings.Contains(out, "tampered/1.0") || strings.Contains(out, "words/1.0") {
		t.Fatal("pattern search through the proxy of a recipe not cached", out)
	}
	if cached, err := s.DB.ConanProxyCached(ctx, admin, proxy, conanpkg.RecipePath(tamperedRef, tampered.recipe, conanpkg.ManifestFile)); err == nil {
		t.Fatal("search filled a revision", cached.Path)
	}
	if out := must(consumer, private, "list", "words/1.0:*", "-r", proxy); !strings.Contains(out, first.pkg) {
		t.Fatal("package list through the proxy", out)
	}
	if foreignAuth.Load() != 0 {
		t.Fatal("the proxy sent the remote a credential other than its configured one")
	}

	// A newer remote revision becomes latest; the older stays listed.
	recipe("words", "words two")
	publish("words")
	second := latestLocal("words/1.0")
	if second.recipe == first.recipe {
		t.Fatal("the words revisions must differ")
	}
	time.Sleep(1100 * time.Millisecond)
	if got := installedWords(proxy); got != "words two" {
		t.Fatal("words through the proxy after a newer revision", got)
	}
	if out := must(consumer, private, "list", "words/1.0#*", "-r", proxy); !strings.Contains(out, first.recipe) || !strings.Contains(out, second.recipe) {
		t.Fatal("revision list through the proxy", out)
	}
	var listed struct {
		Revisions []struct {
			Revision string `json:"revision"`
		} `json:"revisions"`
	}
	if w := call("GET", base(proxy)+"words/1.0/_/_/revisions", reader, nil); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &listed) != nil ||
		len(listed.Revisions) != 2 || listed.Revisions[0].Revision != second.recipe || listed.Revisions[1].Revision != first.recipe {
		t.Fatal("revisions through the proxy newest first", w.Code, w.Body.String())
	}

	// Denying a file of the newest revision withdraws it: latest falls back to
	// the older revision. Deleting the older binary leaves it missing.
	decide := func(repo, path, digest, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, repo, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	secondRecipe := conanpkg.RecipePath(wordsRef, second.recipe, conanpkg.RecipeFile)
	secondFile, err := s.DB.ConanProxyCached(ctx, admin, proxy, secondRecipe)
	if err != nil {
		t.Fatal(err)
	}
	decide(proxy, secondRecipe, secondFile.Digest, "denied")
	if w := call("GET", base(proxy)+"words/1.0/_/_/revisions", reader, nil); w.Code != 200 || strings.Contains(w.Body.String(), second.recipe) {
		t.Fatal("a denied revision stayed listed", w.Code, w.Body.String())
	}
	if w := call("GET", base(proxy)+"words/1.0/_/_/revisions/"+second.recipe+"/files/"+conanpkg.RecipeFile, reader, nil); w.Code == 200 {
		t.Fatal("a file of a denied revision was served")
	}
	if got := installedWords(proxy); got != "words one" {
		t.Fatal("words with the newest revision denied", got)
	}
	api := lifecycleHTTP(t, s, owner)
	lifecycle := func(action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, admin, proxy, archive)
		if err != nil {
			t.Fatal(err)
		}
		if w := api("PUT", "/api/v1/repositories/"+proxy+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: archive, Digest: remoteArchive.Digest,
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned Conan proxy lifecycle proof"}, "conan-proxy-"+action); w.Code != 200 {
			t.Fatalf("%s: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	lifecycle("delete")
	if w := call("GET", base(proxy)+"words/1.0/_/_/revisions/"+first.recipe+"/packages/"+first.pkg+"/latest", reader, nil); w.Code == 200 {
		t.Fatal("a deleted binary was listed", w.Body.String())
	}
	if out, _, err := install(proxy, "greeter/1.0"); err == nil {
		t.Fatal("installed with the cached binary deleted", out)
	}
	lifecycle("restore")
	decide(proxy, secondRecipe, secondFile.Digest, "allowed")
	if got := installedWords(proxy); got != "words two" {
		t.Fatal("words after allowing and restoring", got)
	}

	// A remote file that does not verify against its manifest fails the fill:
	// nothing of that revision is listed or served, and latest falls back to
	// the older revision that verifies.
	tamperedRecipe := "v2/conans/tampered/1.0/_/_/revisions/" + tampered.recipe + "/files/" + conanpkg.RecipeFile
	swapped := map[string][]byte{tamperedRecipe: []byte("from conan import ConanFile\n\nclass Recipe(ConanFile):\n    name = \"tampered\"\n    version = \"1.0\"\n")}
	substitute.Store(&swapped)
	if w := call("GET", base(proxy)+"tampered/1.0/_/_/latest", reader, nil); w.Code != 200 || !strings.Contains(w.Body.String(), verified.recipe) {
		t.Fatal("latest did not fall back past a revision that does not verify", w.Code, w.Body.String())
	}
	if w := call("GET", base(proxy)+"tampered/1.0/_/_/revisions/"+tampered.recipe+"/files/"+conanpkg.RecipeFile, reader, nil); w.Code == 200 {
		t.Fatal("a file of a revision that does not verify was served")
	}
	// It is hidden for the second in which the proxy does not ask for it again. A
	// busy machine may miss that second.
	for try := 1; ; try++ {
		w := call("GET", base(proxy)+"tampered/1.0/_/_/revisions", reader, nil)
		if w.Code != 200 || !strings.Contains(w.Body.String(), verified.recipe) || try == 20 {
			t.Fatal("a revision whose fill failed stayed listed", try, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), tampered.recipe) {
			break
		}
		call("GET", base(proxy)+"tampered/1.0/_/_/latest", reader, nil)
	}
	out, root, err := install(proxy, "tampered/1.0")
	if err != nil {
		t.Fatal("install past a revision that does not verify", err, out)
	}
	if body, err := os.ReadFile(filepath.Join(root, "tampered", "1.0", "share", "tampered.txt")); err != nil || string(body) != "tampered one\n" {
		t.Fatal("installed tampered from the revision that does not verify", string(body), err)
	}
	if _, err := s.DB.ConanProxyCached(ctx, admin, proxy, conanpkg.RecipePath(tamperedRef, tampered.recipe, conanpkg.ManifestFile)); err == nil {
		t.Fatal("a manifest that does not verify was cached")
	}
	// The failed fill keeps its retry window; a forced refresh after the
	// remote sends verifying bytes completes the revision.
	substitute.Store(nil)
	if w := call("GET", base(proxy)+"tampered/1.0/_/_/revisions/"+tampered.recipe+"/files", reader, nil, "Cache-Control", "no-cache"); w.Code != 200 {
		t.Fatal("the revision did not complete once the remote sent verifying bytes", w.Code, w.Body.String())
	}

	// A remote that later sends other bytes for a bound file cannot replace
	// them: two archives with the same members both verify, and the first
	// cached stays.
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
	twinRecipe := []byte("from conan import ConanFile\n\nclass Twin(ConanFile):\n    name = \"twin\"\n")
	twinManifest := []byte("1796347336\nconanfile.py: " + md5Hex(twinRecipe) + "\nexport_source/a.txt: " + md5Hex([]byte("a")) + "\n")
	parsed, err := conanpkg.ParseManifest(twinManifest)
	if err != nil {
		t.Fatal(err)
	}
	twin := parsed.Revision()
	original, other := sources(1), sources(2)
	twinFile := func(file string) string { return "twin/1.0/_/_/revisions/" + twin + "/files/" + file }
	for _, f := range []struct {
		name string
		data []byte
	}{{conanpkg.RecipeFile, twinRecipe}, {conanpkg.SourcesArchive, original}, {conanpkg.ManifestFile, twinManifest}} {
		if w := call("PUT", base(origin)+twinFile(f.name), owner, f.data); w.Code != 201 {
			t.Fatal("twin revision", f.name, w.Code, w.Body.String())
		}
	}
	// The remote also lists a metadata file it cannot serve; the proxy leaves
	// it out and fills the revision (metadata the remote serves is carried,
	// as TestConanMetadataAndSignaturesWithStockClient shows).
	extra := map[string][]byte{"v2/conans/twin/1.0/_/_/revisions/" + twin + "/files": []byte(`{"files":{"` + conanpkg.RecipeFile + `":{},"` +
		conanpkg.SourcesArchive + `":{},"` + conanpkg.ManifestFile + `":{},"metadata/signature.asc":{}}}`)}
	substitute.Store(&extra)
	if w := call("GET", base(proxy)+twinFile(conanpkg.SourcesArchive), reader, nil); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), original) {
		t.Fatal("twin archive through the proxy", w.Code)
	}
	if w := call("GET", base(proxy)+"twin/1.0/_/_/revisions/"+twin+"/files", reader, nil); w.Code != 200 || strings.Contains(w.Body.String(), "metadata/") {
		t.Fatal("twin file list through the proxy", w.Code, w.Body.String())
	}
	swapped = map[string][]byte{"v2/conans/" + twinFile(conanpkg.SourcesArchive): other}
	substitute.Store(&swapped)
	if w := call("GET", base(proxy)+twinFile(conanpkg.SourcesArchive), reader, nil, "Cache-Control", "no-cache"); w.Code == 200 && !bytes.Equal(w.Body.Bytes(), original) {
		t.Fatal("the remote replaced bytes a manifest bound")
	}
	twinRef, _ := conanpkg.ParseReference("twin", "1.0", "_", "_")
	if got, err := s.DB.ConanProxyCached(ctx, admin, proxy, conanpkg.RecipePath(twinRef, twin, conanpkg.SourcesArchive)); err != nil || got.Digest != crypt.Digest(original) {
		t.Fatal("the cached archive changed", err)
	}
	substitute.Store(nil)

	// A proxy under review fills a revision but lists it only once every file
	// is allowed.
	if w := call("GET", base(review)+"words/1.0/_/_/revisions/"+first.recipe+"/files", reader, nil); w.Code == 200 {
		t.Fatal("review proxy listed an unassessed revision's files", w.Body.String())
	}
	if w := call("GET", base(review)+"words/1.0/_/_/latest", reader, nil); w.Code == 200 {
		t.Fatal("review proxy answered an unassessed revision", w.Body.String())
	}
	for _, file := range conanpkg.RecipeFiles {
		p := conanpkg.RecipePath(wordsRef, first.recipe, file)
		if cached, err := s.DB.ConanProxyCached(ctx, admin, review, p); err == nil {
			decide(review, p, cached.Digest, "allowed")
		}
	}
	if w := call("GET", base(review)+"words/1.0/_/_/latest", reader, nil); w.Code != 200 || !strings.Contains(w.Body.String(), first.recipe) {
		t.Fatal("review proxy after approval", w.Code, w.Body.String())
	}
	if w := call("GET", base(review)+"words/1.0/_/_/revisions", reader, nil); w.Code != 200 || strings.Contains(w.Body.String(), second.recipe) {
		t.Fatal("review proxy listed an uncached revision", w.Code, w.Body.String())
	}

	// With the remote down, cached revisions install from a fresh client
	// cache; an uncached reference is unavailable.
	offline.Store(true)
	before := calls.Load()
	if got := installedWords(proxy); got != "words two" {
		t.Fatal("words through the proxy while the remote is down", got)
	}
	if calls.Load() == before {
		t.Fatal("the outage was not exercised: the proxy never asked the remote")
	}
	if out, _, err := install(proxy, "never/1.0"); err == nil {
		t.Fatal("installed an uncached reference while the remote is down", out)
	}
	offline.Store(false)

	// A proxy is read-only, and another tenant reads nothing.
	if w := call("PUT", base(proxy)+twinFile(conanpkg.RecipeFile), owner, twinRecipe); w.Code != 405 {
		t.Fatal("proxy accepted an upload", w.Code)
	}
	if w := call("DELETE", base(proxy)+"words/1.0/_/_/revisions/"+first.recipe, owner, nil); w.Code != 405 {
		t.Fatal("proxy accepted a removal", w.Code)
	}
	uploader := newClient("uploader", owner)
	remote(uploader, proxy)
	recipe("unpublished", "unpublished")
	must(uploader, recipes, "create", "unpublished")
	if out, err := run(uploader, private, "upload", "unpublished/1.0", "-r", proxy, "--confirm"); err == nil {
		t.Fatal("conan upload to a proxy succeeded", out)
	}
	if files, err := s.DB.ConanFiles(ctx, admin, proxy, conanpkg.Directory+"unpublished/", 10); err != nil || len(files) != 0 {
		t.Fatal("an upload to the proxy stored a file", err, len(files))
	}
	// A group may list the proxy (ADR 0099): a hosted member owns the names
	// it holds although the proxy is listed first, and the proxy serves the
	// rest through the group, under the group's policy too.
	const local, mix = "cratectl-conan-local", "cratectl-conan-mix"
	mavenRepositories(t, s, admin, store.Repository{Name: local, Format: store.ConanFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, s, admin, store.Repository{Name: mix, Format: store.ConanFormat, Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{proxy, local}}})
	localPublisher := newClient("local-publisher", owner)
	remote(localPublisher, local)
	recipe("words", "local words")
	must(localPublisher, recipes, "create", "words")
	if out, err := run(localPublisher, private, "upload", "words/1.0", "-r", local, "--confirm"); err != nil {
		t.Fatal("upload local words", err, out)
	}
	must(consumer, private, "remote", "add", mix, server.URL+"/conan/"+mix)
	if got := installedWords(mix); got != "local words" {
		t.Fatal("the group did not take words from the hosted member", got)
	}
	// greeter, which no hosted member holds, came through the proxy member;
	// its own files are the remote's.
	viaGroup, root, err := install(mix, "greeter/1.0")
	if err != nil {
		t.Fatal("greeter through the group", err, viaGroup)
	}
	if greeting, err := os.ReadFile(filepath.Join(root, "greeter", "1.0", "share", "greeter.txt")); err != nil || string(greeting) != "Hello, proxy\n" {
		t.Fatal("greeter through the group", string(greeting), err)
	}
	// A namespace owner pinning a name to the hosted member confines it
	// there: the group never falls through to the proxy for it.
	const pinned = "cratectl-conan-pinned"
	mavenRepositories(t, s, admin, store.Repository{Name: pinned, Format: store.ConanFormat, Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{proxy, local}, NamespaceOwners: map[string]string{store.ConanGroupKey("greeter"): local}}})
	must(consumer, private, "remote", "add", pinned, server.URL+"/conan/"+pinned)
	if out, _, err := install(pinned, "greeter/1.0"); err == nil {
		t.Fatal("a name pinned to the hosted member came through the proxy", out)
	}
	stranger, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "conan-proxy-other", "operator", "admin", stranger, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"words/1.0/_/_/latest", "words/1.0/_/_/revisions/" + first.recipe + "/files/" + conanpkg.RecipeFile, "search?q=*"} {
		if w := call("GET", base(proxy)+path, stranger, nil); w.Code == 200 {
			t.Fatal("another tenant read the proxy", path)
		}
	}
}
