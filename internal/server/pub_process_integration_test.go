//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/pubpkg"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"github.com/jackc/pgx/v5"
)

// Stock dart publishes two versions of a library and of a library that
// depends on it, resolves the graph for an application through the hosted
// repository API and runs it. Reader publication, changed bytes, unsafe
// archives, a mismatched publish_to, denial, delete and restore, review and
// another tenant's equal package all fail closed.
func TestPubWithStockDartAcrossPolicyLifecycleAndTenants(t *testing.T) {
	dart, err := exec.LookPath("dart")
	if err != nil {
		t.Fatal("stock dart is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	const repo, reviewRepo = "dart", "dart-review"
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "pub-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.PubFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: reviewRepo, Format: store.PubFormat, Mode: "hosted", Access: "tenant", RequireReview: true})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	hosted := server.URL + "/pub/" + repo

	private := t.TempDir()
	run := func(token, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(dart, append([]string{"--suppress-analytics"}, args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(dart) + ":/usr/bin:/bin", "HOME=" + private, "TMPDIR=" + private, "PUB_CACHE=" + filepath.Join(private, "pub-cache"),
			"PUB_HOSTED_URL=" + hosted, "CRATECTL_PUB_TOKEN=" + token, "NO_PROXY=*", "no_proxy=*", "DART_SUPPRESS_ANALYTICS=true", "CI=true"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(token, dir string, args ...string) string {
		t.Helper()
		out, err := run(token, dir, args...)
		if err != nil {
			t.Fatal("dart", args, err, out)
		}
		return out
	}
	t.Logf("stock %s", strings.TrimSpace(must(owner, private, "--version")))
	must(owner, private, "pub", "token", "add", hosted, "--env-var", "CRATECTL_PUB_TOKEN")

	write := func(dir string, files map[string]string) {
		t.Helper()
		for name, body := range files {
			if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0700); err != nil || os.WriteFile(filepath.Join(dir, name), []byte(body), 0600) != nil {
				t.Fatal("write", name, err)
			}
		}
	}
	pkg := func(name, version, dependencies, library string) string {
		dir := filepath.Join(private, "src", name+"-"+version)
		write(dir, map[string]string{
			"pubspec.yaml": "name: " + name + "\nversion: " + version + "\ndescription: An owned cratectl qualification package that exercises hosted pub repositories.\n" +
				"repository: https://example.test/" + name + "\npublish_to: " + hosted + "\nenvironment:\n  sdk: ^3.0.0\n" + dependencies,
			"LICENSE":               "Owned test fixture; no rights are granted.\n",
			"README.md":             "# " + name + "\n\nAn owned cratectl qualification package.\n",
			"CHANGELOG.md":          "## " + version + "\n\n- Qualification release.\n",
			"lib/" + name + ".dart": library,
		})
		return dir
	}
	words := func(version, salutation string) string {
		return pkg("words", version, "", "/// The salutation.\nString salutation() => '"+salutation+"';\n")
	}
	greeter := func(version, suffix string) string {
		return pkg("greeter", version, "dependencies:\n  words: ^1.0.0\n", "import 'package:words/words.dart';\n\n/// Greets [name].\nString greet(String name) => '${salutation()}, $name"+suffix+"';\n")
	}
	for _, dir := range []string{words("1.0.0", "Hello"), words("1.1.0", "Hello"), greeter("1.0.0", "!"), greeter("1.1.0", "!!")} {
		if out := must(owner, dir, "pub", "publish", "--force"); !strings.Contains(out, "Published") {
			t.Fatal("publish", dir, out)
		}
	}

	// The repository API, as a reader.
	call := func(token, method, path string, body []byte, contentType string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		r.Header.Set("Accept", pubMedia)
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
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
			Pubspec       map[string]any `json:"pubspec"`
		} `json:"versions"`
	}
	versions := func(token, name, pkg string) (listing, int) {
		t.Helper()
		w := call(token, http.MethodGet, "/pub/"+name+"/api/packages/"+pkg, nil, "")
		var l listing
		if w.Code == 200 && (json.Unmarshal(w.Body.Bytes(), &l) != nil || w.Header().Get("Content-Type") != pubMedia) {
			t.Fatal("listing", w.Body.String())
		}
		return l, w.Code
	}
	names := func(l listing) string {
		out := []string{}
		for _, v := range l.Versions {
			out = append(out, v.Version)
		}
		return strings.Join(out, ",")
	}
	greeters, code := versions(reader, repo, "greeter")
	if code != 200 || greeters.Name != "greeter" || names(greeters) != "1.0.0,1.1.0" || greeters.Latest.Version != "1.1.0" ||
		greeters.Versions[1].Pubspec["dependencies"].(map[string]any)["words"] != "^1.0.0" ||
		greeters.Versions[1].ArchiveURL != hosted+"/packages/greeter/versions/1.1.0.tar.gz" {
		t.Fatal("greeter listing", code, greeters)
	}
	archive := call(reader, http.MethodGet, "/pub/"+repo+"/packages/greeter/versions/1.1.0.tar.gz", nil, "")
	greeter11 := archive.Body.Bytes()
	if archive.Code != 200 || crypt.Digest(greeter11) != greeters.Versions[1].ArchiveSHA256 {
		t.Fatal("archive", archive.Code)
	}
	if w := call("", http.MethodGet, "/pub/"+repo+"/api/packages/greeter", nil, ""); w.Code != 401 {
		t.Fatal("anonymous listing", w.Code)
	}

	// An application resolves and runs the graph with a reader token.
	app := filepath.Join(private, "app")
	write(app, map[string]string{
		"pubspec.yaml": "name: app\npublish_to: none\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  greeter: ^1.0.0\n",
		"bin/app.dart": "import 'package:greeter/greeter.dart';\n\nvoid main() => print(greet('registry'));\n",
	})
	resolved := func() map[string]string {
		t.Helper()
		lock, err := os.ReadFile(filepath.Join(app, "pubspec.lock"))
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		var current string
		for _, line := range strings.Split(string(lock), "\n") {
			if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "    ") && strings.HasSuffix(line, ":") {
				current = strings.TrimSuffix(strings.TrimSpace(line), ":")
			}
			if value, ok := strings.CutPrefix(line, "    version: "); ok {
				out[current] = strings.Trim(value, `"`)
			}
			if value, ok := strings.CutPrefix(line, "      url: "); ok && strings.TrimSuffix(strings.Trim(value, `"`), "/") != hosted {
				t.Fatal("resolved from another server", line)
			}
		}
		return out
	}
	must(reader, app, "pub", "get")
	if got := resolved(); got["greeter"] != "1.1.0" || got["words"] != "1.1.0" {
		t.Fatal("resolved graph", got)
	}
	if out := strings.TrimSpace(must(reader, app, "run", "bin/app.dart")); out != "Hello, registry!!" {
		t.Fatal("run", out)
	}
	// A reader credential revoked through credential administration stops
	// stock dart's next resolution at once.
	revocable, revoke := issuedReader(t, s, owner, "pub-revoked")
	os.Remove(filepath.Join(app, "pubspec.lock"))
	must(revocable, app, "pub", "get")
	revoke()
	os.Remove(filepath.Join(app, "pubspec.lock"))
	if out, err := run(revocable, app, "pub", "get"); err == nil {
		t.Fatal("stock dart resolved with a revoked credential", out)
	}
	// dart drops a hosted token that was refused; register it again.
	must(owner, private, "pub", "token", "add", hosted, "--env-var", "CRATECTL_PUB_TOKEN")

	// Publication failures.
	upload := func(token, name string, data []byte) *httptest.ResponseRecorder {
		t.Helper()
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		part, err := form.CreateFormFile("file", "package.tar.gz")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = part.Write(data)
		if form.Close() != nil {
			t.Fatal("form")
		}
		return call(token, http.MethodPost, "/pub/"+name+"/api/packages/versions/upload", body.Bytes(), form.FormDataContentType())
	}
	tarball := func(spec string, extra ...*tar.Header) []byte {
		t.Helper()
		var out bytes.Buffer
		z := gzip.NewWriter(&out)
		w := tar.NewWriter(z)
		for _, header := range append([]*tar.Header{{Name: "pubspec.yaml", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(spec))}}, extra...) {
			if err := w.WriteHeader(header); err != nil {
				t.Fatal(err)
			}
			if header.Name == "pubspec.yaml" {
				_, _ = w.Write([]byte(spec))
			} else if header.Typeflag == tar.TypeReg {
				_, _ = w.Write(bytes.Repeat([]byte("x"), int(header.Size)))
			}
		}
		if w.Close() != nil || z.Close() != nil {
			t.Fatal("tarball")
		}
		return out.Bytes()
	}
	if w := call(reader, http.MethodGet, "/pub/"+repo+"/api/packages/versions/new", nil, ""); w.Code != 403 || !strings.Contains(w.Body.String(), `"message"`) {
		t.Fatal("reader asked to publish", w.Code, w.Body.String())
	}
	if w := upload(reader, repo, tarball("name: words\nversion: 2.0.0\n")); w.Code != 403 {
		t.Fatal("reader upload", w.Code)
	}
	if w := upload(owner, repo, tarball("name: greeter\nversion: 1.1.0\n")); w.Code != 409 {
		t.Fatal("changed bytes for a published version", w.Code, w.Body.String())
	}
	for label, data := range map[string][]byte{
		"link":       tarball("name: unsafe\nversion: 1.0.0\n", &tar.Header{Name: "lib/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}),
		"escape":     tarball("name: unsafe\nversion: 1.0.0\n", &tar.Header{Name: "../outside.dart", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1}),
		"bad name":   tarball("name: Unsafe\nversion: 1.0.0\n"),
		"alias":      tarball("name: unsafe\nversion: 1.0.0\nx: &a [1]\ny: *a\n"),
		"publish_to": tarball("name: unsafe\nversion: 1.0.0\npublish_to: https://elsewhere.example.test/\n"),
	} {
		if w := upload(owner, repo, data); w.Code != 422 {
			t.Fatal(label, "accepted", w.Code, w.Body.String())
		}
	}
	if got, _ := versions(reader, repo, "unsafe"); len(got.Versions) != 0 {
		t.Fatal("unsafe package listed", got)
	}

	// Policy: denial, delete, restore and review.
	decide := func(name, path, digest, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, name, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	greeterPath := pubpkg.ArchivePath("greeter", "1.1.0")
	decide(repo, greeterPath, crypt.Digest(greeter11), "denied")
	if got, _ := versions(reader, repo, "greeter"); names(got) != "1.0.0" || got.Latest.Version != "1.0.0" {
		t.Fatal("denied version listed", got)
	}
	if w := call(reader, http.MethodGet, "/pub/"+repo+"/"+greeterPath, nil, ""); w.Code != 403 {
		t.Fatal("denied archive", w.Code)
	}
	must(reader, app, "pub", "upgrade")
	if got := resolved(); got["greeter"] != "1.0.0" {
		t.Fatal("upgrade while the newest version is denied", got)
	}
	if out := strings.TrimSpace(must(reader, app, "run", "bin/app.dart")); out != "Hello, registry!" {
		t.Fatal("run after denial", out)
	}
	decide(repo, greeterPath, crypt.Digest(greeter11), "allowed")
	api := lifecycleHTTP(t, s, owner)
	lifecycle := func(action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, admin, repo, greeterPath)
		if err != nil {
			t.Fatal(err)
		}
		if w := api("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: greeterPath, Digest: crypt.Digest(greeter11),
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned pub lifecycle proof"}, "pub-"+action); w.Code != 200 {
			t.Fatalf("%s: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	lifecycle("delete")
	if got, _ := versions(reader, repo, "greeter"); names(got) != "1.0.0" {
		t.Fatal("deleted version listed", got)
	}
	if w := upload(owner, repo, greeter11); w.Code == 204 {
		t.Fatal("deleted version republished")
	}
	lifecycle("restore")
	must(reader, app, "pub", "upgrade")
	if got := resolved(); got["greeter"] != "1.1.0" {
		t.Fatal("upgrade after restore", got)
	}
	// The review repository takes its own archive: greeter11 names the first
	// repository in publish_to, which another repository refuses.
	if w := upload(owner, reviewRepo, greeter11); w.Code != 422 {
		t.Fatal("archive published to another repository's publish_to", w.Code, w.Body.String())
	}
	reviewed := tarball("name: greeter\nversion: 1.1.0\npublish_to: " + server.URL + "/pub/" + reviewRepo + "\n")
	if w := upload(owner, reviewRepo, reviewed); w.Code != 204 || !strings.HasSuffix(w.Header().Get("Location"), "/finalize/greeter/1.1.0") {
		t.Fatal("publish under review", w.Code, w.Body.String())
	}
	if _, code := versions(reader, reviewRepo, "greeter"); code != 404 {
		t.Fatal("unreviewed version listed", code)
	}
	decide(reviewRepo, greeterPath, crypt.Digest(reviewed), "allowed")
	if got, _ := versions(reader, reviewRepo, "greeter"); names(got) != "1.1.0" {
		t.Fatal("approved version", got)
	}

	// Retention keeps each package's newest version (ADR 0155): older
	// versions are retired from the listing and from stock dart's
	// resolution, until restored.
	const retainedRepo = "dart-retained"
	mavenRepositories(t, s, admin, store.Repository{Name: retainedRepo, Format: store.PubFormat, Mode: "hosted", Access: "tenant"})
	for _, version := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		if w := upload(owner, retainedRepo, tarball("name: keeper\nversion: "+version+"\nenvironment:\n  sdk: ^3.0.0\npublish_to: "+server.URL+"/pub/"+retainedRepo+"\n")); w.Code != 204 {
			t.Fatal("publish keeper", version, w.Code, w.Body.String())
		}
	}
	items, progress := retainNewest(t, s, database.OwnerDSN, owner, admin, retainedRepo, 1)
	if progress["retired"] != int64(2) || items[pubpkg.ArchivePath("keeper", "2.0.0")].Status != "newest" {
		t.Fatal("package retention", progress, items)
	}
	if got, _ := versions(reader, retainedRepo, "keeper"); names(got) != "2.0.0" {
		t.Fatal("listing after retention", got)
	}
	original := hosted
	hosted = server.URL + "/pub/" + retainedRepo
	must(owner, private, "pub", "token", "add", hosted, "--env-var", "CRATECTL_PUB_TOKEN")
	keeperApps := 0
	keeperApp := func(constraint string) string {
		keeperApps++
		dir := filepath.Join(private, "keeper-"+strconv.Itoa(keeperApps))
		write(dir, map[string]string{"pubspec.yaml": "name: app\npublish_to: none\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  keeper: " + constraint + "\n"})
		return dir
	}
	must(reader, keeperApp("^2.0.0"), "pub", "get")
	if out, err := run(reader, keeperApp("'>=1.1.0 <2.0.0'"), "pub", "get"); err == nil || !strings.Contains(out, "version solving failed") {
		t.Fatal("stock dart resolved a retired version", out)
	}
	restoreRetired(t, s, owner, retainedRepo, items[pubpkg.ArchivePath("keeper", "1.1.0")])
	must(reader, keeperApp("'>=1.1.0 <2.0.0'"), "pub", "get")
	hosted = original

	// Another tenant's equal package name is its own package.
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "pub-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	otherIdentity, err := s.DB.Authenticate(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, otherIdentity, store.Repository{Name: repo, Format: store.PubFormat, Mode: "hosted", Access: "tenant"})
	if _, code := versions(other, repo, "greeter"); code != 404 {
		t.Fatal("another tenant saw this tenant's package", code)
	}
}
