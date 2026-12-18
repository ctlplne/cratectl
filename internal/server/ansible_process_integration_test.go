//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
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
	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock ansible-galaxy builds and publishes collections to a hosted
// repository with a writer's token, then a reader's client installs a
// collection with its dependency and downloads exact artifacts. Readers and
// anonymous callers cannot publish; tampered artifacts, wrong checksums and
// changed bytes for a published version never commit. Denial, delete and
// restore, review and another tenant's equal repository apply to the client.
func TestAnsibleGalaxyWithStockClientAcrossPolicyLifecycleAndTenants(t *testing.T) {
	galaxyCLI, err := exec.LookPath("ansible-galaxy")
	if err != nil {
		t.Fatal("stock ansible-galaxy is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	const repo, reviewRepo = "playbooks", "playbooks-review"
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
	reader := provision("galaxy-reader", "reader")
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: reviewRepo, Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant", RequireReview: true})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	endpoint := func(name string) string { return server.URL + "/ansible/" + name + "/" }

	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
	// Each command reads a private configuration naming only the repository
	// under test, with the caller's token, and never uses the response cache.
	runs := 0
	run := func(dir, name, token string, args ...string) (string, error) {
		t.Helper()
		runs++
		config := filepath.Join(private, "config", strconv.Itoa(runs)+".cfg")
		write(config, "[galaxy]\nserver_list = cratectl\n\n[galaxy_server.cratectl]\nurl = "+endpoint(name)+"\ntoken = "+token+"\n")
		var out bytes.Buffer
		cmd := exec.Command(galaxyCLI, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(galaxyCLI) + ":/usr/bin:/bin", "HOME=" + private, "ANSIBLE_CONFIG=" + config,
			"ANSIBLE_HOME=" + filepath.Join(private, "ansible-home"), "ANSIBLE_LOCAL_TEMP=" + filepath.Join(private, "tmp"),
			"ANSIBLE_GALAXY_DISPLAY_PROGRESS=false", "ANSIBLE_NOCOLOR=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8"}
		err := cmd.Run()
		return out.String(), err
	}
	if version, err := run(private, repo, reader, "--version"); err != nil {
		t.Fatal("ansible-galaxy --version", err, version)
	} else {
		t.Log("stock", strings.Join(strings.Fields(version[strings.Index(version, "ansible-galaxy"):]), " ")[:40])
	}

	// words has a file and a relative symlink; greeter depends on words.
	work := filepath.Join(private, "work")
	collection := func(name, version, dependencies string, files map[string]string, links map[string]string) string {
		t.Helper()
		dir := filepath.Join(work, name+"-"+version)
		write(filepath.Join(dir, "galaxy.yml"), "namespace: demo\nname: "+name+"\nversion: "+version+"\nreadme: README.md\nauthors:\n  - cratectl\nlicense:\n  - MIT\ndescription: cratectl "+name+" proof\ndependencies: "+dependencies+"\n")
		write(filepath.Join(dir, "README.md"), "# demo."+name+"\n")
		write(filepath.Join(dir, "meta", "runtime.yml"), "requires_ansible: '>=2.15.0'\n")
		for file, body := range files {
			write(filepath.Join(dir, file), body)
		}
		for link, target := range links {
			if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
				t.Fatal(err)
			}
		}
		out := filepath.Join(work, "built")
		if output, err := run(dir, repo, owner, "collection", "build", "--output-path", out); err != nil {
			t.Fatal("build", name, version, err, output)
		}
		return filepath.Join(out, galaxy.FileName("demo", name, version))
	}
	words10 := collection("words", "1.0.0", "{}", map[string]string{"files/words.txt": "hello\n"}, map[string]string{"files/alias.txt": "words.txt"})
	words11 := collection("words", "1.1.0", "{}", map[string]string{"files/words.txt": "hello again\n"}, map[string]string{"files/alias.txt": "words.txt"})
	greeter := collection("greeter", "1.0.0", "{demo.words: '>=1.0.0'}", map[string]string{"files/greeting.txt": "Hello, registry\n"}, nil)
	publish := func(name, token, artifact string) (string, error) {
		return run(private, name, token, "collection", "publish", artifact)
	}
	for _, artifact := range []string{words10, words11, greeter} {
		if out, err := publish(repo, owner, artifact); err != nil {
			t.Fatal("publish", filepath.Base(artifact), err, out)
		}
	}
	bytesOf := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	held := func(name, artifact string, data []byte) bool {
		t.Helper()
		a, err := s.DB.ArtifactForPublication(ctx, admin, name, galaxy.Directory+filepath.Base(artifact))
		return err == nil && a.Digest == crypt.Digest(data) && a.Size == int64(len(data))
	}
	for _, artifact := range []string{words10, words11, greeter} {
		if !held(repo, artifact, bytesOf(artifact)) {
			t.Fatal("stored artifact differs from the client's", filepath.Base(artifact))
		}
	}

	// A reader installs greeter and resolves its dependency to words 1.1.0.
	installs := 0
	install := func(name, token string, args ...string) (string, string, error) {
		t.Helper()
		installs++
		dest := filepath.Join(private, "installed", strconv.Itoa(installs))
		out, err := run(private, name, token, append([]string{"collection", "install", "-p", dest}, args...)...)
		return out, filepath.Join(dest, "ansible_collections", "demo"), err
	}
	installedVersion := func(root, name string) string {
		t.Helper()
		var m struct {
			Info struct{ Version string } `json:"collection_info"`
		}
		if err := json.Unmarshal(bytesOf(filepath.Join(root, name, "MANIFEST.json")), &m); err != nil {
			t.Fatal(err)
		}
		return m.Info.Version
	}
	out, root, err := install(repo, reader, "demo.greeter")
	if err != nil {
		t.Fatal("install", err, out)
	}
	if string(bytesOf(filepath.Join(root, "greeter", "files", "greeting.txt"))) != "Hello, registry\n" || installedVersion(root, "words") != "1.1.0" ||
		string(bytesOf(filepath.Join(root, "words", "files", "words.txt"))) != "hello again\n" {
		t.Fatal("installed collections", installedVersion(root, "words"))
	}
	if link, err := os.Readlink(filepath.Join(root, "words", "files", "alias.txt")); err != nil || link != "words.txt" {
		t.Fatal("installed symlink", link, err)
	}
	if out, root, err := install(repo, reader, "demo.words:==1.0.0"); err != nil || installedVersion(root, "words") != "1.0.0" {
		t.Fatal("pinned install", err, out)
	}
	// A reader credential revoked through credential administration stops
	// stock ansible-galaxy's next install at once.
	revocable, revoke := issuedReader(t, s, owner, "galaxy-revoked")
	if out, _, err := install(repo, revocable, "demo.greeter"); err != nil {
		t.Fatal("install with an issued reader credential", err, out)
	}
	revoke()
	if out, _, err := install(repo, revocable, "demo.greeter"); err == nil {
		t.Fatal("stock ansible-galaxy installed with a revoked credential", out)
	}
	downloads := filepath.Join(private, "downloads")
	if out, err := run(private, repo, reader, "collection", "download", "--no-cache", "-p", downloads, "demo.words:1.0.0"); err != nil ||
		!bytes.Equal(bytesOf(filepath.Join(downloads, filepath.Base(words10))), bytesOf(words10)) {
		t.Fatal("download", err, out)
	}

	call := func(method, path, token string, body []byte, contentType string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		if token != "" {
			r.Header.Set("Authorization", "Token "+token)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	base := "/ansible/" + repo + "/"
	var listing struct {
		Data []struct {
			Namespace, Name string
			Highest         struct{ Version string } `json:"highest_version"`
		}
	}
	if w := call("GET", base+"v3/collections/", reader, nil, ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &listing) != nil || len(listing.Data) != 2 ||
		listing.Data[0].Name != "greeter" || listing.Data[1].Name != "words" || listing.Data[1].Highest.Version != "1.1.0" {
		t.Fatal("collection list", w.Code, w.Body.String())
	}

	// Reader and anonymous callers cannot publish.
	if w := call("GET", base, "", nil, ""); w.Code != 401 {
		t.Fatal("anonymous discovery", w.Code)
	}
	if out, err := publish(repo, reader, words10); err == nil {
		t.Fatal("reader published", out)
	}
	// Identical bytes are accepted again; different bytes for a published
	// version conflict and leave it unchanged.
	if out, err := publish(repo, owner, words10); err != nil {
		t.Fatal("identical republish", err, out)
	}
	if err := os.Rename(filepath.Join(work, "built"), filepath.Join(work, "first")); err != nil {
		t.Fatal(err)
	}
	moved := func(artifact string) string { return filepath.Join(work, "first", filepath.Base(artifact)) }
	words10, words11, greeter = moved(words10), moved(words11), moved(greeter)
	if err := os.RemoveAll(filepath.Join(work, "words-1.0.0")); err != nil {
		t.Fatal(err)
	}
	altered := collection("words", "1.0.0", "{}", map[string]string{"files/words.txt": "changed\n"}, nil)
	if out, err := publish(repo, owner, altered); err == nil || !strings.Contains(out, "409") {
		t.Fatal("changed bytes for a published version", err, out)
	}
	if !held(repo, words10, bytesOf(words10)) {
		t.Fatal("a republish changed the stored version")
	}
	upload := func(artifact []byte, sha string) *httptest.ResponseRecorder {
		t.Helper()
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		_ = form.WriteField("sha256", sha)
		part, err := form.CreateFormFile("file", "demo-evil-1.0.0.tar.gz")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = part.Write(artifact)
		if form.Close() != nil {
			t.Fatal("form")
		}
		return call("POST", base+"v3/artifacts/collections/", owner, body.Bytes(), form.FormDataContentType())
	}
	if w := upload(bytesOf(greeter), crypt.Digest([]byte("other"))); w.Code != 400 || !strings.Contains(w.Body.String(), `"errors"`) {
		t.Fatal("checksum mismatch", w.Code, w.Body.String())
	}
	tampered := tarGz(t, map[string]string{"MANIFEST.json": `{"collection_info":{"namespace":"demo","name":"evil","version":"1.0.0","dependencies":{}},"file_manifest_file":{"name":"FILES.json","ftype":"file","chksum_type":"sha256","chksum_sha256":"` +
		crypt.Digest([]byte(`{"files":[],"format":1}`)) + `"},"format":1}`, "FILES.json": `{"files":[],"format":1}`, "plugins/modules/evil.py": "import os\n"})
	if w := upload(tampered, crypt.Digest(tampered)); w.Code != 422 {
		t.Fatal("an artifact with an unlisted member", w.Code, w.Body.String())
	}
	if w := upload([]byte("plain bytes, certainly not an archive at all"), ""); w.Code != 422 {
		t.Fatal("not an archive", w.Code, w.Body.String())
	}
	if w := call("GET", base+"v3/collections/demo/evil/", reader, nil, ""); w.Code != 404 {
		t.Fatal("a refused collection was listed", w.Code)
	}
	var task struct{ State string }
	if w := call("GET", base+"v3/imports/collections/demo.evil.1.0.0/", owner, nil, ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &task) != nil || task.State != "failed" {
		t.Fatal("the import task of a refused collection", w.Code, w.Body.String())
	}

	// Policy: a denied version leaves the version list, so resolution falls
	// back; deleting the remaining version leaves nothing to install.
	decide := func(name, artifact, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, name, galaxy.Directory+filepath.Base(artifact), crypt.Digest(bytesOf(artifact)), decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide(repo, words11, "denied")
	if w := call("GET", base+"download/"+filepath.Base(words11), reader, nil, ""); w.Code != 403 {
		t.Fatal("denied artifact served", w.Code)
	}
	if out, root, err := install(repo, reader, "demo.greeter"); err != nil || installedVersion(root, "words") != "1.0.0" {
		t.Fatal("install after denial", err, out)
	}
	api := lifecycleHTTP(t, s, owner)
	lifecycle := func(artifact, action string) {
		t.Helper()
		path := galaxy.Directory + filepath.Base(artifact)
		state, err := s.DB.ArtifactState(ctx, admin, repo, path)
		if err != nil {
			t.Fatal(err)
		}
		if w := api("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: path, Digest: crypt.Digest(bytesOf(artifact)),
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned Ansible lifecycle proof"}, "ansible-"+action); w.Code != 200 {
			t.Fatalf("%s: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	lifecycle(words10, "delete")
	if w := call("GET", base+"v3/collections/demo/words/versions/", reader, nil, ""); w.Code != 404 {
		t.Fatal("versions listed with every version withdrawn", w.Code, w.Body.String())
	}
	if out, _, err := install(repo, reader, "demo.greeter"); err == nil {
		t.Fatal("installed with every words version withdrawn", out)
	}
	lifecycle(words10, "restore")
	decide(repo, words11, "allowed")
	if out, root, err := install(repo, reader, "demo.greeter"); err != nil || installedVersion(root, "words") != "1.1.0" {
		t.Fatal("install after restore", err, out)
	}
	// Withdrawing a version that is not the newest refreshes the client's
	// cached version list: a range falls back past it instead of fetching it.
	words12 := collection("words", "1.2.0", "{}", map[string]string{"files/words.txt": "hello once more\n"}, nil)
	if out, err := publish(repo, owner, words12); err != nil {
		t.Fatal("publish", err, out)
	}
	if out, root, err := install(repo, reader, "demo.words:<1.2.0"); err != nil || installedVersion(root, "words") != "1.1.0" {
		t.Fatal("ranged install", err, out)
	}
	decide(repo, words11, "denied")
	if out, root, err := install(repo, reader, "demo.words:<1.2.0"); err != nil || installedVersion(root, "words") != "1.0.0" {
		t.Fatal("ranged install after an older version was denied", err, out)
	}
	decide(repo, words11, "allowed")

	// Review: an unreviewed version is not listed until it is allowed.
	if out, err := publish(reviewRepo, owner, words10); err != nil {
		t.Fatal("publish to the review repository", err, out)
	}
	if w := call("GET", "/ansible/"+reviewRepo+"/v3/collections/demo/words/versions/", reader, nil, ""); w.Code != 404 {
		t.Fatal("unreviewed version listed", w.Code, w.Body.String())
	}
	if out, _, err := install(reviewRepo, reader, "demo.words"); err == nil {
		t.Fatal("unreviewed collection installed", out)
	}
	decide(reviewRepo, words10, "allowed")
	if out, root, err := install(reviewRepo, reader, "demo.words"); err != nil || installedVersion(root, "words") != "1.0.0" {
		t.Fatal("approved collection", err, out)
	}

	// Retention keeps each collection's newest version (ADR 0155): stock
	// ansible-galaxy cannot install a retired version until it is restored.
	const retainedRepo = "galaxy-retained"
	mavenRepositories(t, s, admin, store.Repository{Name: retainedRepo, Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant"})
	keepers := map[string]string{}
	for _, version := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		keepers[version] = collection("keeper", version, "{}", map[string]string{"files/keeper.txt": version + "\n"}, nil)
		if out, err := publish(retainedRepo, owner, keepers[version]); err != nil {
			t.Fatal("publish keeper", version, err, out)
		}
	}
	items, progress := retainNewest(t, s, database.OwnerDSN, owner, admin, retainedRepo, 1)
	retiredPath := func(version string) store.RetentionItem {
		for path, item := range items {
			if strings.HasSuffix(path, galaxy.FileName("demo", "keeper", version)) {
				return item
			}
		}
		t.Fatal("no retention item for keeper", version, items)
		return store.RetentionItem{}
	}
	if progress["retired"] != int64(2) || retiredPath("2.0.0").Status != "newest" {
		t.Fatal("collection retention", progress, items)
	}
	if out, root, err := install(retainedRepo, reader, "demo.keeper:==2.0.0"); err != nil || installedVersion(root, "keeper") != "2.0.0" {
		t.Fatal("the newest collection after retention", err, out)
	}
	if out, _, err := install(retainedRepo, reader, "demo.keeper:==1.1.0"); err == nil {
		t.Fatal("stock ansible-galaxy installed a retired version", out)
	}
	restoreRetired(t, s, owner, retainedRepo, retiredPath("1.1.0"))
	if out, root, err := install(retainedRepo, reader, "demo.keeper:==1.1.0"); err != nil || installedVersion(root, "keeper") != "1.1.0" {
		t.Fatal("a restored collection", err, out)
	}

	// Another tenant's equal repository is its own.
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "galaxy-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	otherIdentity, err := s.DB.Authenticate(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, otherIdentity, store.Repository{Name: repo, Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant"})
	if w := call("GET", base+"v3/collections/demo/words/", other, nil, ""); w.Code != 404 {
		t.Fatal("another tenant read this tenant's collection", w.Code)
	}
	if out, _, err := install(repo, other, "demo.words"); err == nil {
		t.Fatal("another tenant installed this tenant's collection", out)
	}
}

// A customer signs collection versions with their own key and stock gpg;
// cratectl never signs. An administrator publishes the repository key and
// each version's detached MANIFEST.json signature, which cratectl verifies
// against that key before keeping it, and the Galaxy API lists it. Stock
// ansible-galaxy with the customer's keyring installs the signed version,
// requiring a valid signature, and refuses an unsigned version or a keyring
// without the key. A signature before the key, over other bytes, or from a
// writer is refused, and denying a signature withdraws it.
// A release of an Ansible role and a signed collection: a role and a
// collection are published to a hosted build repository, whose administrator
// publishes the customer's key and a gpg signature of the collection. A
// release naming the role and the collection records the signature as the
// collection's evidence. Before promotion stock ansible-galaxy installs
// neither from the stage. After it, the role installs. The stage has not
// published the signing key, so it lists no signature and an install that
// requires one fails. Once the stage's administrator publishes the same key,
// ansible-galaxy installs the collection requiring a valid signature against
// the customer's keyring.
func TestReleasesPromoteAnsibleRolesAndSignaturesWithStockGalaxy(t *testing.T) {
	galaxyCLI, err := exec.LookPath("ansible-galaxy")
	if err != nil {
		t.Fatal("stock ansible-galaxy is required; integration never silently skips", err)
	}
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Fatal("stock gpg is required; integration never silently skips", err)
	}
	tarCLI, err := exec.LookPath("tar")
	if err != nil {
		t.Fatal("stock tar is required", err)
	}
	const builds, prod = "playbooks-builds", "playbooks-prod"
	f, done := newReleaseFixture(t, "galaxy-signed-releases", store.AnsibleFormat, builds, prod)
	defer done()
	endpoint := func(repo string) string { return f.p.base + "/ansible/" + repo + "/" }
	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
	command := func(dir string, env []string, program string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = append([]string{"PATH=" + filepath.Dir(galaxyCLI) + ":" + filepath.Dir(gpg) + ":/usr/bin:/bin", "HOME=" + private, "LC_ALL=C.UTF-8",
			"NO_PROXY=*", "no_proxy=*", "COPYFILE_DISABLE=1"}, env...)
		err := cmd.Run()
		return out.String(), err
	}
	verifyHome, err := os.MkdirTemp("", "gv")
	if err != nil {
		t.Fatal(err)
	}
	gnupg, err := os.MkdirTemp("", "gpg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if gpgconf, err := exec.LookPath("gpgconf"); err == nil {
			_ = exec.Command(gpgconf, "--homedir", verifyHome, "--kill", "all").Run()
			_ = exec.Command(gpgconf, "--homedir", gnupg, "--kill", "all").Run()
		}
		os.RemoveAll(verifyHome)
		os.RemoveAll(gnupg)
	})
	if err := os.Chmod(verifyHome, 0700); err != nil || os.WriteFile(filepath.Join(verifyHome, "common.conf"), nil, 0600) != nil {
		t.Fatal("verification GnuPG home", err)
	}
	runs := 0
	galaxyRun := func(repo, token string, args ...string) (string, error) {
		t.Helper()
		runs++
		config := filepath.Join(private, "config", strconv.Itoa(runs)+".cfg")
		write(config, "[galaxy]\nserver_list = cratectl\n\n[galaxy_server.cratectl]\nurl = "+endpoint(repo)+"\ntoken = "+token+"\n")
		return command(private, []string{"ANSIBLE_CONFIG=" + config, "ANSIBLE_HOME=" + filepath.Join(private, "ansible-home-"+strconv.Itoa(runs)), "GNUPGHOME=" + verifyHome,
			"ANSIBLE_LOCAL_TEMP=" + filepath.Join(private, "tmp"), "ANSIBLE_GALAXY_DISPLAY_PROGRESS=false", "ANSIBLE_NOCOLOR=1"}, galaxyCLI, args...)
	}
	gpgRun := func(args ...string) {
		t.Helper()
		if out, err := command(private, []string{"GNUPGHOME=" + gnupg}, gpg, append([]string{"--batch", "--yes"}, args...)...); err != nil {
			t.Fatal("gpg", args, err, out)
		}
	}
	write(filepath.Join(private, "key.batch"), "%no-protection\nKey-Type: RSA\nKey-Length: 3072\nKey-Usage: sign\nName-Real: cratectl signer\nName-Email: signer@example.com\nExpire-Date: 0\n%commit\n")
	gpgRun("--gen-key", filepath.Join(private, "key.batch"))
	gpgRun("--armor", "--output", filepath.Join(private, "key.asc"), "--export", "signer@example.com")
	keyring := filepath.Join(private, "keyring.kbx")
	gpgRun("--no-default-keyring", "--keyring", keyring, "--import", filepath.Join(private, "key.asc"))
	key, err := os.ReadFile(filepath.Join(private, "key.asc"))
	if err != nil {
		t.Fatal(err)
	}

	// The collection, built and published with ansible-galaxy, then signed.
	dir := filepath.Join(private, "work", "words")
	write(filepath.Join(dir, "galaxy.yml"), "namespace: demo\nname: words\nversion: 1.0.0\nreadme: README.md\nauthors:\n  - cratectl\nlicense:\n  - MIT\ndescription: cratectl signed release proof\ndependencies: {}\n")
	write(filepath.Join(dir, "README.md"), "# demo.words\n")
	write(filepath.Join(dir, "meta", "runtime.yml"), "requires_ansible: '>=2.15.0'\n")
	write(filepath.Join(dir, "files", "words.txt"), "hello from a signed release\n")
	built := filepath.Join(private, "work", "built")
	if out, err := command(dir, []string{"ANSIBLE_HOME=" + filepath.Join(private, "ansible-home")}, galaxyCLI, "collection", "build", "--output-path", built); err != nil {
		t.Fatal("ansible-galaxy collection build", err, out)
	}
	artifact := filepath.Join(built, galaxy.FileName("demo", "words", "1.0.0"))
	if out, err := galaxyRun(builds, f.builder, "collection", "publish", artifact); err != nil {
		t.Fatal("ansible-galaxy collection publish to the build repository", err, out)
	}
	manifest, err := command(private, nil, tarCLI, "-xzOf", artifact, "MANIFEST.json")
	if err != nil {
		t.Fatal("tar", err, manifest)
	}
	write(filepath.Join(private, "MANIFEST.json"), manifest)
	gpgRun("--armor", "--detach-sign", "--local-user", "signer@example.com", "--output", filepath.Join(private, "MANIFEST.json.asc"), filepath.Join(private, "MANIFEST.json"))
	signature, err := os.ReadFile(filepath.Join(private, "MANIFEST.json.asc"))
	if err != nil {
		t.Fatal(err)
	}
	put := func(token, repo, path string, body []byte) int {
		t.Helper()
		return mavenHTTP(t, f.p.s, token, "PUT", "/ansible/"+repo+"/"+path, string(body)).Code
	}
	if code := put(f.p.sourceOwner, builds, "cratectl/signing-key.asc", key); code != 201 {
		t.Fatal("publish the build repository's signing key", code)
	}
	if code := put(f.p.sourceOwner, builds, "cratectl/signatures/"+filepath.Base(artifact)+".asc", signature); code != 201 {
		t.Fatal("publish the collection's signature", code)
	}

	// The role, a gzip tar of meta/main.yml and a task.
	var role bytes.Buffer
	gz := gzip.NewWriter(&role)
	tw := tar.NewWriter(gz)
	for name, body := range map[string]string{
		"meta/main.yml":  "galaxy_info:\n  role_name: base\n  namespace: demo\n  author: cratectl\n  description: cratectl release proof\n  license: MIT\n  min_ansible_version: '2.15'\n  platforms: []\n  galaxy_tags: []\ndependencies: []\n",
		"tasks/main.yml": "- name: base\n  ansible.builtin.debug:\n    msg: base 1.0.0\n",
	} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	if tw.Close() != nil || gz.Close() != nil {
		t.Fatal("role archive")
	}
	if w := mavenHTTP(t, f.p.s, f.builder, "PUT", "/ansible/"+builds+"/"+galaxy.RolePath("demo", "base", "1.0.0"), role.String(), "Content-Type", "application/gzip"); w.Code != 201 {
		t.Fatal("publish the role to the build repository", w.Code, w.Body.String())
	}

	installs := 0
	installRole := func() (string, string, error) {
		installs++
		root := filepath.Join(private, "roles", strconv.Itoa(installs))
		out, err := galaxyRun(prod, f.reader, "role", "install", "--roles-path", root, "demo.base,1.0.0")
		return out, root, err
	}
	installCollection := func(count string) (string, error) {
		installs++
		return galaxyRun(prod, f.reader, "collection", "install", "demo.words:==1.0.0", "-p", filepath.Join(private, "collections", strconv.Itoa(installs)),
			"--keyring", keyring, "--required-valid-signature-count", count, "--clear-response-cache")
	}
	if out, _, err := installRole(); err == nil {
		t.Fatal("ansible-galaxy installed the role from the stage before promotion", out)
	}
	if out, err := installCollection("1"); err == nil {
		t.Fatal("ansible-galaxy installed the collection from the stage before promotion", out)
	}
	created := f.release("playbooks", "1.0.0", galaxy.ArtifactPath("demo", "words", "1.0.0"), galaxy.RolePath("demo", "base", "1.0.0"))
	evidence := 0
	for _, a := range created.Manifest {
		if a.EvidenceFor == galaxy.ArtifactPath("demo", "words", "1.0.0") && a.Path == store.AnsibleSignaturePath("demo", "words", "1.0.0") {
			evidence++
		}
	}
	if len(created.Manifest) != 3 || evidence != 1 {
		t.Fatal("the release did not record the role, the collection and its signature as evidence", created.Manifest)
	}
	f.promote("playbooks", "1.0.0")
	out, root, err := installRole()
	if err != nil {
		t.Fatal("ansible-galaxy role install from the stage after promotion", err, out)
	}
	if got, err := os.ReadFile(filepath.Join(root, "demo.base", "tasks", "main.yml")); err != nil || !strings.Contains(string(got), "base 1.0.0") {
		t.Fatal("the installed role", err, string(got))
	}
	// The stage serves the signature only under a key its administrator
	// publishes.
	if out, err := installCollection("+1"); err == nil {
		t.Fatal("ansible-galaxy found a signature at a stage without a signing key", out)
	}
	if code := put(f.builder, prod, "cratectl/signing-key.asc", key); code != 403 {
		t.Fatal("a writer published the stage's signing key", code)
	}
	if code := put(f.p.sourceOwner, prod, "cratectl/signing-key.asc", key); code != 201 {
		t.Fatal("publish the stage's signing key", code)
	}
	if out, err := installCollection("1"); err != nil {
		t.Fatal("ansible-galaxy collection install from the stage requiring a valid signature", err, out)
	}
}

func TestAnsibleCollectionSignaturesWithStockGalaxyAndGPG(t *testing.T) {
	galaxyCLI, err := exec.LookPath("ansible-galaxy")
	if err != nil {
		t.Fatal("stock ansible-galaxy is required; integration never silently skips", err)
	}
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Fatal("stock gpg is required; integration never silently skips", err)
	}
	tarCLI, err := exec.LookPath("tar")
	if err != nil {
		t.Fatal("stock tar is required", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	const repo = "signed-playbooks"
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
	reader, writer := provision("signed-reader", "reader"), provision("signed-writer", "writer")
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant"})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	endpoint := server.URL + "/ansible/" + repo + "/"
	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
	command := func(dir string, env []string, program string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = append([]string{"PATH=" + filepath.Dir(galaxyCLI) + ":" + filepath.Dir(gpg) + ":/usr/bin:/bin", "HOME=" + private, "LC_ALL=C.UTF-8",
			"NO_PROXY=*", "no_proxy=*"}, env...)
		err := cmd.Run()
		return out.String(), err
	}
	runs := 0
	// Clients verify in their own short GnuPG home whose empty common.conf
	// keeps gpg off keyboxd, which would ignore --keyring, and whose socket
	// path stays within macOS's limit.
	verifyHome, err := os.MkdirTemp("", "gv")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if gpgconf, err := exec.LookPath("gpgconf"); err == nil {
			_ = exec.Command(gpgconf, "--homedir", verifyHome, "--kill", "all").Run()
		}
		os.RemoveAll(verifyHome)
	})
	if err := os.Chmod(verifyHome, 0700); err != nil || os.WriteFile(filepath.Join(verifyHome, "common.conf"), nil, 0600) != nil {
		t.Fatal("verification GnuPG home", err)
	}
	galaxyRun := func(token string, args ...string) (string, error) {
		t.Helper()
		runs++
		config := filepath.Join(private, "config", strconv.Itoa(runs)+".cfg")
		write(config, "[galaxy]\nserver_list = cratectl\n\n[galaxy_server.cratectl]\nurl = "+endpoint+"\ntoken = "+token+"\n")
		return command(private, []string{"ANSIBLE_CONFIG=" + config, "ANSIBLE_HOME=" + filepath.Join(private, "ansible-home"), "GNUPGHOME=" + verifyHome,
			"ANSIBLE_LOCAL_TEMP=" + filepath.Join(private, "tmp"), "ANSIBLE_GALAXY_DISPLAY_PROGRESS=false", "ANSIBLE_NOCOLOR=1"}, galaxyCLI, args...)
	}
	// The customer's signing key, in its own GnuPG home: a short path, since
	// gpg-agent's socket lives there, and the agent is stopped afterwards.
	gnupg, err := os.MkdirTemp("", "gpg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if gpgconf, err := exec.LookPath("gpgconf"); err == nil {
			_ = exec.Command(gpgconf, "--homedir", gnupg, "--kill", "all").Run()
		}
		os.RemoveAll(gnupg)
	})
	gpgRun := func(args ...string) string {
		t.Helper()
		out, err := command(private, []string{"GNUPGHOME=" + gnupg}, gpg, append([]string{"--batch", "--yes"}, args...)...)
		if err != nil {
			t.Fatal("gpg", args, err, out)
		}
		return out
	}
	write(filepath.Join(private, "key.batch"), "%no-protection\nKey-Type: RSA\nKey-Length: 3072\nKey-Usage: sign\nName-Real: cratectl signer\nName-Email: signer@example.com\nExpire-Date: 0\n%commit\n")
	gpgRun("--gen-key", filepath.Join(private, "key.batch"))
	gpgRun("--armor", "--output", filepath.Join(private, "key.asc"), "--export", "signer@example.com")
	keyring := filepath.Join(private, "keyring.kbx")
	gpgRun("--no-default-keyring", "--keyring", keyring, "--import", filepath.Join(private, "key.asc"))
	write(filepath.Join(private, "other.batch"), "%no-protection\nKey-Type: RSA\nKey-Length: 3072\nKey-Usage: sign\nName-Real: other signer\nName-Email: other@example.com\nExpire-Date: 0\n%commit\n")
	gpgRun("--gen-key", filepath.Join(private, "other.batch"))
	gpgRun("--armor", "--output", filepath.Join(private, "other.asc"), "--export", "other@example.com")
	otherKeyring := filepath.Join(private, "other.kbx")
	gpgRun("--no-default-keyring", "--keyring", otherKeyring, "--import", filepath.Join(private, "other.asc"))

	collection := func(version string) string {
		t.Helper()
		dir := filepath.Join(private, "work", "words-"+version)
		write(filepath.Join(dir, "galaxy.yml"), "namespace: demo\nname: words\nversion: "+version+"\nreadme: README.md\nauthors:\n  - cratectl\nlicense:\n  - MIT\ndescription: cratectl signed proof\ndependencies: {}\n")
		write(filepath.Join(dir, "README.md"), "# demo.words\n")
		write(filepath.Join(dir, "meta", "runtime.yml"), "requires_ansible: '>=2.15.0'\n")
		write(filepath.Join(dir, "files", "words.txt"), "hello "+version+"\n")
		out := filepath.Join(private, "work", "built")
		if output, err := command(dir, []string{"ANSIBLE_HOME=" + filepath.Join(private, "ansible-home")}, galaxyCLI, "collection", "build", "--output-path", out); err != nil {
			t.Fatal("build", version, err, output)
		}
		artifact := filepath.Join(out, galaxy.FileName("demo", "words", version))
		if out, err := galaxyRun(owner, "collection", "publish", artifact); err != nil {
			t.Fatal("publish", version, err, out)
		}
		return artifact
	}
	// The detached signature of an artifact's MANIFEST.json, made with gpg.
	sign := func(artifact, keyEmail string) []byte {
		t.Helper()
		manifest, err := command(private, nil, tarCLI, "-xzOf", artifact, "MANIFEST.json")
		if err != nil {
			t.Fatal("tar", err, manifest)
		}
		file := filepath.Join(private, "MANIFEST-"+filepath.Base(artifact)+".json")
		write(file, manifest)
		gpgRun("--armor", "--detach-sign", "--local-user", keyEmail, "--output", file+".asc", file)
		data, err := os.ReadFile(file + ".asc")
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	put := func(token, path string, body []byte) int {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		return response.StatusCode
	}
	words10, words11 := collection("1.0.0"), collection("1.1.0")
	signature := sign(words10, "signer@example.com")
	key, err := os.ReadFile(filepath.Join(private, "key.asc"))
	if err != nil {
		t.Fatal(err)
	}
	signatureURL := "cratectl/signatures/" + filepath.Base(words10) + ".asc"
	if code := put(owner, signatureURL, signature); code != 409 {
		t.Fatal("a signature was accepted before the key", code)
	}
	if code := put(writer, "cratectl/signing-key.asc", key); code != 403 {
		t.Fatal("a writer published the signing key", code)
	}
	if code := put(owner, "cratectl/signing-key.asc", key); code != 201 {
		t.Fatal("publish the signing key", code)
	}
	if code := put(owner, signatureURL, sign(words11, "signer@example.com")); code != 422 {
		t.Fatal("a signature over another version's manifest was accepted", code)
	}
	if code := put(owner, signatureURL, sign(words10, "other@example.com")); code != 422 {
		t.Fatal("a signature by another key was accepted", code)
	}
	if code := put(owner, signatureURL, signature); code != 201 {
		t.Fatal("publish the signature", code)
	}
	detail := func() []any {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"v3/collections/demo/words/versions/1.0.0/", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+reader)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var body struct {
			Signatures []any `json:"signatures"`
		}
		if json.NewDecoder(response.Body).Decode(&body) != nil || response.StatusCode != 200 {
			t.Fatal("version detail", response.StatusCode)
		}
		return body.Signatures
	}
	if got := detail(); len(got) != 1 || !strings.Contains(fmt.Sprint(got[0]), string(signature)) {
		t.Fatal("the Galaxy API does not list the signature", got)
	}
	installs := 0
	install := func(version, ring, count string) (string, error) {
		installs++
		return galaxyRun(reader, "collection", "install", "demo.words:=="+version, "-p", filepath.Join(private, "installed", strconv.Itoa(installs)),
			"--keyring", ring, "--required-valid-signature-count", count)
	}
	if out, err := install("1.0.0", keyring, "1"); err != nil {
		t.Fatal("install of a signed version with signature verification", err, out)
	}
	if out, err := install("1.1.0", keyring, "+1"); err == nil {
		t.Fatal("installed an unsigned version while requiring a signature", out)
	}
	if out, err := install("1.0.0", otherKeyring, "1"); err == nil {
		t.Fatal("installed with a keyring lacking the signer's key", out)
	}
	// Denying the signature withdraws it from the Galaxy API.
	if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, admin, repo, store.AnsibleSignaturePath("demo", "words", "1.0.0"), crypt.Digest(signature), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := detail(); len(got) != 0 {
		t.Fatal("a denied signature is still listed", got)
	}
	// The client caches each version's detail, signatures included, for a
	// day, so a client that read the detail earlier keeps the signature until
	// it refreshes; one that does install no longer finds a signature.
	installs++
	if out, err := galaxyRun(reader, "collection", "install", "demo.words:==1.0.0", "-p", filepath.Join(private, "installed", strconv.Itoa(installs)),
		"--keyring", keyring, "--required-valid-signature-count", "+1", "--clear-response-cache"); err == nil {
		t.Fatal("installed while the only signature is denied", out)
	}

	// A proxy of this repository passes the source's signatures to clients,
	// which verify them with their own keyring.
	if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, admin, repo, store.AnsibleSignaturePath("demo", "words", "1.0.0"), crypt.Digest(signature), "allowed")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	s.UpstreamCredentials[admin.Tenant+"/signed-source"] = UpstreamCredential{Value: reader, AllowedURL: endpoint}
	mavenRepositories(t, s, admin, store.Repository{Name: "signed-proxy", Format: store.AnsibleFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: endpoint, Networks: s.PrivateUpstreamNetworks, CredentialRef: "signed-source"},
			Cache: store.CacheSettings{FreshSeconds: 60, AllowNoStore: true}}})
	proxied := func(version, ring, count string) (string, error) {
		runs++
		installs++
		config := filepath.Join(private, "config", strconv.Itoa(runs)+".cfg")
		write(config, "[galaxy]\nserver_list = cratectl\n\n[galaxy_server.cratectl]\nurl = "+server.URL+"/ansible/signed-proxy/\ntoken = "+reader+"\n")
		return command(private, []string{"ANSIBLE_CONFIG=" + config, "ANSIBLE_HOME=" + filepath.Join(private, "proxy-home-"+strconv.Itoa(runs)), "GNUPGHOME=" + verifyHome,
			"ANSIBLE_LOCAL_TEMP=" + filepath.Join(private, "tmp"), "ANSIBLE_GALAXY_DISPLAY_PROGRESS=false", "ANSIBLE_NOCOLOR=1"}, galaxyCLI,
			"collection", "install", "demo.words:=="+version, "-p", filepath.Join(private, "installed", strconv.Itoa(installs)), "--keyring", ring, "--required-valid-signature-count", count)
	}
	if out, err := proxied("1.0.0", keyring, "+1"); err != nil {
		t.Fatal("install of a signed version through a proxy, requiring a signature", err, out)
	}
	if out, err := proxied("1.1.0", keyring, "+1"); err == nil {
		t.Fatal("installed an unsigned version through a proxy while requiring a signature", out)
	}
	if out, err := proxied("1.0.0", otherKeyring, "1"); err == nil {
		t.Fatal("installed through a proxy with a keyring lacking the signer's key", out)
	}
}
