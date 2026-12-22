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
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"github.com/jackc/pgx/v5"
)

// Stock ansible-galaxy publishes to two hosted members and installs a
// collection graph through ordered Ansible groups. The first member holding a
// collection owns every version of it, explicit collection and namespace
// owners override order, and download URLs pin the owner's digest. A denied
// owner version is never replaced by a lower member's bytes. Review, a
// restricted member, another tenant and publication to the group fail closed.
func TestAnsibleGroupWithStockGalaxyOwnsCollectionsAcrossPolicyAndTenants(t *testing.T) {
	galaxyCLI, err := exec.LookPath("ansible-galaxy")
	if err != nil {
		t.Fatal("stock ansible-galaxy is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	const team, shared, secret = "cratectl-galaxy-team", "cratectl-galaxy-shared", "cratectl-galaxy-secret"
	const all = "cratectl-galaxy-all"
	members := []string{team, shared}
	mavenRepositories(t, s, admin,
		store.Repository{Name: team, Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: shared, Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: secret, Format: store.AnsibleFormat, Mode: "hosted", Access: "restricted"},
		store.Repository{Name: all, Format: store.AnsibleFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: "cratectl-galaxy-shared-first", Format: store.AnsibleFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{shared, team}}},
		store.Repository{Name: "cratectl-galaxy-explicit", Format: store.AnsibleFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{"demo/words/": shared}}},
		store.Repository{Name: "cratectl-galaxy-namespace", Format: store.AnsibleFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{"demo/": shared}}},
		store.Repository{Name: "cratectl-galaxy-review", Format: store.AnsibleFormat, Mode: "group", Access: "tenant", RequireReview: true,
			Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: "cratectl-galaxy-guarded", Format: store.AnsibleFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{secret}}})
	for _, invalid := range []store.Repository{
		{Name: "cratectl-galaxy-nested", Format: store.AnsibleFormat, Mode: "group", Settings: store.RepositorySettings{Members: []string{all}}},
		{Name: "cratectl-galaxy-badowner", Format: store.AnsibleFormat, Mode: "group",
			Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{"demo-words/": shared}}},
	} {
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error { return store.CreateRepository(ctx, tx, admin, invalid) }); err == nil {
			t.Fatal("accepted an invalid Ansible group", invalid.Name)
		}
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "galaxy-group-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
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
	// Each command reads a private configuration naming only the repository
	// under test and starts with an empty client cache.
	runs := 0
	run := func(dir, name, token string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "runs", strconv.Itoa(runs))
		config := filepath.Join(home, "ansible.cfg")
		write(config, "[galaxy]\nserver_list = cratectl\n\n[galaxy_server.cratectl]\nurl = "+server.URL+"/ansible/"+name+"/\ntoken = "+token+"\n")
		var out bytes.Buffer
		cmd := exec.Command(galaxyCLI, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(galaxyCLI) + ":/usr/bin:/bin", "HOME=" + home, "ANSIBLE_CONFIG=" + config,
			"ANSIBLE_HOME=" + filepath.Join(home, "ansible-home"), "ANSIBLE_LOCAL_TEMP=" + filepath.Join(home, "tmp"),
			"ANSIBLE_GALAXY_DISPLAY_PROGRESS=false", "ANSIBLE_NOCOLOR=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8"}
		err := cmd.Run()
		return out.String(), err
	}
	if version, err := run(private, team, owner, "--version"); err != nil {
		t.Fatal("ansible-galaxy --version", err, version)
	} else {
		t.Log("stock", strings.Join(strings.Fields(version[strings.Index(version, "ansible-galaxy"):]), " ")[:40])
	}
	// team holds words 1.0.0; shared holds words 1.0.0, 1.1.0 and 2.0.0 with
	// other bytes, and greeter, which depends on words >=1.0.0.
	publish := func(repo, name, version, deps, body string) {
		t.Helper()
		dir := filepath.Join(private, "src", repo, name+"-"+version)
		write(filepath.Join(dir, "galaxy.yml"), "namespace: demo\nname: "+name+"\nversion: "+version+"\nreadme: README.md\nauthors:\n  - cratectl\nlicense:\n  - MIT\ndescription: cratectl "+name+" group proof in "+repo+"\ndependencies: "+deps+"\n")
		write(filepath.Join(dir, "README.md"), "# demo."+name+"\n")
		write(filepath.Join(dir, "meta", "runtime.yml"), "requires_ansible: '>=2.15.0'\n")
		write(filepath.Join(dir, "files", name+".txt"), body)
		built := filepath.Join(private, "built", repo)
		if out, err := run(dir, repo, owner, "collection", "build", "--output-path", built); err != nil {
			t.Fatal("build", repo, name, version, err, out)
		}
		if out, err := run(private, repo, owner, "collection", "publish", filepath.Join(built, galaxy.FileName("demo", name, version))); err != nil {
			t.Fatal("publish", repo, name, version, err, out)
		}
	}
	publish(team, "words", "1.0.0", "{}", "hello\n")
	for _, version := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		publish(shared, "words", version, "{}", "howdy "+version+"\n")
	}
	publish(shared, "greeter", "1.0.0", "{demo.words: '>=1.0.0'}", "Hello, registry\n")
	publish(secret, "hidden", "1.0.0", "{}", "secret\n")

	call := func(token, method, path string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	digestOf := func(repo, name, version string) string {
		t.Helper()
		w := call(owner, http.MethodGet, "/ansible/"+repo+"/download/"+galaxy.FileName("demo", name, version))
		if w.Code != 200 {
			t.Fatal("hosted artifact", repo, name, version, w.Code)
		}
		return crypt.Digest(w.Body.Bytes())
	}
	teamWords, sharedWords := digestOf(team, "words", "1.0.0"), digestOf(shared, "words", "1.0.0")
	if teamWords == sharedWords {
		t.Fatal("members hold identical words artifacts")
	}
	// advertised lists VERSION@DIGEST for a group, newest first, checking each
	// detail's download URL is the group's pinned locator; none for a 404.
	advertised := func(token, group, name string) string {
		t.Helper()
		base := "/ansible/" + group + "/v3/collections/demo/" + name + "/"
		w := call(token, http.MethodGet, base+"versions/")
		if w.Code == 404 {
			return ""
		}
		var list struct{ Data []struct{ Version string } }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &list) != nil {
			t.Fatal("group versions", group, name, w.Code, w.Body.String())
		}
		out := []string{}
		for _, v := range list.Data {
			d := call(token, http.MethodGet, base+"versions/"+v.Version+"/")
			var detail struct {
				DownloadURL string `json:"download_url"`
				Artifact    struct{ SHA256 string }
			}
			if d.Code != 200 || json.Unmarshal(d.Body.Bytes(), &detail) != nil ||
				detail.DownloadURL != s.PublicURL+"/ansible/"+group+"/"+galaxy.PinnedPath("demo", name, v.Version, detail.Artifact.SHA256) {
				t.Fatal("group detail is not pinned", group, name, v.Version, d.Code, d.Body.String())
			}
			out = append(out, v.Version+"@"+detail.Artifact.SHA256)
		}
		return strings.Join(out, ",")
	}
	if got := advertised(reader, all, "words"); got != "1.0.0@"+teamWords {
		t.Fatal("first member does not own words", got)
	}
	if got := advertised(reader, all, "greeter"); !strings.HasPrefix(got, "1.0.0@") {
		t.Fatal("unclaimed collection not served from the lower member", got)
	}
	sharedAll := "2.0.0@" + digestOf(shared, "words", "2.0.0") + ",1.1.0@" + digestOf(shared, "words", "1.1.0") + ",1.0.0@" + sharedWords
	for _, group := range []string{"cratectl-galaxy-shared-first", "cratectl-galaxy-explicit", "cratectl-galaxy-namespace"} {
		if got := advertised(reader, group, "words"); got != sharedAll {
			t.Fatal("reordered or explicit ownership", group, got)
		}
	}
	if got := advertised(reader, all, "absent"); got != "" {
		t.Fatal("absent collection listed", got)
	}

	// Stock ansible-galaxy installs greeter from the shared member and words
	// from the team member that owns the collection.
	installs := 0
	install := func(group, token string, args ...string) (string, string, error) {
		t.Helper()
		installs++
		dest := filepath.Join(private, "installed", strconv.Itoa(installs))
		out, err := run(private, group, token, append([]string{"collection", "install", "-p", dest}, args...)...)
		return out, filepath.Join(dest, "ansible_collections", "demo"), err
	}
	text := func(root, name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, name, "files", name+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	out, root, err := install(all, reader, "demo.greeter")
	if err != nil || text(root, "greeter") != "Hello, registry\n" || text(root, "words") != "hello\n" {
		t.Fatal("stock install through the group", err, out)
	}
	out, root, err = install("cratectl-galaxy-explicit", reader, "demo.greeter")
	if err != nil || text(root, "words") != "howdy 2.0.0\n" {
		t.Fatal("stock install through the explicit owner", err, out)
	}

	// Pinned locators bind the owner's exact digest; the group is read-only.
	if w := call(reader, http.MethodGet, "/ansible/"+all+"/"+galaxy.PinnedPath("demo", "words", "1.0.0", teamWords)); w.Code != 200 || crypt.Digest(w.Body.Bytes()) != teamWords {
		t.Fatal("pinned owner artifact", w.Code)
	}
	for path, want := range map[string]int{
		galaxy.PinnedPath("demo", "words", "1.0.0", sharedWords):                          409,
		galaxy.PinnedPath("demo", "words", "1.1.0", sharedWords):                          404,
		"download/" + galaxy.FileName("demo", "words", "1.0.0"):                           404,
		galaxy.PinnedPath("demo", "hidden", "1.0.0", digestOf(secret, "hidden", "1.0.0")): 404,
		"v3/collections/": 404,
	} {
		if w := call(reader, http.MethodGet, "/ansible/"+all+"/"+path); w.Code != want {
			t.Fatal("group locator", path, w.Code, want)
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		if w := call(owner, method, "/ansible/"+all+"/v3/artifacts/collections/"); w.Code != 405 {
			t.Fatal("group accepted publication", method, w.Code)
		}
	}

	// A denied owner version withdraws the collection rather than falling
	// through to the lower member's different bytes.
	decide := func(repo, path, digest, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, repo, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide(team, galaxy.ArtifactPath("demo", "words", "1.0.0"), teamWords, "denied")
	if got := advertised(reader, all, "words"); got != "" {
		t.Fatal("denied owner version fell through to a lower member", got)
	}
	if w := call(reader, http.MethodGet, "/ansible/"+all+"/"+galaxy.PinnedPath("demo", "words", "1.0.0", teamWords)); w.Code != 403 {
		t.Fatal("denied owner artifact through the group", w.Code)
	}
	if out, _, err := install(all, reader, "demo.greeter"); err == nil {
		t.Fatal("stock install without the denied owner version", out)
	}
	decide(team, galaxy.ArtifactPath("demo", "words", "1.0.0"), teamWords, "allowed")
	if got := advertised(reader, all, "words"); got != "1.0.0@"+teamWords {
		t.Fatal("allowed owner version", got)
	}

	// A group under review lists only allowed owner versions.
	greeterDigest := digestOf(shared, "greeter", "1.0.0")
	if got := advertised(reader, "cratectl-galaxy-review", "greeter"); got != "" {
		t.Fatal("review group listed unassessed bytes", got)
	}
	if w := call(reader, http.MethodGet, "/ansible/cratectl-galaxy-review/"+galaxy.PinnedPath("demo", "greeter", "1.0.0", greeterDigest)); w.Code == 200 {
		t.Fatal("review group served unassessed bytes")
	}
	decide(shared, galaxy.ArtifactPath("demo", "greeter", "1.0.0"), greeterDigest, "allowed")
	if got := advertised(reader, "cratectl-galaxy-review", "greeter"); got != "1.0.0@"+greeterDigest {
		t.Fatal("review group after approval", got)
	}

	// A group never widens access to a restricted member, and another tenant
	// sees nothing.
	if w := call(reader, http.MethodGet, "/ansible/cratectl-galaxy-guarded/v3/collections/demo/hidden/versions/"); w.Code == 200 {
		t.Fatal("group widened access to a restricted member")
	}
	if got := advertised(owner, "cratectl-galaxy-guarded", "hidden"); !strings.HasPrefix(got, "1.0.0@") {
		t.Fatal("administrator could not read the restricted member through the group", got)
	}
	otherToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "cratectl-galaxy-group-other", "operator", "admin", otherToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if w := call(otherToken, http.MethodGet, "/ansible/"+all+"/"+galaxy.PinnedPath("demo", "words", "1.0.0", teamWords)); w.Code == 200 {
		t.Fatal("another tenant read the group artifact")
	}
	if w := call(otherToken, http.MethodGet, "/ansible/"+all+"/v3/collections/demo/words/versions/"); w.Code == 200 {
		t.Fatal("another tenant read the group versions")
	}
}
