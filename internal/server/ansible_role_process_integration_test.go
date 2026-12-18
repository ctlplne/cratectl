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

// Hosted Ansible roles (ADR 0090): a writer publishes role archives built by
// stock tar with stock curl, and stock ansible-galaxy role install resolves
// them through Galaxy's v1 role API: the newest and a pinned version, a
// dependency, exact files and a relative symlink. The client downloads
// without its token, so each version's download URL is an expiring grant for
// the caller, redeemed under the repository's current policy. Identical
// bytes are idempotent; changed bytes, invalid archives and readers never
// commit. Denial, deletion, review, retention and another tenant fail
// closed, and a role's retention ranks apart from a collection of its name.
func TestAnsibleRolesWithStockGalaxyAcrossPolicyLifecycleAndTenants(t *testing.T) {
	galaxyCLI, err := exec.LookPath("ansible-galaxy")
	if err != nil {
		t.Fatal("stock ansible-galaxy is required; integration never silently skips", err)
	}
	curlCLI, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	tarCLI, err := exec.LookPath("tar")
	if err != nil {
		t.Fatal("stock tar is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	const repo, reviewRepo, retainedRepo = "galaxy-roles", "galaxy-roles-review", "galaxy-roles-retained"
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
	reader, writer := provision("role-reader", "reader"), provision("role-writer", "writer")
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: reviewRepo, Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant", RequireReview: true},
		store.Repository{Name: retainedRepo, Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant"})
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
	bytesOf := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	command := func(dir string, env []string, program string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = append([]string{"PATH=" + filepath.Dir(galaxyCLI) + ":/usr/bin:/bin", "HOME=" + private, "LC_ALL=C.UTF-8",
			"NO_PROXY=*", "no_proxy=*", "COPYFILE_DISABLE=1"}, env...)
		err := cmd.Run()
		return out.String(), err
	}
	// Each command reads a private configuration naming only the repository
	// under test, with the caller's token.
	runs := 0
	galaxyRun := func(dir, name, token string, args ...string) (string, error) {
		t.Helper()
		runs++
		config := filepath.Join(private, "config", strconv.Itoa(runs)+".cfg")
		write(config, "[galaxy]\nserver_list = cratectl\n\n[galaxy_server.cratectl]\nurl = "+endpoint(name)+"\ntoken = "+token+"\n")
		return command(dir, []string{"ANSIBLE_CONFIG=" + config, "ANSIBLE_HOME=" + filepath.Join(private, "ansible-home"),
			"ANSIBLE_LOCAL_TEMP=" + filepath.Join(private, "tmp"), "ANSIBLE_GALAXY_DISPLAY_PROGRESS=false", "ANSIBLE_NOCOLOR=1"}, galaxyCLI, args...)
	}
	if version, err := galaxyRun(private, repo, reader, "--version"); err != nil {
		t.Fatal("ansible-galaxy --version", err, version)
	} else {
		t.Log("stock", strings.Join(strings.Fields(version[strings.Index(version, "ansible-galaxy"):]), " ")[:40])
	}
	installs := 0
	install := func(name, token string, roles ...string) (string, string, error) {
		t.Helper()
		installs++
		root := filepath.Join(private, "installed", strconv.Itoa(installs))
		out, err := galaxyRun(private, name, token, append([]string{"role", "install", "--roles-path", root}, roles...)...)
		return out, root, err
	}
	installedVersion := func(root, role string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, role, "meta", ".galaxy_install_info"))
		if err != nil {
			return ""
		}
		for _, line := range strings.Split(string(data), "\n") {
			if version, ok := strings.CutPrefix(line, "version: "); ok {
				return strings.Trim(version, `'"`)
			}
		}
		return ""
	}
	// curl answers the status code and body; the token travels in a private
	// header file, never on the command line.
	headers := map[string]string{}
	curl := func(token string, args ...string) (string, []byte) {
		t.Helper()
		if token != "" {
			if headers[token] == "" {
				headers[token] = filepath.Join(private, "headers", strconv.Itoa(len(headers))+".txt")
				write(headers[token], "Authorization: Bearer "+token+"\n")
			}
			args = append([]string{"-H", "@" + headers[token]}, args...)
		}
		body := filepath.Join(private, "curl-body")
		out, err := command(private, nil, curlCLI, append([]string{"-sS", "-o", body, "-w", "%{http_code}"}, args...)...)
		if err != nil {
			t.Fatal("curl", err, out)
		}
		data, _ := os.ReadFile(body)
		os.Remove(body)
		return strings.TrimSpace(out), data
	}
	publish := func(name, token, archive, role, version string) (string, []byte) {
		t.Helper()
		return curl(token, "-X", "PUT", "-H", "Content-Type: application/gzip", "--data-binary", "@"+archive,
			endpoint(name)+galaxy.RolePath("demo", role, version))
	}

	// Roles built by stock tar: base under a top-level directory, as GitHub
	// archives are, with a relative symlink; web at the archive root,
	// depending on base.
	work := filepath.Join(private, "work")
	role := func(name, version, dependencies string, nested bool, files, links map[string]string) string {
		t.Helper()
		dir := filepath.Join(work, name+"-"+version)
		root := dir
		if nested {
			root = filepath.Join(dir, name+"-"+version)
		}
		write(filepath.Join(root, "meta", "main.yml"), "galaxy_info:\n  role_name: "+name+"\n  namespace: demo\n  author: cratectl\n"+
			"  description: cratectl "+name+" proof\n  license: MIT\n  min_ansible_version: '2.15'\n  platforms: []\n  galaxy_tags: []\ndependencies: "+dependencies+"\n")
		for file, body := range files {
			write(filepath.Join(root, file), body)
		}
		for link, target := range links {
			if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
				t.Fatal(err)
			}
		}
		archive := dir + ".tar.gz"
		args := []string{"-czf", archive, "-C", root, "."}
		if nested {
			args = []string{"-czf", archive, "-C", dir, name + "-" + version}
		}
		if out, err := command(work, nil, tarCLI, args...); err != nil {
			t.Fatal("tar", name, version, err, out)
		}
		return archive
	}
	baseFiles := func(version string) map[string]string {
		return map[string]string{"tasks/main.yml": "- name: base " + version + "\n  ansible.builtin.debug:\n    msg: base " + version + "\n",
			"templates/base.conf": "version=" + version + "\n"}
	}
	link := map[string]string{"templates/current.conf": "base.conf"}
	base10 := role("base", "1.0.0", "[]", true, baseFiles("1.0.0"), link)
	base11 := role("base", "1.1.0", "[]", true, baseFiles("1.1.0"), link)
	web10 := role("web", "1.0.0", "[demo.base]", false, map[string]string{"tasks/main.yml": "- name: web\n  ansible.builtin.debug:\n    msg: web\n",
		"files/index.html": "<p>served by demo.web</p>\n"}, nil)
	broken := role("broken", "1.0.0", "[]", true, map[string]string{"tasks/main.yml": "[]\n"}, nil)
	if err := os.Remove(filepath.Join(work, "broken-1.0.0", "broken-1.0.0", "meta", "main.yml")); err != nil {
		t.Fatal(err)
	}
	if out, err := command(work, nil, tarCLI, "-czf", broken, "-C", filepath.Join(work, "broken-1.0.0"), "broken-1.0.0"); err != nil {
		t.Fatal("tar", err, out)
	}

	// Anonymous callers and readers cannot publish.
	if code, body := publish(repo, "", base10, "base", "1.0.0"); code != "401" {
		t.Fatal("anonymous publish", code, string(body))
	}
	if code, body := publish(repo, reader, base10, "base", "1.0.0"); code != "403" {
		t.Fatal("reader publish", code, string(body))
	}
	published := map[string]string{galaxy.RolePath("demo", "base", "1.0.0"): base10, galaxy.RolePath("demo", "base", "1.1.0"): base11,
		galaxy.RolePath("demo", "web", "1.0.0"): web10}
	for _, p := range []struct{ archive, name, version string }{{base10, "base", "1.0.0"}, {base11, "base", "1.1.0"}, {web10, "web", "1.0.0"}} {
		if code, body := publish(repo, writer, p.archive, p.name, p.version); code != "201" {
			t.Fatal("publish", p.name, p.version, code, string(body))
		}
	}
	for path, archive := range published {
		a, err := s.DB.ArtifactForPublication(ctx, admin, repo, path)
		if data := bytesOf(archive); err != nil || a.Digest != crypt.Digest(data) || a.Size != int64(len(data)) {
			t.Fatal("stored role differs from the archive", path, err)
		}
	}
	// Identical bytes are accepted again; other bytes for a published
	// version conflict, and an archive without meta/main.yml is refused.
	if code, body := publish(repo, writer, base10, "base", "1.0.0"); code != "201" {
		t.Fatal("identical republish", code, string(body))
	}
	if code, body := publish(repo, writer, base11, "base", "1.0.0"); code != "409" {
		t.Fatal("changed bytes for a published version", code, string(body))
	}
	if code, body := publish(repo, writer, broken, "broken", "1.0.0"); code != "400" {
		t.Fatal("archive without meta/main.yml", code, string(body))
	}
	if _, err := s.DB.ArtifactForPublication(ctx, admin, repo, galaxy.RolePath("demo", "broken", "1.0.0")); err == nil {
		t.Fatal("a refused role committed")
	}

	// A reader installs web, which pulls the newest base, with exact files
	// and the symlink; a pin installs the older base.
	out, root, err := install(repo, reader, "demo.web")
	if err != nil || installedVersion(root, "demo.web") != "1.0.0" || installedVersion(root, "demo.base") != "1.1.0" {
		t.Fatal("install web with its dependency", err, out)
	}
	if string(bytesOf(filepath.Join(root, "demo.base", "templates", "base.conf"))) != "version=1.1.0\n" ||
		string(bytesOf(filepath.Join(root, "demo.web", "files", "index.html"))) != "<p>served by demo.web</p>\n" {
		t.Fatal("installed files differ from the published role")
	}
	if target, err := os.Readlink(filepath.Join(root, "demo.base", "templates", "current.conf")); err != nil || target != "base.conf" {
		t.Fatal("installed symlink", target, err)
	}
	out, root, err = install(repo, reader, "demo.base,1.0.0")
	if err != nil || installedVersion(root, "demo.base") != "1.0.0" || string(bytesOf(filepath.Join(root, "demo.base", "templates", "base.conf"))) != "version=1.0.0\n" {
		t.Fatal("pinned install", err, out)
	}
	if out, _, err := install(repo, reader, "demo.base,9.9.9"); err == nil {
		t.Fatal("installed a version that was never published", out)
	}
	if code, body := curl("", endpoint(repo)+"v1/roles/?owner__username=demo&name=base"); code != "401" {
		t.Fatal("anonymous role lookup", code, string(body))
	}

	// Download URLs are grants for the caller, redeemed without credentials
	// for the exact bytes; a tampered grant is not found.
	grants := func(token string) map[string]string {
		t.Helper()
		code, body := curl(token, endpoint(repo)+"v1/roles/demo.base/versions/")
		var listing struct {
			Results []struct {
				Name        string `json:"name"`
				DownloadURL string `json:"download_url"`
			} `json:"results"`
		}
		if code != "200" || json.Unmarshal(body, &listing) != nil {
			t.Fatal("version listing", code, string(body))
		}
		urls := map[string]string{}
		for _, v := range listing.Results {
			if !strings.HasPrefix(v.DownloadURL, server.URL+"/ansible/_grant/") {
				t.Fatal("download URL is not a grant on this server", v.DownloadURL)
			}
			urls[v.Name] = v.DownloadURL
		}
		return urls
	}
	urls := grants(reader)
	if len(urls) != 2 || urls["1.1.0"] == "" {
		t.Fatal("version listing", urls)
	}
	if code, body := curl("", urls["1.1.0"]); code != "200" || !bytes.Equal(body, bytesOf(base11)) {
		t.Fatal("grant redemption", code, len(body))
	}
	if code, body := curl("", strings.Replace(urls["1.1.0"], "/_grant/g1.", "/_grant/g1.A", 1)); code != "404" {
		t.Fatal("tampered grant", code, string(body))
	}

	// Denial applies at redemption, withdraws the version and makes install
	// fall back to the newest consumable version until it is allowed again.
	decide := func(name, path, archive, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, name, path, crypt.Digest(bytesOf(archive)), decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	base11Path := galaxy.RolePath("demo", "base", "1.1.0")
	decide(repo, base11Path, base11, "denied")
	if code, _ := curl("", urls["1.1.0"]); code != "403" {
		t.Fatal("a grant for a denied version was redeemed", code)
	}
	if listed := grants(reader); len(listed) != 1 || listed["1.0.0"] == "" {
		t.Fatal("denied version listed", listed)
	}
	if out, root, err := install(repo, reader, "demo.base"); err != nil || installedVersion(root, "demo.base") != "1.0.0" {
		t.Fatal("install after denial", err, out)
	}
	if out, _, err := install(repo, reader, "demo.base,1.1.0"); err == nil {
		t.Fatal("installed a denied version", out)
	}
	decide(repo, base11Path, base11, "allowed")
	if code, _ := curl("", urls["1.1.0"]); code != "200" {
		t.Fatal("grant after the version was allowed again", code)
	}

	// Deleting every version withdraws the role; restore brings it back.
	api := lifecycleHTTP(t, s, owner)
	lifecycle := func(name, path, archive, action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, admin, name, path)
		if err != nil {
			t.Fatal(err)
		}
		if w := api("PUT", "/api/v1/repositories/"+name+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: path, Digest: crypt.Digest(bytesOf(archive)),
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned Ansible role lifecycle proof"}, "ansible-role-"+action+"-"+path); w.Code != 200 {
			t.Fatalf("%s: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	lifecycle(repo, galaxy.RolePath("demo", "base", "1.0.0"), base10, "delete")
	lifecycle(repo, base11Path, base11, "delete")
	if code, _ := curl("", urls["1.0.0"]); code != "404" {
		t.Fatal("a grant for a deleted version was redeemed", code)
	}
	if out, _, err := install(repo, reader, "demo.web"); err == nil {
		t.Fatal("installed web with every base version deleted", out)
	}
	lifecycle(repo, base11Path, base11, "restore")
	if out, root, err := install(repo, reader, "demo.web"); err != nil || installedVersion(root, "demo.base") != "1.1.0" {
		t.Fatal("install after restore", err, out)
	}

	// Review: an unreviewed role is not listed or installable until allowed.
	if code, body := publish(reviewRepo, writer, base10, "base", "1.0.0"); code != "201" {
		t.Fatal("publish to the review repository", code, string(body))
	}
	if out, _, err := install(reviewRepo, reader, "demo.base"); err == nil {
		t.Fatal("installed an unreviewed role", out)
	}
	decide(reviewRepo, galaxy.RolePath("demo", "base", "1.0.0"), base10, "allowed")
	if out, root, err := install(reviewRepo, reader, "demo.base"); err != nil || installedVersion(root, "demo.base") != "1.0.0" {
		t.Fatal("install after review", err, out)
	}

	// Retention keeps each role's newest version, ranked apart from a
	// collection of the same name.
	collectionDir := filepath.Join(work, "collection-base")
	write(filepath.Join(collectionDir, "galaxy.yml"), "namespace: demo\nname: base\nversion: 1.0.0\nreadme: README.md\nauthors:\n  - cratectl\n"+
		"license:\n  - MIT\ndescription: cratectl collection sharing a role's name\ndependencies: {}\n")
	write(filepath.Join(collectionDir, "README.md"), "# demo.base\n")
	write(filepath.Join(collectionDir, "meta", "runtime.yml"), "requires_ansible: '>=2.15.0'\n")
	if out, err := galaxyRun(collectionDir, retainedRepo, writer, "collection", "build", "--output-path", filepath.Join(work, "built")); err != nil {
		t.Fatal("collection build", err, out)
	}
	collection := filepath.Join(work, "built", galaxy.FileName("demo", "base", "1.0.0"))
	if out, err := galaxyRun(private, retainedRepo, writer, "collection", "publish", collection); err != nil {
		t.Fatal("collection publish", err, out)
	}
	for _, p := range []struct{ archive, version string }{{base10, "1.0.0"}, {base11, "1.1.0"}} {
		if code, body := publish(retainedRepo, writer, p.archive, "base", p.version); code != "201" {
			t.Fatal("publish to the retained repository", code, string(body))
		}
	}
	items, progress := retainNewest(t, s, database.OwnerDSN, owner, admin, retainedRepo, 1)
	if progress["retired"] != int64(1) || items[galaxy.RolePath("demo", "base", "1.0.0")].Status != "eligible" ||
		items[base11Path].Status != "newest" || items[galaxy.Directory+filepath.Base(collection)].Status != "newest" {
		t.Fatal("role retention", progress, items)
	}
	if out, _, err := install(retainedRepo, reader, "demo.base,1.0.0"); err == nil {
		t.Fatal("installed a retired role version", out)
	}
	if out, root, err := install(retainedRepo, reader, "demo.base"); err != nil || installedVersion(root, "demo.base") != "1.1.0" {
		t.Fatal("the newest role after retention", err, out)
	}
	restoreRetired(t, s, owner, retainedRepo, items[galaxy.RolePath("demo", "base", "1.0.0")])
	if out, root, err := install(retainedRepo, reader, "demo.base,1.0.0"); err != nil || installedVersion(root, "demo.base") != "1.0.0" {
		t.Fatal("a restored role", err, out)
	}

	// Another tenant's equal repository is its own.
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "galaxy-roles-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	otherIdentity, err := s.DB.Authenticate(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, otherIdentity, store.Repository{Name: repo, Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant"})
	if out, _, err := install(repo, other, "demo.base"); err == nil {
		t.Fatal("another tenant installed this tenant's role", out)
	}
}
