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

// Neither stock dart nor stock ansible-galaxy has a search command, so Pub
// and Ansible repositories are searched through the management API. Packages
// published with the stock clients are found by name with stock curl, a
// denied archive disappears from a reader's results, another tenant finds
// nothing, and results page with a scoped cursor.
func TestPubAndAnsibleSearchFindsStockPublicationsWithCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	dart, err := exec.LookPath("dart")
	if err != nil {
		t.Fatal("stock dart is required; integration never silently skips", err)
	}
	galaxyCLI, err := exec.LookPath("ansible-galaxy")
	if err != nil {
		t.Fatal("stock ansible-galaxy is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "search-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "search-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, admin, store.Repository{Name: "dartpkgs", Format: store.PubFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "collections", Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant"})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + listener.Addr().String()
	s.PublicURL = base
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	server.Start()
	defer server.Close()
	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
	run := func(program, dir string, env []string, args ...string) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, dir, &out, &out
		if err := cmd.Run(); err != nil {
			t.Fatal(filepath.Base(program), args, err, out.String())
		}
	}

	// Stock dart publishes two packages.
	hosted := base + "/pub/dartpkgs"
	dartEnv := []string{"PATH=" + filepath.Dir(dart) + ":/usr/bin:/bin", "HOME=" + private, "TMPDIR=" + private, "PUB_CACHE=" + filepath.Join(private, "pub-cache"),
		"PUB_HOSTED_URL=" + hosted, "CRATECTL_PUB_TOKEN=" + owner, "NO_PROXY=*", "no_proxy=*", "DART_SUPPRESS_ANALYTICS=true", "CI=true"}
	run(dart, private, dartEnv, "--suppress-analytics", "pub", "token", "add", hosted, "--env-var", "CRATECTL_PUB_TOKEN")
	for _, name := range []string{"search_words", "search_greeter"} {
		dir := filepath.Join(private, "pub", name)
		write(filepath.Join(dir, "pubspec.yaml"), "name: "+name+"\nversion: 1.0.0\ndescription: An owned cratectl package that proves management search.\nrepository: https://example.test/"+name+"\npublish_to: "+hosted+"\nenvironment:\n  sdk: ^3.0.0\n")
		write(filepath.Join(dir, "LICENSE"), "Owned test fixture; no rights are granted.\n")
		write(filepath.Join(dir, "README.md"), "# "+name+"\n\nAn owned cratectl search package.\n")
		write(filepath.Join(dir, "CHANGELOG.md"), "## 1.0.0\n\n- Search release.\n")
		write(filepath.Join(dir, "lib", name+".dart"), "/// Search fixture.\nconst value = 1;\n")
		run(dart, dir, dartEnv, "--suppress-analytics", "pub", "publish", "--force")
	}

	// Stock ansible-galaxy builds and publishes two collections.
	config := filepath.Join(private, "ansible.cfg")
	write(config, "[galaxy]\nserver_list = cratectl\n\n[galaxy_server.cratectl]\nurl = "+base+"/ansible/collections/\ntoken = "+owner+"\n")
	galaxyEnv := []string{"PATH=" + filepath.Dir(galaxyCLI) + ":/usr/bin:/bin", "HOME=" + private, "ANSIBLE_CONFIG=" + config, "ANSIBLE_HOME=" + filepath.Join(private, "ansible-home"),
		"ANSIBLE_LOCAL_TEMP=" + filepath.Join(private, "tmp"), "ANSIBLE_GALAXY_DISPLAY_PROGRESS=false", "ANSIBLE_NOCOLOR=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8"}
	built := filepath.Join(private, "built")
	collections := map[string][]byte{}
	for _, name := range []string{"searchwords", "searchgreeter"} {
		dir := filepath.Join(private, "galaxy", name)
		write(filepath.Join(dir, "galaxy.yml"), "namespace: demo\nname: "+name+"\nversion: 1.0.0\nreadme: README.md\nauthors:\n  - cratectl\nlicense:\n  - MIT\ndescription: search "+name+"\n")
		write(filepath.Join(dir, "README.md"), "# demo."+name+"\n")
		write(filepath.Join(dir, "meta", "runtime.yml"), "requires_ansible: '>=2.15.0'\n")
		run(galaxyCLI, dir, galaxyEnv, "collection", "build", "--output-path", built)
		artifact := filepath.Join(built, galaxy.FileName("demo", name, "1.0.0"))
		run(galaxyCLI, private, galaxyEnv, "collection", "publish", artifact)
		collections[name] = mustRead(t, artifact)
	}

	// Stock curl searches through the management API.
	header := func(token string) string {
		path := filepath.Join(private, strconv.Itoa(len(token))+"-"+token[:6]+".header")
		write(path, "Authorization: Bearer "+token+"\n")
		return path
	}
	search := func(token, repo, query string, extra ...string) (int, []string, string) {
		t.Helper()
		var out bytes.Buffer
		args := append([]string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + header(token), "--get",
			"--data-urlencode", "q=" + query, "--data-urlencode", "metadata=omit"}, extra...)
		cmd := exec.Command(curl, append(args, base+"/api/v1/repositories/"+repo+"/artifacts")...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		body := out.String()
		n := strings.LastIndexByte(body, '\n')
		code, _ := strconv.Atoi(body[n+1:])
		var page struct {
			Items []store.Artifact `json:"items"`
			Next  string           `json:"next"`
		}
		_ = json.Unmarshal([]byte(body[:n]), &page)
		paths := []string{}
		for _, a := range page.Items {
			paths = append(paths, a.Path)
		}
		slices.Sort(paths)
		return code, paths, page.Next
	}
	contains := func(paths []string, part string) bool {
		return slices.ContainsFunc(paths, func(p string) bool { return strings.Contains(p, part) })
	}
	if code, paths, _ := search(reader, "dartpkgs", "search_words"); code != 200 || len(paths) != 1 || !contains(paths, "search_words") {
		t.Fatal("Pub search by name", code, paths)
	}
	if code, paths, _ := search(reader, "dartpkgs", "SEARCH_"); code != 200 || len(paths) != 2 {
		t.Fatal("case-insensitive Pub search", code, paths)
	}
	if code, paths, _ := search(reader, "collections", "searchgreeter"); code != 200 || len(paths) != 1 || !contains(paths, "searchgreeter") {
		t.Fatal("Ansible search by name", code, paths)
	}
	code, first, next := search(reader, "collections", "demo-search", "--data-urlencode", "limit=1")
	if code != 200 || len(first) != 1 || next == "" {
		t.Fatal("first Ansible page", code, first, next)
	}
	if code, second, _ := search(reader, "collections", "demo-search", "--data-urlencode", "limit=1", "--data-urlencode", "cursor="+next); code != 200 || len(second) != 1 || second[0] == first[0] {
		t.Fatal("second Ansible page", code, second)
	}

	// A denial hides the archive from a reader's search.
	words := galaxy.Directory + galaxy.FileName("demo", "searchwords", "1.0.0")
	if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, admin, "collections", words, crypt.Digest(collections["searchwords"]), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if code, paths, _ := search(reader, "collections", "searchwords"); code != 200 || len(paths) != 0 {
		t.Fatal("denied collection found by a reader", code, paths)
	}
	// Another tenant's equal repository name holds nothing of this tenant's.
	otherIdentity, err := s.DB.Authenticate(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, otherIdentity, store.Repository{Name: "dartpkgs", Format: store.PubFormat, Mode: "hosted", Access: "tenant"})
	if code, paths, _ := search(other, "dartpkgs", "search"); code != 200 || len(paths) != 0 {
		t.Fatal("another tenant found this tenant's packages", code, paths)
	}
}
