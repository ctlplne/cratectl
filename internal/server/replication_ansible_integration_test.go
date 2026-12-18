//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock ansible-galaxy builds and publishes a collection and a dependent one
// to a source tenant; a replica in another tenant pulls them, and stock
// ansible-galaxy installs the dependent collection with its dependency from
// the replica. The replica refuses publication, and a source denial of the
// dependency makes a fresh install fail.
func TestReplicationPullsAnsibleCollectionsWithStockGalaxy(t *testing.T) {
	replicationAnsibleCollectionsJourney(t, false, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsAnsibleCollectionsWithStockGalaxy(t *testing.T) {
	replicationAnsibleCollectionsJourney(t, false, true)
}

// The same journey with push replication: the source pushes its feed to a
// push replica in the other tenant.
func TestReplicationPushesAnsibleCollectionsWithStockGalaxy(t *testing.T) {
	replicationAnsibleCollectionsJourney(t, true, false)
}

func replicationAnsibleCollectionsJourney(t *testing.T, push, installations bool) {
	galaxyCLI, err := exec.LookPath("ansible-galaxy")
	if err != nil {
		t.Fatal("stock ansible-galaxy is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "galaxy-replica", false, installations)
	defer done()
	p.pushMode = push
	const repo = "collections"
	p.replicaRepositories(repo, store.AnsibleFormat)
	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
	runs := 0
	run := func(dir, token string, args ...string) (string, error) {
		t.Helper()
		runs++
		config := filepath.Join(private, "config", strconv.Itoa(runs)+".cfg")
		base := p.base
		if token == p.replicaReader || token == p.replicaAdmin {
			base = p.rbase
		}
		write(config, "[galaxy]\nserver_list = cratectl\n\n[galaxy_server.cratectl]\nurl = "+base+"/ansible/"+repo+"/\ntoken = "+token+"\n")
		var out bytes.Buffer
		cmd := exec.Command(galaxyCLI, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(galaxyCLI) + ":/usr/bin:/bin", "HOME=" + private, "ANSIBLE_CONFIG=" + config,
			"ANSIBLE_HOME=" + filepath.Join(private, "ansible-home"), "ANSIBLE_LOCAL_TEMP=" + filepath.Join(private, "tmp"),
			"ANSIBLE_GALAXY_DISPLAY_PROGRESS=false", "ANSIBLE_NOCOLOR=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8"}
		err := cmd.Run()
		return out.String(), err
	}
	if version, err := run(private, p.sourceOwner, "--version"); err != nil {
		t.Fatal("ansible-galaxy --version", err, version)
	} else {
		t.Log("stock", strings.SplitN(version[strings.Index(version, "ansible-galaxy"):], "\n", 2)[0])
	}
	work := filepath.Join(private, "work")
	artifacts := map[string][]byte{}
	collection := func(name, dependencies, file, body string) {
		t.Helper()
		dir := filepath.Join(work, name)
		write(filepath.Join(dir, "galaxy.yml"), "namespace: demo\nname: "+name+"\nversion: 1.0.0\nreadme: README.md\nauthors:\n  - cratectl\nlicense:\n  - MIT\ndescription: replicated "+name+"\ndependencies: "+dependencies+"\n")
		write(filepath.Join(dir, "README.md"), "# demo."+name+"\n")
		write(filepath.Join(dir, "meta", "runtime.yml"), "requires_ansible: '>=2.15.0'\n")
		write(filepath.Join(dir, file), body)
		out := filepath.Join(work, "built")
		if output, err := run(dir, p.sourceOwner, "collection", "build", "--output-path", out); err != nil {
			t.Fatal("build", name, err, output)
		}
		artifact := filepath.Join(out, galaxy.FileName("demo", name, "1.0.0"))
		if output, err := run(private, p.sourceOwner, "collection", "publish", artifact); err != nil {
			t.Fatal("publish", name, err, output)
		}
		artifacts[name] = mustRead(t, artifact)
	}
	collection("words", "{}", "files/words.txt", "hello from a replica\n")
	collection("greeter", "{demo.words: '>=1.0.0'}", "files/greeting.txt", "greetings\n")
	if got := p.sync(repo); got["copied"] != 2 {
		t.Fatal("first pass", got)
	}
	installs := 0
	install := func() (string, string, error) {
		installs++
		dest := filepath.Join(private, "installed", strconv.Itoa(installs))
		out, err := run(private, p.replicaReader, "collection", "install", "-p", dest, "demo.greeter")
		return out, filepath.Join(dest, "ansible_collections", "demo"), err
	}
	out, root, err := install()
	if err != nil {
		t.Fatal("install from the replica", err, out)
	}
	if got := string(mustRead(t, filepath.Join(root, "words", "files", "words.txt"))); got != "hello from a replica\n" {
		t.Fatal("installed dependency from the replica", got)
	}
	if out, err := run(private, p.replicaAdmin, "collection", "publish", filepath.Join(work, "built", galaxy.FileName("demo", "words", "1.0.0"))); err == nil {
		t.Fatal("publish to a replica accepted", out)
	}

	// A source denial of the dependency withdraws it from the replica.
	words := galaxy.Directory + galaxy.FileName("demo", "words", "1.0.0")
	p.deny(repo, words, crypt.Digest(artifacts["words"]))
	if got := p.sync(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, _, err := install(); err == nil {
		t.Fatal("installed a collection whose dependency was withdrawn at the source", out)
	}

	// A role published at the source replicates: stock ansible-galaxy
	// installs it from the replica through a grant the replica issues, the
	// replica refuses role uploads, and a source denial withdraws it.
	role := galaxy.RolePath("demo", "base", "1.0.0")
	archive := ansibleRoleArchive(t, "base", map[string]string{"templates/base.conf": "role from a replica\n"})
	upload := func(server *Server, token string) int {
		t.Helper()
		r := httptest.NewRequest("PUT", "/ansible/"+repo+"/"+role, bytes.NewReader(archive))
		r.Header.Set("Authorization", "Token "+token)
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		return w.Code
	}
	if code := upload(p.s, p.sourceOwner); code != 201 {
		t.Fatal("publish a role at the source", code)
	}
	if got := p.sync(repo); got["copied"] != 1 {
		t.Fatal("role pass", got)
	}
	installRole := func() (string, string, error) {
		installs++
		dest := filepath.Join(private, "installed", strconv.Itoa(installs))
		out, err := run(private, p.replicaReader, "role", "install", "--roles-path", dest, "demo.base")
		return out, dest, err
	}
	out, root, err = installRole()
	if err != nil || string(mustRead(t, filepath.Join(root, "demo.base", "templates", "base.conf"))) != "role from a replica\n" {
		t.Fatal("role install from the replica", err, out)
	}
	if code := upload(p.rs, p.replicaAdmin); code == 201 {
		t.Fatal("role upload to a replica accepted")
	}
	p.deny(repo, role, crypt.Digest(archive))
	if got := p.sync(repo); got["withdrawn"] != 1 {
		t.Fatal("role denial pass", got)
	}
	if out, _, err := installRole(); err == nil {
		t.Fatal("installed a role withdrawn at the source", out)
	}
}

// ansibleRoleArchive is a role whose files sit under one top-level
// directory, as GitHub archives are.
func ansibleRoleArchive(t *testing.T, name string, files map[string]string) []byte {
	t.Helper()
	files["meta/main.yml"] = "galaxy_info:\n  role_name: " + name + "\n  namespace: demo\ndependencies: []\n"
	names := make([]string, 0, len(files))
	for file := range files {
		names = append(names, file)
	}
	slices.Sort(names)
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for _, file := range names {
		if err := w.WriteHeader(&tar.Header{Name: name + "-1.0.0/" + file, Mode: 0o644, Size: int64(len(files[file])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(files[file])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil || z.Close() != nil {
		t.Fatal("role archive", err)
	}
	return b.Bytes()
}
