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
	"ctlplne.dev/cratectl/internal/upstream"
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

// An Ansible proxy's cached collections replicate to a hosted replica (ADR
// 0197). Stock ansible-galaxy installs a collection and its dependency
// through a source-tenant proxy of a hosted origin, which caches both at
// digest-pinned paths; a replica in another tenant pulls the proxy's feed,
// which names them at their hosted paths, and stock ansible-galaxy installs
// them from the replica. A collection no client fetched through the proxy is
// not replicated, and a denial at the proxy withdraws it from the replica.
func TestReplicationPullsAnsibleProxyCollectionsWithStockGalaxy(t *testing.T) {
	galaxyCLI, err := exec.LookPath("ansible-galaxy")
	if err != nil {
		t.Fatal("stock ansible-galaxy is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "galaxy-proxy-replica", false, false)
	defer done()
	const origin, mirror, edge = "galaxy-origin", "galaxy-mirror", "galaxy-edge"
	originURL := p.base + "/ansible/" + origin + "/"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: origin, Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant"})
	p.s.UpstreamCredentials[p.source.Tenant+"/galaxy-origin"] = UpstreamCredential{Value: p.sourceOwner, AllowedURL: originURL}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: mirror, Format: store.AnsibleFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: originURL, Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "galaxy-origin"},
			// A cratectl origin marks downloads no-store.
			Cache: store.CacheSettings{FreshSeconds: 180, StaleSeconds: 120, NegativeSeconds: 20, AllowNoStore: true}}})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: edge, Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
			Source: upstream.Config{URL: p.base + "/api/v1/repositories/" + mirror + "/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}}}})
	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
	runs := 0
	run := func(server, token, dir string, args ...string) (string, error) {
		t.Helper()
		runs++
		config := filepath.Join(private, "config", strconv.Itoa(runs)+".cfg")
		write(config, "[galaxy]\nserver_list = cratectl\n\n[galaxy_server.cratectl]\nurl = "+server+"\ntoken = "+token+"\n")
		var out bytes.Buffer
		cmd := exec.Command(galaxyCLI, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(galaxyCLI) + ":/usr/bin:/bin", "HOME=" + private, "ANSIBLE_CONFIG=" + config,
			"ANSIBLE_HOME=" + filepath.Join(private, "ansible-home"), "ANSIBLE_LOCAL_TEMP=" + filepath.Join(private, "tmp"),
			"ANSIBLE_GALAXY_DISPLAY_PROGRESS=false", "ANSIBLE_NOCOLOR=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8"}
		err := cmd.Run()
		return out.String(), err
	}
	// The origin holds two collections a play needs and one it does not.
	work := filepath.Join(private, "work")
	for _, c := range []struct{ name, dependencies, file, body string }{
		{"words", "{}", "files/words.txt", "hello through a proxy replica\n"},
		{"greeter", "{demo.words: '>=1.0.0'}", "files/greeting.txt", "greetings\n"},
		{"unused", "{}", "files/unused.txt", "never fetched\n"},
	} {
		dir := filepath.Join(work, c.name)
		write(filepath.Join(dir, "galaxy.yml"), "namespace: demo\nname: "+c.name+"\nversion: 1.0.0\nreadme: README.md\nauthors:\n  - cratectl\nlicense:\n  - MIT\ndescription: proxied "+c.name+"\ndependencies: "+c.dependencies+"\n")
		write(filepath.Join(dir, "README.md"), "# demo."+c.name+"\n")
		write(filepath.Join(dir, "meta", "runtime.yml"), "requires_ansible: '>=2.15.0'\n")
		write(filepath.Join(dir, c.file), c.body)
		built := filepath.Join(work, "built")
		if out, err := run(originURL, p.sourceOwner, dir, "collection", "build", "--output-path", built); err != nil {
			t.Fatal("build", c.name, err, out)
		}
		if out, err := run(originURL, p.sourceOwner, private, "collection", "publish", filepath.Join(built, galaxy.FileName("demo", c.name, "1.0.0"))); err != nil {
			t.Fatal("publish to the origin", c.name, err, out)
		}
	}
	installs := 0
	install := func(server, token, collection string) (string, string, error) {
		installs++
		dest := filepath.Join(private, "installed", strconv.Itoa(installs))
		out, err := run(server, token, private, "collection", "install", "-p", dest, collection)
		return out, filepath.Join(dest, "ansible_collections", "demo"), err
	}
	// Stock ansible-galaxy fills the proxy's cache with greeter and words.
	if out, _, err := install(p.base+"/ansible/"+mirror+"/", p.sourceOwner, "demo.greeter"); err != nil {
		t.Fatal("install through the proxy", err, out)
	}
	if got := p.replicate(edge); got["copied"] != 2 {
		t.Fatal("first pass copies the two cached collections", got)
	}
	edgeURL := p.rbase + "/ansible/" + edge + "/"
	out, root, err := install(edgeURL, p.replicaReader, "demo.greeter")
	if err != nil || string(mustRead(t, filepath.Join(root, "words", "files", "words.txt"))) != "hello through a proxy replica\n" {
		t.Fatal("install from the replica", err, out)
	}
	if out, _, err := install(edgeURL, p.replicaReader, "demo.unused"); err == nil {
		t.Fatal("a collection no client fetched through the proxy reached the replica", out)
	}
	for path := range p.artifacts(mirror) {
		if !strings.HasPrefix(path, galaxy.Directory) {
			t.Fatal("the proxy's feed names a path a hosted repository would not serve", path)
		}
	}
	// A denial at the proxy withdraws the collection from the replica.
	file := galaxy.FileName("demo", "words", "1.0.0")
	digest := p.artifacts(mirror)[galaxy.Directory+file]
	if digest == "" {
		t.Fatal("the proxy's feed lacks the cached words collection", p.artifacts(mirror))
	}
	p.deny(mirror, "sha256/"+digest+"/"+file, digest)
	if got := p.replicate(edge); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, _, err := install(edgeURL, p.replicaReader, "demo.greeter"); err == nil {
		t.Fatal("installed a collection whose dependency was denied at the proxy", out)
	}
}

// An Ansible group's owned collections replicate to a hosted replica (ADR
// 0202). Both hosted members of a source-tenant group publish demo.words and
// demo.greeter with different bytes. The group owns demo.words by its explicit
// namespace owner, the second member, and demo.greeter by its first holder,
// the first member; demo.extras lives only in the second. A replica in another
// tenant pulls the group's feed, which names exactly the owners' collections,
// read one entry a page as well as whole, and stock ansible-galaxy installs
// the owners' bytes from the replica. A denial at an owner withdraws its
// collection from the replica.
func TestReplicationPullsAnsibleGroupCollectionsWithStockGalaxy(t *testing.T) {
	galaxyCLI, err := exec.LookPath("ansible-galaxy")
	if err != nil {
		t.Fatal("stock ansible-galaxy is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "galaxy-group-replica", false, false)
	defer done()
	const team, shared, group, edge = "galaxy-team", "galaxy-shared", "galaxy-all", "galaxy-edge"
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: team, Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: shared, Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: group, Format: store.AnsibleFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{team, shared}, NamespaceOwners: map[string]string{"demo/words/": shared}}})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: edge, Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
			Source: upstream.Config{URL: p.base + "/api/v1/repositories/" + group + "/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}}}})
	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
	runs := 0
	run := func(server, token, dir string, args ...string) (string, error) {
		t.Helper()
		runs++
		config := filepath.Join(private, "config", strconv.Itoa(runs)+".cfg")
		write(config, "[galaxy]\nserver_list = cratectl\n\n[galaxy_server.cratectl]\nurl = "+server+"\ntoken = "+token+"\n")
		var out bytes.Buffer
		cmd := exec.Command(galaxyCLI, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(galaxyCLI) + ":/usr/bin:/bin", "HOME=" + private, "ANSIBLE_CONFIG=" + config,
			"ANSIBLE_HOME=" + filepath.Join(private, "ansible-home"), "ANSIBLE_LOCAL_TEMP=" + filepath.Join(private, "tmp"),
			"ANSIBLE_GALAXY_DISPLAY_PROGRESS=false", "ANSIBLE_NOCOLOR=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8"}
		err := cmd.Run()
		return out.String(), err
	}
	// Each member publishes its own bytes; only the owners' reach the replica.
	for _, c := range []struct{ member, name, dependencies, file, body string }{
		{team, "words", "{}", "files/words.txt", "hello from a shadowed copy\n"},
		{team, "greeter", "{demo.words: '>=1.0.0'}", "files/greeting.txt", "greetings from the first holder\n"},
		{shared, "words", "{}", "files/words.txt", "hello from the namespace owner\n"},
		{shared, "greeter", "{}", "files/greeting.txt", "a shadowed greeter\n"},
		{shared, "extras", "{}", "files/extras.txt", "extras\n"},
	} {
		server := p.base + "/ansible/" + c.member + "/"
		dir := filepath.Join(private, "work", c.member, c.name)
		write(filepath.Join(dir, "galaxy.yml"), "namespace: demo\nname: "+c.name+"\nversion: 1.0.0\nreadme: README.md\nauthors:\n  - cratectl\nlicense:\n  - MIT\ndescription: "+c.name+" in "+c.member+"\ndependencies: "+c.dependencies+"\n")
		write(filepath.Join(dir, "README.md"), "# demo."+c.name+"\n")
		write(filepath.Join(dir, "meta", "runtime.yml"), "requires_ansible: '>=2.15.0'\n")
		write(filepath.Join(dir, c.file), c.body)
		built := filepath.Join(private, "built", c.member)
		if out, err := run(server, p.sourceOwner, dir, "collection", "build", "--output-path", built); err != nil {
			t.Fatal("build", c.member, c.name, err, out)
		}
		if out, err := run(server, p.sourceOwner, private, "collection", "publish", filepath.Join(built, galaxy.FileName("demo", c.name, "1.0.0"))); err != nil {
			t.Fatal("publish to a member", c.member, c.name, err, out)
		}
	}
	installs := 0
	install := func(server, token, collection string) (string, string, error) {
		installs++
		dest := filepath.Join(private, "installed", strconv.Itoa(installs))
		out, err := run(server, token, private, "collection", "install", "-p", dest, collection)
		return out, filepath.Join(dest, "ansible_collections", "demo"), err
	}
	// The group's feed names the owners' collections only, whole or a page at
	// a time across paths both members hold.
	words, greeter, extras := galaxy.Directory+galaxy.FileName("demo", "words", "1.0.0"), galaxy.Directory+galaxy.FileName("demo", "greeter", "1.0.0"),
		galaxy.Directory+galaxy.FileName("demo", "extras", "1.0.0")
	teamFiles, sharedFiles := p.artifacts(team), p.artifacts(shared)
	if teamFiles[words] == sharedFiles[words] || teamFiles[greeter] == sharedFiles[greeter] {
		t.Fatal("the members' collections were meant to differ", teamFiles, sharedFiles)
	}
	owned := map[string]string{extras: sharedFiles[extras], greeter: teamFiles[greeter], words: sharedFiles[words]}
	whole, paged := p.feedPages(group, store.ReplicationPageLimit), p.feedPages(group, 1)
	if len(whole) != 3 || len(paged) != 3 {
		t.Fatal("the group's feed does not name the three owned collections", whole, paged)
	}
	for n, e := range whole {
		if e.State != "present" || owned[e.Path] == "" || e.Digest != owned[e.Path] || paged[n].Path != e.Path || paged[n].Digest != e.Digest {
			t.Fatal("the group's feed names a collection its owner does not hold", n, e, paged[n], owned)
		}
	}
	if got := p.replicate(edge); got["copied"] != 3 {
		t.Fatal("first pass copies the owners' three collections", got)
	}
	edgeURL := p.rbase + "/ansible/" + edge + "/"
	out, root, err := install(edgeURL, p.replicaReader, "demo.greeter")
	if err != nil || string(mustRead(t, filepath.Join(root, "words", "files", "words.txt"))) != "hello from the namespace owner\n" ||
		string(mustRead(t, filepath.Join(root, "greeter", "files", "greeting.txt"))) != "greetings from the first holder\n" {
		t.Fatal("install from the replica of the group", err, out)
	}
	if out, root, err := install(edgeURL, p.replicaReader, "demo.extras"); err != nil || string(mustRead(t, filepath.Join(root, "extras", "files", "extras.txt"))) != "extras\n" {
		t.Fatal("install a collection only the second member holds from the replica", err, out)
	}
	if got := p.replicate(edge); got["copied"] != 0 || got["unchanged"] != 3 {
		t.Fatal("a second pass changed the replica", got)
	}
	// A denial at the owner withdraws its collection from the replica.
	p.deny(shared, words, sharedFiles[words])
	if got := p.replicate(edge); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, _, err := install(edgeURL, p.replicaReader, "demo.greeter"); err == nil {
		t.Fatal("installed a collection whose dependency was denied at its owner", out)
	}
}
