//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// aptClientImage is Debian 13 (multi-architecture index), whose stock
// dpkg-deb, gpg and apt build, sign and install the fixtures. The base
// package's members are xz-compressed (dpkg's default) and the hello
// package's zstd-compressed.
const aptClientImage = "docker.io/library/debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"

const aptFixtures = `set -e
mkdir -p /fx/base/DEBIAN /fx/base/usr/share/cratectl-apt-base /fx/hello/DEBIAN /fx/hello/usr/bin /fx/hello-old/DEBIAN /fx/hello-old/usr/bin
cat > /fx/base/DEBIAN/control <<'C'
Package: cratectl-apt-base
Version: 1.0-1
Architecture: all
Maintainer: cratectl fixtures <fixtures@example.com>
Description: Base fixture for cratectl APT repositories
C
echo base > /fx/base/usr/share/cratectl-apt-base/base.txt
cat > /fx/hello/DEBIAN/control <<'C'
Package: cratectl-apt-hello
Version: 2.0-1
Architecture: all
Depends: cratectl-apt-base (>= 1.0)
Maintainer: cratectl fixtures <fixtures@example.com>
Description: Hello fixture for cratectl APT repositories
C
printf '#!/bin/sh\necho Hello from a governed APT repository\n' > /fx/hello/usr/bin/cratectl-apt-hello
chmod 755 /fx/hello/usr/bin/cratectl-apt-hello
cat > /fx/hello-old/DEBIAN/control <<'C'
Package: cratectl-apt-hello
Version: 1.0-1
Architecture: all
Depends: cratectl-apt-base (>= 1.0)
Maintainer: cratectl fixtures <fixtures@example.com>
Description: Hello fixture for cratectl APT repositories
C
printf '#!/bin/sh\necho Hello 1.0 from a governed APT repository\n' > /fx/hello-old/usr/bin/cratectl-apt-hello
chmod 755 /fx/hello-old/usr/bin/cratectl-apt-hello
dpkg-deb --root-owner-group -Zxz --build /fx/base /fx/cratectl-apt-base.deb >/dev/null
dpkg-deb --root-owner-group -Zxz --build /fx/hello-old /fx/cratectl-apt-hello-1.0.deb >/dev/null
dpkg-deb --root-owner-group -Zzstd --build /fx/hello /fx/cratectl-apt-hello.deb >/dev/null
for name in signer other; do
cat > /tmp/$name.batch <<KEY
%no-protection
Key-Type: RSA
Key-Length: 3072
Name-Real: cratectl $name
Name-Email: $name@example.com
Expire-Date: 0
%commit
KEY
gpg --batch --quiet --gen-key /tmp/$name.batch
done
gpg --export signer@example.com > /opt/signer.gpg
rm -f /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list
apt-get --version | head -1
`

type aptClient struct {
	t                *testing.T
	docker, name     string
	private, baseURL string
	issued           map[string]time.Time
}

// startAPTClient starts a Debian client container that reaches the test
// server as example.com, builds the fixtures with stock dpkg-deb and makes
// two gpg keys, and copies the fixtures to the returned directory. The
// container stops when the test ends.
func startAPTClient(t *testing.T, docker string, p *replicationPair) (*aptClient, string) {
	t.Helper()
	return startAPTClientAt(t, docker, strings.Replace(p.base, "127.0.0.1", "example.com", 1), p.caFile)
}

// startAPTClientAt does the same for a server at baseURL, whose certificate
// caFile vouches for unless it is empty.
func startAPTClientAt(t *testing.T, docker, baseURL, caFile string) (*aptClient, string) {
	t.Helper()
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	c := &aptClient{t: t, docker: docker, name: "cratectl-apt-" + strings.ToLower(token[:10]), private: t.TempDir(), baseURL: baseURL, issued: map[string]time.Time{}}
	if strings.TrimSpace(c.docker2(true, "images", "-q", aptClientImage)) == "" {
		c.docker2(true, "pull", aptClientImage)
	}
	c.docker2(true, "run", "--detach", "--rm", "--name", c.name, "--add-host", "example.com:host-gateway", aptClientImage, "sleep", "1800")
	t.Cleanup(func() { exec.Command(docker, "stop", "--time", "1", c.name).Run() })
	if caFile != "" {
		c.docker2(true, "cp", caFile, c.name+":/opt/ca.pem")
	}
	// Package mirrors fail transiently; retry and require the tool.
	out, err := c.exec("for attempt in 1 2 3; do apt-get -q update >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get -y -q install gnupg >/dev/null 2>&1; command -v gpg >/dev/null && break; sleep 5; done; command -v gpg >/dev/null && " + aptFixtures)
	if err != nil {
		t.Fatal("building fixtures", err, out)
	}
	t.Log(out)
	built := filepath.Join(c.private, "fx")
	c.docker2(true, "cp", c.name+":/fx", built)
	return c, built
}

// sign has the administrator sign a repository's current flat index with
// the named key inside the container and publish the InRelease. Each
// replacement is issued after the one it replaces.
func (c *aptClient) sign(p *replicationPair, repo, key string) int {
	c.t.Helper()
	return c.signWith(repo, key, func(method, path string, body []byte) (int, []byte) {
		w := mavenHTTP(c.t, p.s, p.sourceOwner, method, path, string(body))
		return w.Code, w.Body.Bytes()
	})
}

// signWith does the same through any way to reach the server.
func (c *aptClient) signWith(repo, key string, send func(method, path string, body []byte) (int, []byte)) int {
	t := c.t
	t.Helper()
	var release strings.Builder
	now := time.Now().UTC()
	date := now.Add(-5 * time.Second).Truncate(time.Second)
	if last, ok := c.issued[repo]; ok && !date.After(last) {
		date = last.Add(time.Second)
	}
	c.issued[repo] = date
	release.WriteString("Origin: cratectl\nLabel: " + repo + "\nDate: " + date.Format(time.RFC1123) + "\nValid-Until: " + now.Add(time.Hour).Format(time.RFC1123) + "\nSHA256:\n")
	for _, name := range []string{"Packages", "Packages.gz"} {
		code, index := send("GET", "/apt/"+repo+"/"+name, nil)
		if code != 200 {
			t.Fatal("index", repo, name, code, string(index))
		}
		release.WriteString(" " + crypt.Digest(index) + " " + strconv.Itoa(len(index)) + " " + name + "\n")
	}
	local := filepath.Join(c.private, "Release")
	os.WriteFile(local, []byte(release.String()), 0600)
	c.docker2(true, "cp", local, c.name+":/tmp/Release")
	if out, err := c.exec("rm -f /tmp/InRelease && gpg --batch --yes --quiet --digest-algo SHA256 -u " + key + "@example.com --clearsign -o /tmp/InRelease /tmp/Release"); err != nil {
		t.Fatal("sign", err, out)
	}
	c.docker2(true, "cp", c.name+":/tmp/InRelease", filepath.Join(c.private, "InRelease"))
	signed, _ := os.ReadFile(filepath.Join(c.private, "InRelease"))
	code, _ := send("PUT", "/apt/"+repo+"/InRelease", signed)
	return code
}

func (c *aptClient) docker2(want bool, args ...string) string {
	c.t.Helper()
	var out bytes.Buffer
	cmd := exec.Command(c.docker, args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); (err == nil) != want {
		c.t.Fatal("docker", args[:min(len(args), 3)], err, out.String())
	}
	return out.String()
}

func (c *aptClient) exec(script string) (string, error) {
	var out bytes.Buffer
	cmd := exec.Command(c.docker, "exec", c.name, "sh", "-c", script)
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

// available updates apt's lists from the named repositories and shows pkg;
// it fails when no repository offers it.
func (c *aptClient) available(token, pkg string, repos ...string) (string, error) {
	c.t.Helper()
	c.configure(token, repos...)
	return c.exec(`chmod 600 /etc/apt/auth.conf.d/cratectl.conf; chmod 644 /opt/ca.pem /opt/signer.gpg;
rm -rf /var/lib/apt/lists/*; apt-get -q update 2>&1 && apt-cache show ` + pkg + ` 2>&1`)
}

// configure points apt at the named repositories with the token.
func (c *aptClient) configure(token string, repos ...string) {
	c.t.Helper()
	u, err := url.Parse(c.baseURL)
	if err != nil {
		c.t.Fatal(err)
	}
	// apt gives a credential to a plain HTTP server only if its entry says so.
	machine := u.Host
	if u.Scheme == "http" {
		machine = "http://" + u.Host
	}
	var sources strings.Builder
	for _, repo := range repos {
		sources.WriteString("deb [signed-by=/opt/signer.gpg] " + c.baseURL + "/apt/" + repo + "/ ./\n")
	}
	files := map[string]string{"/etc/apt/sources.list.d/cratectl.list": sources.String(),
		"/etc/apt/auth.conf.d/cratectl.conf": "machine " + machine + " login token password " + token + "\n",
		"/etc/apt/apt.conf.d/99cratectl":     "Acquire::https::CaInfo \"/opt/ca.pem\";\n"}
	for target, content := range files {
		local := filepath.Join(c.private, filepath.Base(target))
		if err := os.WriteFile(local, []byte(content), 0600); err != nil {
			c.t.Fatal(err)
		}
		c.docker2(true, "cp", local, c.name+":"+target)
	}
}

// install points apt at the named repositories with the token, then
// installs pkg from them after purging earlier fixture installations.
func (c *aptClient) install(token, pkg string, repos ...string) (string, error) {
	c.t.Helper()
	c.configure(token, repos...)
	return c.exec(`chmod 600 /etc/apt/auth.conf.d/cratectl.conf; chmod 644 /opt/ca.pem /opt/signer.gpg; dpkg --purge cratectl-apt-hello cratectl-apt-base >/dev/null 2>&1;
rm -rf /var/lib/apt/lists/*; apt-get -q update 2>&1 && apt-get -y -q install --no-install-recommends ` + pkg + ` 2>&1 && cratectl-apt-hello`)
}

// Stock dpkg-deb, gpg and apt use hosted and group APT repositories whose
// InRelease each tenant administrator signs with their own key: apt installs
// a package and its dependency through a group, which keeps a package its
// owning member denies out of its index rather than listing a lower member's
// copy; apt refuses a Release signed by another key and bad credentials, installs from replicas in another tenant,
// honours a restricted repository's grant and revocation, and a denial or
// retirement fences the signed Release until it is re-signed without the
// package; restoring and re-signing installs it again, search hides the
// denied package, and a keep-one retention policy leaves only the newest
// version installable until a restore.
func TestAPTGovernanceWithStockAPT(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run apt; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "apt-other", true)
	defer done()
	ctx := context.Background()
	p.repositories("apt-a", "apt")
	p.repositories("apt-b", "apt")
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "apt-all", Format: "apt", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"apt-a", "apt-b"}}})
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "apt-private", Format: "apt", Mode: "hosted", Access: "restricted"})

	c, built := startAPTClient(t, docker, p)
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(built, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	base, hello := read("cratectl-apt-base.deb"), read("cratectl-apt-hello.deb")
	basePath, helloPath := "pool/cratectl-apt-base/1.0-1/all/cratectl-apt-base.deb", "pool/cratectl-apt-hello/2.0-1/all/cratectl-apt-hello.deb"
	// Stock dpkg-deb wrote xz and zstd control members.
	if !bytes.Contains(base, []byte("control.tar.xz")) || !bytes.Contains(hello, []byte("control.tar.zst")) {
		t.Fatal("the fixtures do not carry xz and zstd control members")
	}
	for _, f := range []struct {
		repo, path string
		body       []byte
	}{{"apt-b", basePath, base}, {"apt-a", helloPath, hello}, {"apt-private", basePath, base}, {"apt-private", helloPath, hello}} {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/apt/"+f.repo+"/"+f.path, string(f.body)); w.Code != 201 {
			t.Fatal("publish", f.repo, f.path, w.Code, w.Body.String())
		}
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/apt/apt-all/"+basePath, string(base)); w.Code != 405 {
		t.Fatal("a group accepted a publication", w.Code)
	}
	sign := func(repo, key string) int { t.Helper(); return c.sign(p, repo, key) }
	for _, repo := range []string{"apt-a", "apt-b", "apt-private"} {
		if code := sign(repo, "signer"); code != 201 {
			t.Fatal("sign", repo, code)
		}
	}
	// A Release signed by a key apt does not trust is refused.
	if code := sign("apt-all", "other"); code != 201 {
		t.Fatal("sign group with the other key", code)
	}
	reader := provisionReader(t, p, "apt-consumer")
	if out, err := c.install(reader, "cratectl-apt-hello", "apt-all"); err == nil || !strings.Contains(out, "OpenPGP signature verification failed") {
		t.Fatal("apt trusted a Release signed by another key", err, out)
	}
	if code := sign("apt-all", "signer"); code != 201 {
		t.Fatal("sign group", code)
	}
	if out, err := c.install(reader, "cratectl-apt-hello", "apt-all"); err != nil || !strings.Contains(out, "Hello from a governed APT repository") {
		t.Fatal("apt install through the group", err, out)
	}
	if out, err := c.install("not-a-valid-token-for-this-registry", "cratectl-apt-hello", "apt-all"); err == nil || !strings.Contains(out, "401") {
		t.Fatal("apt installed without a valid credential", err, out)
	}

	// Replicas in another tenant re-inspect every package and serve the
	// source's signed InRelease while their indexes match it.
	if got := p.replicate("apt-a"); got["copied"] != 2 {
		t.Fatal("replication apt-a", got)
	}
	if got := p.replicate("apt-b"); got["copied"] != 2 {
		t.Fatal("replication apt-b", got)
	}
	if out, err := c.install(p.replicaReader, "cratectl-apt-hello", "apt-a", "apt-b"); err != nil || !strings.Contains(out, "Hello from a governed APT repository") {
		t.Fatal("apt install from the replicas", err, out)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/apt/apt-a/"+basePath, string(base)); w.Code < 400 {
		t.Fatal("the replica accepted a publication", w.Code)
	}

	// A restricted repository serves apt only to granted readers.
	secure := provisionReader(t, p, "apt-secure")
	if out, err := c.install(secure, "cratectl-apt-hello", "apt-private"); err == nil {
		t.Fatal("an ungranted reader installed", out)
	}
	grant := func(read bool, key string) {
		t.Helper()
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/repositories/apt-private/grants", `{"actor": "apt-secure", "read": `+map[bool]string{true: "true", false: "false"}[read]+`, "write": false}`, "Idempotency-Key", key); w.Code != 200 {
			t.Fatal("grant", w.Code, w.Body.String())
		}
	}
	grant(true, "apt-grant")
	if out, err := c.install(secure, "cratectl-apt-hello", "apt-private"); err != nil || !strings.Contains(out, "Hello from a governed APT repository") {
		t.Fatal("granted install", err, out)
	}
	grant(false, "apt-revoke")
	if out, err := c.install(secure, "cratectl-apt-hello", "apt-private"); err == nil {
		t.Fatal("installed after revocation", out)
	}
	grant(true, "apt-regrant")

	// The first member holding a pool file owns it through the group:
	// apt-b's copy of hello is not listed while apt-a holds it, so a denial
	// at apt-a withdraws hello from the group rather than releasing it to
	// apt-b (ADR 0094).
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/apt/apt-b/"+helloPath, string(hello)); w.Code != 201 {
		t.Fatal("publish hello to the second member", w.Code, w.Body.String())
	}
	if code := sign("apt-b", "signer"); code != 201 {
		t.Fatal("sign the second member", code)
	}
	if out, err := c.available(reader, "cratectl-apt-hello", "apt-all"); err != nil || !strings.Contains(out, "Package: cratectl-apt-hello") {
		t.Fatal("apt-cache show through the group", err, out)
	}
	// A denial fences the group's signed Release until it is re-signed
	// without the package.
	p.deny("apt-a", helloPath, crypt.Digest(hello))
	if w := mavenHTTP(t, p.s, reader, "GET", "/apt/apt-all/InRelease", ""); w.Code != 409 {
		t.Fatal("a Release naming a denied package was served", w.Code)
	}
	if code := sign("apt-all", "signer"); code != 201 {
		t.Fatal("re-sign group", code)
	}
	if out, err := c.install(reader, "cratectl-apt-hello", "apt-all"); err == nil || !strings.Contains(out, "cratectl-apt-hello") {
		t.Fatal("apt installed a denied package", err, out)
	}
	if out, err := c.available(reader, "cratectl-apt-hello", "apt-all"); err == nil || strings.Contains(out, "Package: cratectl-apt-hello") {
		t.Fatal("the group listed the second member's copy of a package its owner denies", err, out)
	}
	if out, err := c.available(reader, "cratectl-apt-hello", "apt-b"); err != nil || !strings.Contains(out, "Package: cratectl-apt-hello") {
		t.Fatal("apt-cache show of the second member's own copy", err, out)
	}
	w := mavenHTTP(t, p.s, secure, "GET", "/api/v1/search?q=cratectl-apt-hello", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), `"repository":"apt-a"`) || !strings.Contains(w.Body.String(), "apt-private") {
		t.Fatal("search", w.Code, w.Body.String())
	}

	// Lifecycle: retiring fences the Release; re-signing serves an index
	// without the package; restoring and re-signing installs it again.
	state, err := p.s.DB.ArtifactState(ctx, p.source, "apt-private", helloPath)
	if err != nil {
		t.Fatal(err)
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	endpoint := "/api/v1/repositories/apt-private/artifacts/lifecycle"
	input := store.ArtifactStateRequest{Path: helloPath, Digest: crypt.Digest(hello), Action: "delete", ExpectedRevision: state.Revision, Reason: "Retire the fixture package"}
	if w := api("PUT", endpoint, input, "apt-delete"); w.Code != 200 {
		t.Fatal("retire", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, secure, "GET", "/apt/apt-private/InRelease", ""); w.Code != 409 {
		t.Fatal("a Release naming a retired package was served", w.Code)
	}
	if code := sign("apt-private", "signer"); code != 201 {
		t.Fatal("re-sign after retirement", code)
	}
	if out, err := c.install(secure, "cratectl-apt-hello", "apt-private"); err == nil {
		t.Fatal("apt installed a retired package", out)
	}
	state, err = p.s.DB.ArtifactState(ctx, p.source, "apt-private", helloPath)
	if err != nil || !state.Deleted {
		t.Fatal("retirement state", state, err)
	}
	input.Action, input.ExpectedRevision, input.Reason = "restore", state.Revision, "Return the fixture package"
	if w := api("PUT", endpoint, input, "apt-restore"); w.Code != 200 {
		t.Fatal("restore", w.Code, w.Body.String())
	}
	if code := sign("apt-private", "signer"); code != 201 {
		t.Fatal("re-sign after restore", code)
	}
	if out, err := c.install(secure, "cratectl-apt-hello", "apt-private"); err != nil || !strings.Contains(out, "Hello from a governed APT repository") {
		t.Fatal("install after restore", err, out)
	}
	// Retention keeps each package's newest version per architecture (ADR
	// 0204): the older hello leaves the re-signed index, and apt cannot
	// install it, until it is restored.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "apt-retained", Format: "apt", Mode: "hosted", Access: "tenant"})
	oldPath := "pool/cratectl-apt-hello/1.0-1/all/cratectl-apt-hello.deb"
	for _, f := range []struct {
		path string
		body []byte
	}{{basePath, base}, {oldPath, read("cratectl-apt-hello-1.0.deb")}, {helloPath, hello}} {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/apt/apt-retained/"+f.path, string(f.body)); w.Code != 201 {
			t.Fatal("publish", f.path, w.Code, w.Body.String())
		}
	}
	if code := sign("apt-retained", "signer"); code != 201 {
		t.Fatal("sign the retained repository", code)
	}
	if out, err := c.install(reader, "cratectl-apt-hello=1.0-1", "apt-retained"); err != nil || !strings.Contains(out, "Hello 1.0 from a governed APT repository") {
		t.Fatal("apt install of the older version", err, out)
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, "apt-retained", 1)
	if progress["retired"] != int64(1) || items[oldPath].Status != "eligible" || items[helloPath].Status != "newest" || items[basePath].Status != "newest" {
		t.Fatal("package retention", progress, items)
	}
	if w := mavenHTTP(t, p.s, reader, "GET", "/apt/apt-retained/InRelease", ""); w.Code != 409 {
		t.Fatal("a Release naming a retired package was served", w.Code)
	}
	if code := sign("apt-retained", "signer"); code != 201 {
		t.Fatal("re-sign after retention", code)
	}
	if out, err := c.install(reader, "cratectl-apt-hello=1.0-1", "apt-retained"); err == nil {
		t.Fatal("apt installed a retired version", out)
	}
	if out, err := c.install(reader, "cratectl-apt-hello", "apt-retained"); err != nil || !strings.Contains(out, "Hello from a governed APT repository") {
		t.Fatal("apt install of the kept version", err, out)
	}
	restoreRetired(t, p.s, p.sourceOwner, "apt-retained", items[oldPath])
	if code := sign("apt-retained", "signer"); code != 201 {
		t.Fatal("re-sign after the restore", code)
	}
	if out, err := c.install(reader, "cratectl-apt-hello=1.0-1", "apt-retained"); err != nil || !strings.Contains(out, "Hello 1.0 from a governed APT repository") {
		t.Fatal("apt install of the restored version", err, out)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "GET", "/apt/apt-private/InRelease", ""); w.Code != 404 {
		t.Fatal("another tenant read the repository", w.Code)
	}
}

// Stock apt installs through an APT proxy of another tenant's hosted
// repository and verifies the upstream's own signature: the proxy caches
// InRelease, the indexes it names and the packages, refuses publication and
// an index InRelease does not name, and a denial in the proxy's tenant
// refuses the package download until it is lifted.
func TestAPTProxyWithStockAPT(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run apt; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "apt-proxy-other", true)
	defer done()
	ctx := context.Background()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "apt-up", Format: "apt", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "apt-proxy", Format: "apt", Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: p.base + "/apt/apt-up/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-apt"},
			Cache: store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	c, built := startAPTClient(t, docker, p)
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(built, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	base, hello := read("cratectl-apt-base.deb"), read("cratectl-apt-hello.deb")
	helloPath := "pool/cratectl-apt-hello/2.0-1/all/cratectl-apt-hello.deb"
	for path, body := range map[string][]byte{"pool/cratectl-apt-base/1.0-1/all/cratectl-apt-base.deb": base, helloPath: hello} {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/apt/apt-up/"+path, string(body)); w.Code != 201 {
			t.Fatal("publish upstream", path, w.Code, w.Body.String())
		}
	}
	if code := c.sign(p, "apt-up", "signer"); code != 201 {
		t.Fatal("sign upstream", code)
	}
	if out, err := c.install(p.replicaReader, "cratectl-apt-hello", "apt-proxy"); err != nil || !strings.Contains(out, "Hello from a governed APT repository") {
		t.Fatal("apt install through the proxy", err, out)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/apt/apt-proxy/"+helloPath, string(hello)); w.Code != 405 {
		t.Fatal("the proxy accepted a publication", w.Code)
	}
	cached := 0
	for _, path := range []string{"InRelease", "pool/cratectl-apt-base/1.0-1/all/cratectl-apt-base.deb", helloPath} {
		if _, err := p.s.DB.ArtifactState(ctx, p.replica, "apt-proxy", path); err == nil {
			cached++
		}
	}
	if cached != 3 {
		t.Fatal("proxy cache", cached)
	}
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/apt/apt-proxy/Sources.gz", ""); w.Code != 404 {
		t.Fatal("an index the InRelease does not name was served", w.Code)
	}
	if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.replica, "apt-proxy", helloPath, crypt.Digest(hello), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if out, err := c.install(p.replicaReader, "cratectl-apt-hello", "apt-proxy"); err == nil {
		t.Fatal("apt installed a denied proxied package", out)
	}
	if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.replica, "apt-proxy", helloPath, crypt.Digest(hello), "allowed")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if out, err := c.install(p.replicaReader, "cratectl-apt-hello", "apt-proxy"); err != nil || !strings.Contains(out, "Hello from a governed APT repository") {
		t.Fatal("apt install after the denial was lifted", err, out)
	}
	// A proxy that keeps nothing fresh installs from revalidated release
	// files, and with its source offline from its stale window.
	staleWindowCheck(t, p, "apt-proxy", func(name string) {
		if out, err := c.install(p.replicaReader, "cratectl-apt-hello", name); err != nil || !strings.Contains(out, "Hello from a governed APT repository") {
			t.Fatal("apt install through a never-fresh proxy", name, err, out)
		}
	})
}

// Stock apt installs jq and its dependency from the public Debian trixie
// main archive through a cratectl APT proxy, verifying the archive's own
// InRelease signature with the image's Debian keyring; the proxy admits the
// package index only with the digest that InRelease names, caches the
// release, the index and the packages, and a denial of the cached jq
// package refuses it until the denial is lifted.
func TestAPTProxyOfThePublicDebianArchiveWithStockAPT(t *testing.T) {
	if publicJourney(t) {
		return
	}
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run apt; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "apt-public-other", true)
	defer done()
	// Debian's package indexes exceed the harness's 1 MiB object limit.
	blobs, err := blob.New(t.TempDir(), 256<<20)
	if err != nil {
		t.Fatal(err)
	}
	p.s.Blobs = blobs
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "debian-main", Format: "apt", Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: "https://deb.debian.org/debian/", Networks: []string{"0.0.0.0/0", "::/0"}},
			Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}})
	c, _ := startAPTClient(t, docker, p)
	u, err := url.Parse(c.baseURL)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"/etc/apt/sources.list.d/cratectl.list": "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] " + c.baseURL + "/apt/debian-main trixie main\n",
		"/etc/apt/auth.conf.d/cratectl.conf":    "machine " + u.Host + " login token password " + p.sourceOwner + "\n",
		"/etc/apt/apt.conf.d/99cratectl":        "Acquire::https::CaInfo \"/opt/ca.pem\";\n",
	}
	for target, content := range files {
		local := filepath.Join(c.private, "public-"+filepath.Base(target))
		if err := os.WriteFile(local, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		c.docker2(true, "cp", local, c.name+":"+target)
	}
	install := func() (string, error) {
		var out string
		var err error
		for attempt := 0; attempt < 3; attempt++ {
			out, err = c.exec(`chmod 600 /etc/apt/auth.conf.d/cratectl.conf; chmod 644 /opt/ca.pem; dpkg --purge jq libjq1 libonig5 >/dev/null 2>&1;
rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb; apt-get -q update 2>&1 && apt-get -y -q install --no-install-recommends jq 2>&1 && jq --version`)
			if err == nil || strings.Contains(out, "403") {
				break
			}
		}
		return out, err
	}
	if out, err := install(); err != nil || !strings.Contains(out, "jq-") {
		t.Fatal("apt install jq through the public proxy", err, out)
	}
	w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/repositories/debian-main/artifacts?limit=200&metadata=omit", "")
	var listing struct {
		Items []struct{ Path, Digest string }
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &listing) != nil {
		t.Fatal("proxy listing", w.Code, w.Body.String())
	}
	var jq struct{ Path, Digest string }
	release, index := false, false
	for _, item := range listing.Items {
		switch {
		case item.Path == "dists/trixie/InRelease":
			release = true
		case strings.HasPrefix(item.Path, "dists/trixie/main/binary-"):
			index = true
		case strings.HasPrefix(item.Path, "pool/main/j/jq/jq_") && strings.HasSuffix(item.Path, ".deb"):
			jq = item
		}
	}
	if !release || !index || jq.Path == "" {
		t.Fatal("the proxy did not cache the release, the index and jq", listing.Items)
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	decide := func(decision, key string) {
		t.Helper()
		if w := api("PUT", "/api/v1/repositories/debian-main/decisions", map[string]any{"path": jq.Path, "digest": jq.Digest, "decision": decision}, key); w.Code != 200 {
			t.Fatal("decision", decision, w.Code, w.Body.String())
		}
	}
	decide("denied", "apt-public-deny")
	if out, err := install(); err == nil {
		t.Fatal("apt installed a denied cached package", out)
	}
	decide("allowed", "apt-public-allow")
	if out, err := install(); err != nil || !strings.Contains(out, "jq-") {
		t.Fatal("apt install jq after the denial was lifted", err, out)
	}
}

// The APT template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: in a Debian container trusting
// the operator's CA, apt installs a signed repository's package through the
// deb822 source and the scoped auth.conf entry the template gives, with the
// publisher's keyring and a reader's token.
func TestClientConfigurationAPTTemplateWorksWithStockAPT(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run apt; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "apt-template-other", true)
	defer done()
	p.s.PublicURL = strings.Replace(p.base, "127.0.0.1", "example.com", 1)
	const repo = "apt-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "apt", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "template-reader")
	var copied struct {
		Templates map[string]string
		Errors    []string
		Page      string
	}
	if err := json.Unmarshal(runBrowserScript(t, clientTemplatesBrowserScript, p.base, p.sourceOwner, repo), &copied); err != nil {
		t.Fatal(err)
	}
	template := copied.Templates[repo]
	if len(copied.Errors) != 0 || strings.Contains(copied.Page, p.sourceOwner) || strings.Contains(template, p.sourceOwner) || strings.Contains(template, reader) {
		t.Fatal("copied template", template, copied.Errors)
	}
	t.Logf("%s template:\n%s", repo, template)
	source, auth, ok := strings.Cut(template, "\n\n# Trust the registry CA")
	if !ok {
		t.Fatal("the APT template lost its auth.conf section", template)
	}
	_, source, _ = strings.Cut(source, "\n")
	_, auth, _ = strings.Cut(auth, "\n")
	if !strings.HasPrefix(source, "Types: deb") || !strings.HasPrefix(auth, "machine ") || !strings.Contains(source, "/private/path/signer.gpg") || !strings.Contains(auth, "READER_TOKEN") {
		t.Fatal("the APT template's source or auth.conf entry changed", template)
	}
	c, built := startAPTClient(t, docker, p)
	for path, file := range map[string]string{"pool/cratectl-apt-base/1.0-1/all/cratectl-apt-base.deb": "cratectl-apt-base.deb", "pool/cratectl-apt-hello/2.0-1/all/cratectl-apt-hello.deb": "cratectl-apt-hello.deb"} {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/apt/"+repo+"/"+path, string(mustRead(t, filepath.Join(built, file)))); w.Code != 201 {
			t.Fatal("publish", path, w.Code, w.Body.String())
		}
	}
	if code := c.sign(p, repo, "signer"); code != 201 {
		t.Fatal("sign the repository", code)
	}
	files := map[string]string{"/etc/apt/sources.list.d/cratectl.sources": strings.ReplaceAll(source, "/private/path/signer.gpg", "/opt/signer.gpg") + "\n",
		"/etc/apt/auth.conf.d/cratectl.conf": strings.ReplaceAll(auth, "READER_TOKEN", reader) + "\n",
		"/etc/apt/apt.conf.d/99cratectl":     "Acquire::https::CaInfo \"/opt/ca.pem\";\n"}
	for target, content := range files {
		local := filepath.Join(c.private, filepath.Base(target))
		if err := os.WriteFile(local, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		c.docker2(true, "cp", local, c.name+":"+target)
	}
	out, err := c.exec(`chmod 600 /etc/apt/auth.conf.d/cratectl.conf; chmod 644 /opt/ca.pem /opt/signer.gpg; rm -f /etc/apt/sources.list.d/cratectl.list; rm -rf /var/lib/apt/lists/*;
apt-get -q update 2>&1 && apt-get -y -q install --no-install-recommends cratectl-apt-hello 2>&1 && cratectl-apt-hello`)
	if err != nil || !strings.Contains(out, "Hello from a governed APT repository") {
		t.Fatal("apt install through the template", err, out)
	}
}
