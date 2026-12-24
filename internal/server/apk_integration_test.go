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
	"slices"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// apkClientImage is Alpine 3.23 (multi-architecture index), whose stock
// abuild 3.16 and apk-tools 3.0.9 build, sign and install the fixtures.
const apkClientImage = "docker.io/library/alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2"

const apkFixtures = `set -e
for attempt in 1 2 3; do apk add -q abuild >/dev/null 2>&1; command -v abuild >/dev/null && break; sleep 5; done
command -v abuild >/dev/null
adduser -D builder; addgroup builder abuild
for name in base hello hello-old; do mkdir -p /home/builder/$name; done
cat > /home/builder/base/APKBUILD <<'B'
pkgname=cratectl-apk-base
pkgver=1.0
pkgrel=0
pkgdesc="Base fixture for cratectl APK repositories"
url="https://example.com/base"
arch="noarch"
license="MIT"
options="!check"
package() {
	mkdir -p "$pkgdir"/usr/share/cratectl-apk-base
	echo base > "$pkgdir"/usr/share/cratectl-apk-base/base.txt
}
B
cat > /home/builder/hello/APKBUILD <<'B'
pkgname=cratectl-apk-hello
pkgver=2.0
pkgrel=1
pkgdesc="Hello fixture for cratectl APK repositories"
url="https://example.com/hello"
arch="noarch"
license="MIT"
depends="cratectl-apk-base"
options="!check"
package() {
	mkdir -p "$pkgdir"/usr/bin
	printf '#!/bin/sh\necho Hello from a governed APK repository\n' > "$pkgdir"/usr/bin/cratectl-apk-hello
	chmod 755 "$pkgdir"/usr/bin/cratectl-apk-hello
}
B
cat > /home/builder/hello-old/APKBUILD <<'B'
pkgname=cratectl-apk-hello
pkgver=1.0
pkgrel=0
pkgdesc="Hello fixture for cratectl APK repositories"
url="https://example.com/hello"
arch="noarch"
license="MIT"
depends="cratectl-apk-base"
options="!check"
package() {
	mkdir -p "$pkgdir"/usr/bin
	printf '#!/bin/sh\necho Hello 1.0 from a governed APK repository\n' > "$pkgdir"/usr/bin/cratectl-apk-hello
	chmod 755 "$pkgdir"/usr/bin/cratectl-apk-hello
}
B
chown -R builder /home/builder
su builder -c 'cd && abuild-keygen -n -q >/dev/null 2>&1 && mv ~/.abuild/*.rsa.pub ~/cratectl-signer.rsa.pub && mv ~/.abuild/*.rsa ~/cratectl-signer.rsa && abuild-keygen -n -q >/dev/null 2>&1 && mv ~/.abuild/*.rsa.pub ~/other.rsa.pub && mv ~/.abuild/*.rsa ~/other.rsa'
su builder -c 'echo PACKAGER_PRIVKEY=/home/builder/cratectl-signer.rsa > ~/.abuild/abuild.conf; for p in base hello hello-old; do (cd ~/$p && abuild -P /home/builder/packages -d >/tmp/abuild-$p.log 2>&1) || true; done'
mkdir -p /fx && cp /home/builder/packages/builder/*/*.apk /fx/
ls /fx
cp /home/builder/cratectl-signer.rsa.pub /etc/apk/keys/cratectl-signer.rsa.pub
cat /opt/ca.pem >> /etc/ssl/certs/ca-certificates.crt
apk --version
`

type apkClient struct {
	t                     *testing.T
	docker, name, arch    string
	private, scheme, host string
}

func (c *apkClient) docker2(want bool, args ...string) string {
	c.t.Helper()
	var out bytes.Buffer
	cmd := exec.Command(c.docker, args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); (err == nil) != want {
		c.t.Fatal("docker", args[:min(len(args), 3)], err, out.String())
	}
	return out.String()
}

func (c *apkClient) exec(script string) (string, error) {
	var out bytes.Buffer
	cmd := exec.Command(c.docker, "exec", c.name, "sh", "-c", script)
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

// available searches the named repositories' indexes for pkg with apk,
// without a cache; the output names pkg only when an index offers it.
func (c *apkClient) available(token, pkg string, repos ...string) (string, error) {
	c.t.Helper()
	c.configure(token, repos...)
	return c.exec(`apk search --no-cache --repositories-file /etc/apk/cratectl-repositories ` + pkg + ` 2>&1`)
}

// configure points apk at the named repositories alone with the token as
// Basic credentials.
func (c *apkClient) configure(token string, repos ...string) {
	c.t.Helper()
	var lines strings.Builder
	for _, repo := range repos {
		lines.WriteString(c.scheme + "://token:" + url.PathEscape(token) + "@" + c.host + "/apk/" + repo + "\n")
	}
	local := filepath.Join(c.private, "repositories")
	if err := os.WriteFile(local, []byte(lines.String()), 0600); err != nil {
		c.t.Fatal(err)
	}
	c.docker2(true, "cp", local, c.name+":/etc/apk/cratectl-repositories")
}

// install points apk at the named repositories alone with the token as
// Basic credentials, then installs pkg after removing earlier fixtures.
func (c *apkClient) install(token, pkg string, repos ...string) (string, error) {
	c.t.Helper()
	c.configure(token, repos...)
	return c.exec(`apk del -q cratectl-apk-hello cratectl-apk-base >/dev/null 2>&1; rm -rf /var/cache/apk/*;
apk add --no-cache --repositories-file /etc/apk/cratectl-repositories ` + pkg + ` 2>&1 && cratectl-apk-hello`)
}

// sign has the administrator sign a repository's live index for the
// client's architecture with the named abuild key and publish it.
func (c *apkClient) sign(p *replicationPair, repo, key string) int {
	t := c.t
	t.Helper()
	w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/apk/"+repo+"/"+c.arch+"/APKINDEX.unsigned.tar.gz", "")
	if w.Code != 200 {
		t.Fatal("unsigned index", repo, w.Code, w.Body.String())
	}
	local := filepath.Join(c.private, "APKINDEX.tar.gz")
	os.WriteFile(local, w.Body.Bytes(), 0644)
	c.docker2(true, "cp", local, c.name+":/tmp/APKINDEX.tar.gz")
	file := map[string]string{"signer": "cratectl-signer", "other": "other"}[key]
	if out, err := c.exec("chown builder /tmp/APKINDEX.tar.gz && su builder -c 'abuild-sign -q -k /home/builder/" + file + ".rsa -p cratectl-signer.rsa.pub /tmp/APKINDEX.tar.gz'"); err != nil {
		t.Fatal("abuild-sign", err, out)
	}
	c.docker2(true, "cp", c.name+":/tmp/APKINDEX.tar.gz", local)
	signed, _ := os.ReadFile(local)
	return mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/apk/"+repo+"/"+c.arch+"/APKINDEX.tar.gz", string(signed)).Code
}

// Stock abuild and apk use hosted and group Alpine repositories whose
// indexes each tenant administrator signs with abuild-sign: apk installs a
// package and its dependency through a group, which keeps a package its
// owning member denies out of its index rather than listing a lower
// member's copy; apk refuses an index signed by an
// untrusted key and bad credentials, installs from replicas in another
// tenant, honours a restricted repository's grant and revocation, and a
// denial or retirement fences the signed index until it is re-signed without
// the package; restoring and re-signing installs it again, search hides the
// denied package, and a keep-one retention policy leaves only the newest
// version installable until a restore.
func TestAPKRepositoriesWithStockApk(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run apk; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "apk-other", true)
	defer done()
	ctx := context.Background()
	p.repositories("apk-a", store.APKFormat)
	p.repositories("apk-b", store.APKFormat)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "apk-all", Format: store.APKFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"apk-a", "apk-b"}}})
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "apk-private", Format: store.APKFormat, Mode: "hosted", Access: "restricted"})

	c, built := startAPKClient(t, docker, p)
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(built, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	basePkg, hello := read("cratectl-apk-base-1.0-r0.apk"), read("cratectl-apk-hello-2.0-r1.apk")
	basePath, helloPath := "noarch/cratectl-apk-base-1.0-r0.apk", "noarch/cratectl-apk-hello-2.0-r1.apk"
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/apk/apk-a/x86_64/cratectl-apk-hello-2.0-r1.apk", string(hello)); w.Code != 409 {
		t.Fatal("a package was accepted at another architecture", w.Code)
	}
	for _, f := range []struct {
		repo, path string
		body       []byte
	}{{"apk-b", basePath, basePkg}, {"apk-a", helloPath, hello}, {"apk-private", basePath, basePkg}, {"apk-private", helloPath, hello}} {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/apk/"+f.repo+"/"+f.path, string(f.body)); w.Code != 201 {
			t.Fatal("publish", f.repo, f.path, w.Code, w.Body.String())
		}
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/apk/apk-a/noarch/cratectl-apk-junk-1.0-r0.apk", "not a package"); w.Code != 400 {
		t.Fatal("a non-package was accepted", w.Code)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/apk/apk-all/"+basePath, string(basePkg)); w.Code != 405 {
		t.Fatal("a group accepted a publication", w.Code)
	}
	for _, repo := range []string{"apk-a", "apk-b", "apk-private"} {
		if code := c.sign(p, repo, "signer"); code != 201 {
			t.Fatal("sign", repo, code)
		}
	}
	// An index signed by a key apk does not trust is refused.
	if code := c.sign(p, "apk-all", "other"); code != 201 {
		t.Fatal("sign group with the other key", code)
	}
	reader := provisionReader(t, p, "apk-consumer")
	if out, err := c.install(reader, "cratectl-apk-hello", "apk-all"); err == nil || !(strings.Contains(out, "BAD signature") || strings.Contains(out, "UNTRUSTED")) {
		t.Fatal("apk trusted an index signed by another key", err, out)
	}
	if code := c.sign(p, "apk-all", "signer"); code != 201 {
		t.Fatal("sign group", code)
	}
	if out, err := c.install(reader, "cratectl-apk-hello", "apk-all"); err != nil || !strings.Contains(out, "Hello from a governed APK repository") {
		t.Fatal("apk add through the group", err, out)
	}
	if out, err := c.install("not-a-valid-token-for-this-registry", "cratectl-apk-hello", "apk-all"); err == nil {
		t.Fatal("apk installed without a valid credential", out)
	}

	// Replicas in another tenant re-inspect every package and serve the
	// source's signed index while their own index matches it.
	if got := p.replicate("apk-a"); got["copied"] != 2 {
		t.Fatal("replication apk-a", got)
	}
	if got := p.replicate("apk-b"); got["copied"] != 2 {
		t.Fatal("replication apk-b", got)
	}
	if out, err := c.install(p.replicaReader, "cratectl-apk-hello", "apk-a", "apk-b"); err != nil || !strings.Contains(out, "Hello from a governed APK repository") {
		t.Fatal("apk add from the replicas", err, out)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/apk/apk-a/"+basePath, string(basePkg)); w.Code < 400 {
		t.Fatal("the replica accepted a publication", w.Code)
	}

	// A restricted repository serves apk only to granted readers.
	secure := provisionReader(t, p, "apk-secure")
	if out, err := c.install(secure, "cratectl-apk-hello", "apk-private"); err == nil {
		t.Fatal("an ungranted reader installed", out)
	}
	grant := func(read bool, key string) {
		t.Helper()
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/repositories/apk-private/grants", `{"actor": "apk-secure", "read": `+map[bool]string{true: "true", false: "false"}[read]+`, "write": false}`, "Idempotency-Key", key); w.Code != 200 {
			t.Fatal("grant", w.Code, w.Body.String())
		}
	}
	grant(true, "apk-grant")
	if out, err := c.install(secure, "cratectl-apk-hello", "apk-private"); err != nil || !strings.Contains(out, "Hello from a governed APK repository") {
		t.Fatal("granted install", err, out)
	}
	grant(false, "apk-revoke")
	if out, err := c.install(secure, "cratectl-apk-hello", "apk-private"); err == nil {
		t.Fatal("installed after revocation", out)
	}
	grant(true, "apk-regrant")

	// The first member holding a package path owns it through the group:
	// apk-b's copy of hello is not listed while apk-a holds it, so a denial
	// at apk-a withdraws hello from the group rather than releasing it to
	// apk-b (ADR 0094).
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/apk/apk-b/"+helloPath, string(hello)); w.Code != 201 {
		t.Fatal("publish hello to the second member", w.Code, w.Body.String())
	}
	if code := c.sign(p, "apk-b", "signer"); code != 201 {
		t.Fatal("sign the second member", code)
	}
	if out, err := c.available(reader, "cratectl-apk-hello", "apk-all"); err != nil || !strings.Contains(out, "cratectl-apk-hello-2.0-r1") {
		t.Fatal("apk search through the group", err, out)
	}
	// A denial fences the group's signed index until it is re-signed.
	p.deny("apk-a", helloPath, crypt.Digest(hello))
	if w := mavenHTTP(t, p.s, reader, "GET", "/apk/apk-all/"+c.arch+"/APKINDEX.tar.gz", ""); w.Code != 409 {
		t.Fatal("an index naming a denied package was served", w.Code)
	}
	if code := c.sign(p, "apk-all", "signer"); code != 201 {
		t.Fatal("re-sign group", code)
	}
	if out, err := c.install(reader, "cratectl-apk-hello", "apk-all"); err == nil || !strings.Contains(out, "cratectl-apk-hello") {
		t.Fatal("apk installed a denied package", err, out)
	}
	if out, err := c.available(reader, "cratectl-apk-hello", "apk-all"); err != nil || strings.Contains(out, "cratectl-apk-hello-2.0-r1") {
		t.Fatal("the group listed the second member's copy of a package its owner denies", err, out)
	}
	if out, err := c.available(reader, "cratectl-apk-hello", "apk-b"); err != nil || !strings.Contains(out, "cratectl-apk-hello-2.0-r1") {
		t.Fatal("apk search of the second member's own copy", err, out)
	}
	w := mavenHTTP(t, p.s, secure, "GET", "/api/v1/search?q=cratectl-apk-hello", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), `"repository":"apk-a"`) || !strings.Contains(w.Body.String(), "apk-private") {
		t.Fatal("search", w.Code, w.Body.String())
	}

	// Lifecycle: retire, re-sign, restore, re-sign.
	state, err := p.s.DB.ArtifactState(ctx, p.source, "apk-private", helloPath)
	if err != nil {
		t.Fatal(err)
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	endpoint := "/api/v1/repositories/apk-private/artifacts/lifecycle"
	input := store.ArtifactStateRequest{Path: helloPath, Digest: crypt.Digest(hello), Action: "delete", ExpectedRevision: state.Revision, Reason: "Retire the fixture package"}
	if w := api("PUT", endpoint, input, "apk-delete"); w.Code != 200 {
		t.Fatal("retire", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, secure, "GET", "/apk/apk-private/"+c.arch+"/APKINDEX.tar.gz", ""); w.Code != 409 {
		t.Fatal("an index naming a retired package was served", w.Code)
	}
	if code := c.sign(p, "apk-private", "signer"); code != 201 {
		t.Fatal("re-sign after retirement", code)
	}
	if out, err := c.install(secure, "cratectl-apk-hello", "apk-private"); err == nil {
		t.Fatal("apk installed a retired package", out)
	}
	state, err = p.s.DB.ArtifactState(ctx, p.source, "apk-private", helloPath)
	if err != nil || !state.Deleted {
		t.Fatal("retirement state", state, err)
	}
	input.Action, input.ExpectedRevision, input.Reason = "restore", state.Revision, "Return the fixture package"
	if w := api("PUT", endpoint, input, "apk-restore"); w.Code != 200 {
		t.Fatal("restore", w.Code, w.Body.String())
	}
	if code := c.sign(p, "apk-private", "signer"); code != 201 {
		t.Fatal("re-sign after restore", code)
	}
	if out, err := c.install(secure, "cratectl-apk-hello", "apk-private"); err != nil || !strings.Contains(out, "Hello from a governed APK repository") {
		t.Fatal("install after restore", err, out)
	}
	// Retention keeps each package's newest version per architecture (ADR
	// 0204): the older hello leaves the re-signed index, and apk cannot add
	// it, until it is restored.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "apk-retained", Format: store.APKFormat, Mode: "hosted", Access: "tenant"})
	oldPath := "noarch/cratectl-apk-hello-1.0-r0.apk"
	for _, f := range []struct {
		path string
		body []byte
	}{{basePath, basePkg}, {oldPath, read("cratectl-apk-hello-1.0-r0.apk")}, {helloPath, hello}} {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/apk/apk-retained/"+f.path, string(f.body)); w.Code != 201 {
			t.Fatal("publish", f.path, w.Code, w.Body.String())
		}
	}
	if code := c.sign(p, "apk-retained", "signer"); code != 201 {
		t.Fatal("sign the retained repository", code)
	}
	if out, err := c.install(reader, "cratectl-apk-hello=1.0-r0", "apk-retained"); err != nil || !strings.Contains(out, "Hello 1.0 from a governed APK repository") {
		t.Fatal("apk add of the older version", err, out)
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, "apk-retained", 1)
	if progress["retired"] != int64(1) || items[oldPath].Status != "eligible" || items[helloPath].Status != "newest" || items[basePath].Status != "newest" {
		t.Fatal("package retention", progress, items)
	}
	if w := mavenHTTP(t, p.s, reader, "GET", "/apk/apk-retained/"+c.arch+"/APKINDEX.tar.gz", ""); w.Code != 409 {
		t.Fatal("an index naming a retired package was served", w.Code)
	}
	if code := c.sign(p, "apk-retained", "signer"); code != 201 {
		t.Fatal("re-sign after retention", code)
	}
	if out, err := c.install(reader, "cratectl-apk-hello=1.0-r0", "apk-retained"); err == nil {
		t.Fatal("apk added a retired version", out)
	}
	if out, err := c.install(reader, "cratectl-apk-hello", "apk-retained"); err != nil || !strings.Contains(out, "Hello from a governed APK repository") {
		t.Fatal("apk add of the kept version", err, out)
	}
	restoreRetired(t, p.s, p.sourceOwner, "apk-retained", items[oldPath])
	if code := c.sign(p, "apk-retained", "signer"); code != 201 {
		t.Fatal("re-sign after the restore", code)
	}
	if out, err := c.install(reader, "cratectl-apk-hello=1.0-r0", "apk-retained"); err != nil || !strings.Contains(out, "Hello 1.0 from a governed APK repository") {
		t.Fatal("apk add of the restored version", err, out)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "GET", "/apk/apk-private/"+c.arch+"/APKINDEX.tar.gz", ""); w.Code != 404 {
		t.Fatal("another tenant read the repository", w.Code)
	}
}

// startAPKClient starts an Alpine client container that reaches the test
// server as example.com, builds the fixtures with stock abuild and makes two
// signing keys, and copies the packages to the returned directory. The
// container stops when the test ends.
func startAPKClient(t *testing.T, docker string, p *replicationPair) (*apkClient, string) {
	t.Helper()
	return startAPKClientAt(t, docker, strings.Replace(p.base, "127.0.0.1", "example.com", 1), p.caFile)
}

// startAPKClientAt starts the client for a server at baseURL, trusting caFile
// unless it is empty, as for a plain HTTP baseURL.
func startAPKClientAt(t *testing.T, docker, baseURL, caFile string) (*apkClient, string) {
	t.Helper()
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	c := &apkClient{t: t, docker: docker, name: "cratectl-apk-" + strings.ToLower(token[:10]), private: t.TempDir(), scheme: base.Scheme, host: base.Host}
	if strings.TrimSpace(c.docker2(true, "images", "-q", apkClientImage)) == "" {
		c.docker2(true, "pull", apkClientImage)
	}
	c.docker2(true, "run", "--detach", "--rm", "--name", c.name, "--add-host", "example.com:host-gateway", apkClientImage, "sleep", "1800")
	t.Cleanup(func() { exec.Command(docker, "stop", "--time", "1", c.name).Run() })
	if caFile == "" {
		// The fixtures add /opt/ca.pem to the trust store; plain HTTP
		// needs no CA, so it stays empty.
		caFile = filepath.Join(c.private, "no-ca.pem")
		if err := os.WriteFile(caFile, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c.docker2(true, "cp", caFile, c.name+":/opt/ca.pem")
	out, err := c.exec(apkFixtures)
	if err != nil {
		t.Fatal("building fixtures", err, out)
	}
	t.Log(out)
	arch, _ := c.exec("apk --print-arch")
	c.arch = strings.TrimSpace(arch)
	built := filepath.Join(c.private, "fx")
	c.docker2(true, "cp", c.name+":/fx", built)
	return c, built
}

// Stock apk installs through an Alpine proxy of another tenant's hosted
// repository and verifies the upstream's own index signature: the proxy
// caches the index and the packages its entries name, refuses publication
// and a package the index does not list, and a denial in the proxy's tenant
// refuses the download until it is lifted.
func TestAPKProxyWithStockApk(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run apk; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "apk-proxy-other", true)
	defer done()
	ctx := context.Background()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "apk-up", Format: store.APKFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "apk-proxy", Format: store.APKFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: p.base + "/apk/apk-up/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-apk"},
			Cache: store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	c, built := startAPKClient(t, docker, p)
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(built, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	basePkg, hello := read("cratectl-apk-base-1.0-r0.apk"), read("cratectl-apk-hello-2.0-r1.apk")
	for path, body := range map[string][]byte{"noarch/cratectl-apk-base-1.0-r0.apk": basePkg, "noarch/cratectl-apk-hello-2.0-r1.apk": hello} {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/apk/apk-up/"+path, string(body)); w.Code != 201 {
			t.Fatal("publish upstream", path, w.Code, w.Body.String())
		}
	}
	if code := c.sign(p, "apk-up", "signer"); code != 201 {
		t.Fatal("sign upstream", code)
	}
	if out, err := c.install(p.replicaReader, "cratectl-apk-hello", "apk-proxy"); err != nil || !strings.Contains(out, "Hello from a governed APK repository") {
		t.Fatal("apk add through the proxy", err, out)
	}
	// apk-tools 3 asks for noarch packages under noarch/.
	helloPath := "noarch/cratectl-apk-hello-2.0-r1.apk"
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/apk/apk-proxy/"+helloPath, string(hello)); w.Code != 405 {
		t.Fatal("the proxy accepted a publication", w.Code)
	}
	cached := 0
	for _, path := range []string{store.APKIndexPath(c.arch), "noarch/cratectl-apk-base-1.0-r0.apk", helloPath} {
		if _, err := p.s.DB.ArtifactState(ctx, p.replica, "apk-proxy", path); err == nil {
			cached++
		}
	}
	if cached != 3 {
		t.Fatal("proxy cache", cached)
	}
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/apk/apk-proxy/"+c.arch+"/cratectl-apk-unlisted-1.0-r0.apk", ""); w.Code != 404 {
		t.Fatal("a package the index does not list was served", w.Code)
	}
	if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.replica, "apk-proxy", helloPath, crypt.Digest(hello), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if out, err := c.install(p.replicaReader, "cratectl-apk-hello", "apk-proxy"); err == nil {
		t.Fatal("apk installed a denied proxied package", out)
	}
	if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.replica, "apk-proxy", helloPath, crypt.Digest(hello), "allowed")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if out, err := c.install(p.replicaReader, "cratectl-apk-hello", "apk-proxy"); err != nil || !strings.Contains(out, "Hello from a governed APK repository") {
		t.Fatal("apk add after the denial was lifted", err, out)
	}
	// A proxy that keeps nothing fresh installs from a revalidated index,
	// and with its source offline from its stale window.
	staleWindowCheck(t, p, "apk-proxy", func(name string) {
		if out, err := c.install(p.replicaReader, "cratectl-apk-hello", name); err != nil || !strings.Contains(out, "Hello from a governed APK repository") {
			t.Fatal("apk add through a never-fresh proxy", name, err, out)
		}
	})
}

// Stock apk installs jq and its dependency from the public Alpine main
// repository through a cratectl proxy, verifying Alpine's own index
// signature with the image's keys; the proxy caches the index and the
// packages, and a denial of the cached jq package refuses it until the
// denial is lifted.
func TestAPKProxyOfThePublicAlpineMirrorWithStockApk(t *testing.T) {
	if publicJourney(t) {
		return
	}
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run apk; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "apk-public-other", true)
	defer done()
	ctx := context.Background()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "alpine-main", Format: store.APKFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: "https://dl-cdn.alpinelinux.org/alpine/v3.23/main/", Networks: []string{"0.0.0.0/0", "::/0"}},
			Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}})
	c, _ := startAPKClient(t, docker, p)
	local := filepath.Join(c.private, "public-repositories")
	if err := os.WriteFile(local, []byte(c.scheme+"://token:"+url.PathEscape(p.sourceOwner)+"@"+c.host+"/apk/alpine-main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.docker2(true, "cp", local, c.name+":/etc/apk/public-repositories")
	install := func() (string, error) {
		var out string
		var err error
		for attempt := 0; attempt < 3; attempt++ {
			out, err = c.exec("apk del -q jq >/dev/null 2>&1; rm -rf /var/cache/apk/*; apk add --no-cache --repositories-file /etc/apk/public-repositories jq 2>&1 && jq --version")
			if err == nil || strings.Contains(out, "denied") || strings.Contains(out, "403") {
				break
			}
		}
		return out, err
	}
	if out, err := install(); err != nil || !strings.Contains(out, "jq-") {
		t.Fatal("apk add jq through the public proxy", err, out)
	}
	if _, err := p.s.DB.ArtifactState(ctx, p.source, "alpine-main", store.APKIndexPath(c.arch)); err != nil {
		t.Fatal("the proxy did not cache the public index", err)
	}
	w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/repositories/alpine-main/artifacts?limit=200&metadata=omit", "")
	var listing struct {
		Items []struct{ Path, Digest string }
	}
	jq := struct{ Path, Digest string }{}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &listing) != nil {
		t.Fatal("proxy listing", w.Code, w.Body.String())
	}
	for _, item := range listing.Items {
		if strings.HasPrefix(item.Path, c.arch+"/jq-") && strings.HasSuffix(item.Path, ".apk") {
			jq = item
		}
	}
	if jq.Path == "" || len(listing.Items) < 3 {
		t.Fatal("the proxy did not cache jq and its dependency", listing.Items)
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	decide := func(decision, key string) {
		t.Helper()
		if w := api("PUT", "/api/v1/repositories/alpine-main/decisions", map[string]any{"path": jq.Path, "digest": jq.Digest, "decision": decision}, key); w.Code != 200 {
			t.Fatal("decision", decision, w.Code, w.Body.String())
		}
	}
	decide("denied", "apk-public-deny")
	if out, err := install(); err == nil {
		t.Fatal("apk installed a denied cached package", out)
	}
	decide("allowed", "apk-public-allow")
	if out, err := install(); err != nil || !strings.Contains(out, "jq-") {
		t.Fatal("apk add jq after the denial was lifted", err, out)
	}
}

// The APK template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: in an Alpine container whose
// system trust holds the operator's CA and whose keys include the
// publisher's, the template's curl publishes the abuild packages with a
// writer's header file, its abuild-sign steps sign and publish the live
// index with an administrator's header file, and apk installs through the
// /etc/apk/repositories line the template gives, with a reader's token.
func TestClientConfigurationAPKTemplateWorksWithStockApk(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run apk; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "apk-template-other", true)
	defer done()
	p.s.PublicURL = strings.Replace(p.base, "127.0.0.1", "example.com", 1)
	const repo = "apk-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.APKFormat, Mode: "hosted", Access: "tenant"})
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
	fill := func(text string, pairs ...string) string {
		for n := 0; n < len(pairs); n += 2 {
			if !strings.Contains(text, pairs[n]) {
				t.Fatal("the template has no placeholder", pairs[n], text)
			}
			text = strings.ReplaceAll(text, pairs[n], pairs[n+1])
		}
		return text
	}
	consume, rest, ok := strings.Cut(template, "\n\n# Sign the live index")
	sign, publish, ok2 := strings.Cut("# Sign the live index"+rest, "\n# Publish a package")
	if !ok || !ok2 {
		t.Fatal("the APK template lost its signing or publication section", template)
	}
	publish = "# Publish a package" + publish
	var repositoriesLine string
	for _, line := range strings.Split(consume, "\n") {
		if strings.HasPrefix(line, "https://") {
			repositoriesLine = line
		}
	}
	if repositoriesLine == "" {
		t.Fatal("the APK template has no repositories line", consume)
	}
	c, built := startAPKClient(t, docker, p)
	for name, body := range map[string]string{"writer.header": "Authorization: Bearer " + p.sourceOwner + "\n", "admin.header": "Authorization: Bearer " + p.sourceOwner + "\n"} {
		local := filepath.Join(c.private, name)
		if err := os.WriteFile(local, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		c.docker2(true, "cp", local, c.name+":/root/"+name)
	}
	if out, err := c.exec("for attempt in 1 2 3; do command -v curl >/dev/null && break; apk add -q curl >/dev/null 2>&1; sleep 2; done; command -v curl"); err != nil {
		t.Fatal("stock curl in the Alpine container", err, out)
	}
	// The fixtures are a base package and two versions of a hello package
	// that depends on it; apk installs the newer hello.
	packages, err := os.ReadDir(built)
	names := []string{}
	for _, entry := range packages {
		names = append(names, entry.Name())
	}
	if err != nil || !slices.Equal(names, []string{"cratectl-apk-base-1.0-r0.apk", "cratectl-apk-hello-1.0-r0.apk", "cratectl-apk-hello-2.0-r1.apk"}) {
		t.Fatal("built packages", err, names)
	}
	for _, entry := range packages {
		script := fill(publish, "/private/path/writer.header", "/root/writer.header", "NAME-VERSION.apk", entry.Name(), "ARCH", "noarch")
		if out, err := c.exec("set -eu\ncd /fx\n" + script); err != nil {
			t.Fatal("publish with the template's curl", entry.Name(), err, out)
		}
	}
	script := fill(sign, "/private/path/admin.header", "/root/admin.header", "ARCH", c.arch, "KEYNAME.rsa", "/home/builder/cratectl-signer.rsa")
	if out, err := c.exec("set -eu\nmkdir -p /tmp/template-sign\ncd /tmp/template-sign\n" + script); err != nil {
		t.Fatal("sign with the template's abuild-sign steps", err, out)
	}
	out, err := c.exec("set -eu\necho '" + fill(repositoriesLine, "READER_TOKEN", reader) + "' >> /etc/apk/repositories\napk del -q cratectl-apk-hello cratectl-apk-base >/dev/null 2>&1 || true\napk add -q cratectl-apk-hello 2>&1 && cratectl-apk-hello")
	if err != nil || !strings.Contains(out, "Hello from a governed APK repository") {
		t.Fatal("apk add through the template", err, out)
	}
}
