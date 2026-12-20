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
	"runtime"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// opkgClientImages are OpenWrt 24.10.5's rootfs manifests (its stock opkg,
// usign and busybox) for each runner architecture.
var opkgClientImages = map[string]string{
	"arm64": "docker.io/openwrt/rootfs@sha256:93f980c266b9b68e3085f3eee7909c04f1dc4061047558e18a9ef12aec43efa9",
	"amd64": "docker.io/openwrt/rootfs@sha256:54e2fa790627bb7ad25791921a345bcc33f31bee818f84da9ac572c4215ba06d",
}

// opkgFixtures builds the fixtures as OpenWrt's ipkg-build does, makes two
// usign keys and trusts the signer's.
const opkgFixtures = `set -e
mkdir -p /fx /var/lock
build() {
  d=/tmp/build-$1; rm -rf $d; mkdir -p $d/control $d/data/usr/bin
  { echo "Package: $1"; echo "Version: $2"; [ -n "$3" ] && echo "Depends: $3"; echo "License: MIT"; echo "Section: utils"; echo "Architecture: all"; echo "Installed-Size: 1"; echo "Description: $1 fixture for cratectl opkg feeds"; } > $d/control/control
  printf '#!/bin/sh\necho %s\n' "${4:-Hello from a governed opkg feed}" > $d/data/usr/bin/$1; chmod 755 $d/data/usr/bin/$1
  echo 2.0 > $d/debian-binary
  (cd $d/data && tar -czf ../data.tar.gz .); (cd $d/control && tar -czf ../control.tar.gz .)
  (cd $d && tar -czf /fx/$1_$2_all.ipk ./debian-binary ./data.tar.gz ./control.tar.gz)
}
build cratectl-opkg-base 1.0-r1 ""
build cratectl-opkg-hello 2.0-r1 "cratectl-opkg-base"
build cratectl-opkg-hello 1.0-r1 "cratectl-opkg-base" "Hello 1.0 from a governed opkg feed"
usign -G -s /root/signer.sec -p /root/signer.pub -c "cratectl signer"
usign -G -s /root/other.sec -p /root/other.pub -c "cratectl other"
opkg-key add /root/signer.pub >/dev/null
rm -f /etc/opkg/distfeeds.conf
cp /root/ca.pem /etc/ssl/certs/cratectl.crt
ls /fx
`

type opkgClient struct {
	t                     *testing.T
	docker, name          string
	private, scheme, host string
}

func (c *opkgClient) docker2(want bool, args ...string) string {
	c.t.Helper()
	var out bytes.Buffer
	cmd := exec.Command(c.docker, args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); (err == nil) != want {
		c.t.Fatal("docker", args[:min(len(args), 3)], err, out.String())
	}
	return out.String()
}

func (c *opkgClient) exec(script string) (string, error) {
	var out bytes.Buffer
	cmd := exec.Command(c.docker, "exec", c.name, "sh", "-c", script)
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

// available updates opkg's lists from the named feeds and lists pkg; the
// output names pkg only when a feed offers it.
func (c *opkgClient) available(token, pkg string, repos ...string) (string, error) {
	c.t.Helper()
	c.configure(token, repos...)
	return c.exec(`rm -rf /var/opkg-lists; opkg update 2>&1 && opkg list ` + pkg + ` 2>&1`)
}

// installFile installs one package file of a feed by its URL with opkg,
// resolving its dependencies from that feed, after removing earlier
// fixtures; opkg pins no version from a feed, so this is how a client takes
// an older one.
func (c *opkgClient) installFile(token, repo, file string) (string, error) {
	c.t.Helper()
	c.configure(token, repo)
	return c.exec(`opkg remove --force-depends cratectl-opkg-hello cratectl-opkg-base >/dev/null 2>&1; rm -rf /var/opkg-lists;
opkg update 2>&1 && opkg install ` + c.scheme + "://token:" + url.PathEscape(token) + "@" + c.host + "/opkg/" + repo + "/" + file + ` 2>&1 && cratectl-opkg-hello`)
}

// configure points opkg at the named feeds alone with the token as Basic
// credentials.
func (c *opkgClient) configure(token string, repos ...string) {
	c.t.Helper()
	var feeds strings.Builder
	for _, repo := range repos {
		feeds.WriteString("src/gz cratectl_" + strings.ReplaceAll(repo, "-", "_") + " " + c.scheme + "://token:" + url.PathEscape(token) + "@" + c.host + "/opkg/" + repo + "\n")
	}
	local := filepath.Join(c.private, "customfeeds.conf")
	if err := os.WriteFile(local, []byte(feeds.String()), 0600); err != nil {
		c.t.Fatal(err)
	}
	c.docker2(true, "cp", local, c.name+":/etc/opkg/customfeeds.conf")
}

// install points opkg at the named feeds alone with the token as Basic
// credentials, then installs pkg after removing earlier fixtures.
func (c *opkgClient) install(token, pkg string, repos ...string) (string, error) {
	c.t.Helper()
	c.configure(token, repos...)
	return c.exec(`opkg remove --force-depends cratectl-opkg-hello cratectl-opkg-base >/dev/null 2>&1; rm -rf /var/opkg-lists;
opkg update 2>&1 && opkg install ` + pkg + ` 2>&1 && test -x /usr/bin/cratectl-opkg-hello && cratectl-opkg-hello`)
}

// sign has the administrator sign the feed's live Packages with the named
// usign key and publish Packages.sig.
func (c *opkgClient) sign(p *replicationPair, repo, key string) int {
	t := c.t
	t.Helper()
	w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/opkg/"+repo+"/Packages", "")
	if w.Code != 200 {
		t.Fatal("Packages", repo, w.Code, w.Body.String())
	}
	local := filepath.Join(c.private, "Packages")
	os.WriteFile(local, w.Body.Bytes(), 0644)
	c.docker2(true, "cp", local, c.name+":/tmp/Packages")
	if out, err := c.exec("rm -f /tmp/Packages.sig && usign -S -m /tmp/Packages -s /root/" + key + ".sec -x /tmp/Packages.sig"); err != nil {
		t.Fatal("usign", err, out)
	}
	c.docker2(true, "cp", c.name+":/tmp/Packages.sig", filepath.Join(c.private, "Packages.sig"))
	signed, _ := os.ReadFile(filepath.Join(c.private, "Packages.sig"))
	return mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/opkg/"+repo+"/Packages.sig", string(signed)).Code
}

// startOPKGClient starts an OpenWrt client container that reaches the test
// server as example.com and builds the fixtures; it stops with the test.
func startOPKGClient(t *testing.T, docker string, p *replicationPair) (*opkgClient, string) {
	t.Helper()
	return startOPKGClientAt(t, docker, strings.Replace(p.base, "127.0.0.1", "example.com", 1), p.caFile)
}

// startOPKGClientAt starts the client for a server at baseURL, trusting
// caFile unless it is empty, as for a plain HTTP baseURL.
func startOPKGClientAt(t *testing.T, docker, baseURL, caFile string) (*opkgClient, string) {
	t.Helper()
	image, ok := opkgClientImages[runtime.GOARCH]
	if !ok {
		t.Fatal("no pinned OpenWrt rootfs for", runtime.GOARCH)
	}
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	c := &opkgClient{t: t, docker: docker, name: "cratectl-opkg-" + strings.ToLower(token[:10]), private: t.TempDir(), scheme: base.Scheme, host: base.Host}
	if strings.TrimSpace(c.docker2(true, "images", "-q", image)) == "" {
		c.docker2(true, "pull", image)
	}
	c.docker2(true, "run", "--detach", "--rm", "--name", c.name, "--add-host", "example.com:host-gateway", image, "sleep", "1800")
	t.Cleanup(func() { exec.Command(docker, "stop", "--time", "1", c.name).Run() })
	if caFile == "" {
		// The fixtures trust /root/ca.pem; plain HTTP needs no CA, so it
		// stays empty.
		caFile = filepath.Join(c.private, "no-ca.pem")
		if err := os.WriteFile(caFile, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c.docker2(true, "cp", caFile, c.name+":/root/ca.pem")
	out, err := c.exec(opkgFixtures)
	if err != nil {
		t.Fatal("building fixtures", err, out)
	}
	t.Log(out)
	built := filepath.Join(c.private, "fx")
	c.docker2(true, "cp", c.name+":/fx", built)
	return c, built
}

// Stock opkg (OpenWrt 24.10) with signature checking installs from hosted
// and group feeds whose Packages each tenant administrator signs with usign:
// opkg installs a package and its dependency through a group, which keeps a
// package its owning member denies out of its Packages rather than listing a
// lower member's copy; opkg refuses a Packages.sig made by another key and
// bad credentials, installs from
// replicas in another tenant, honours a restricted feed's grant and
// revocation, and a denial or retirement fences Packages.sig until it is
// re-signed without the package; restoring and re-signing installs it
// again, search hides the denied package, and a keep-one retention policy
// leaves only the newest version installable until a restore.
func TestOPKGFeedsWithStockOpkg(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run opkg; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "opkg-other", true)
	defer done()
	ctx := context.Background()
	p.repositories("opkg-a", store.OPKGFormat)
	p.repositories("opkg-b", store.OPKGFormat)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "opkg-all", Format: store.OPKGFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"opkg-a", "opkg-b"}}})
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "opkg-private", Format: store.OPKGFormat, Mode: "hosted", Access: "restricted"})
	c, built := startOPKGClient(t, docker, p)
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(built, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	basePath, helloPath := "cratectl-opkg-base_1.0-r1_all.ipk", "cratectl-opkg-hello_2.0-r1_all.ipk"
	base, hello := read(basePath), read(helloPath)
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/opkg/opkg-a/cratectl-opkg-hello_9.9-r9_all.ipk", string(hello)); w.Code != 409 {
		t.Fatal("a package was accepted at another coordinate", w.Code)
	}
	for _, f := range []struct {
		repo, path string
		body       []byte
	}{{"opkg-b", basePath, base}, {"opkg-a", helloPath, hello}, {"opkg-private", basePath, base}, {"opkg-private", helloPath, hello}} {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/opkg/"+f.repo+"/"+f.path, string(f.body)); w.Code != 201 {
			t.Fatal("publish", f.repo, f.path, w.Code, w.Body.String())
		}
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/opkg/opkg-a/cratectl-junk_1_all.ipk", "not a package"); w.Code != 400 {
		t.Fatal("a non-package was accepted", w.Code)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/opkg/opkg-all/"+basePath, string(base)); w.Code != 405 {
		t.Fatal("a group accepted a publication", w.Code)
	}
	for _, repo := range []string{"opkg-a", "opkg-b", "opkg-private"} {
		if code := c.sign(p, repo, "signer"); code != 201 {
			t.Fatal("sign", repo, code)
		}
	}
	if code := c.sign(p, "opkg-all", "other"); code != 201 {
		t.Fatal("sign group with the other key", code)
	}
	reader := provisionReader(t, p, "opkg-consumer")
	if out, err := c.install(reader, "cratectl-opkg-hello", "opkg-all"); err == nil || !strings.Contains(out, "ignature") {
		t.Fatal("opkg trusted a Packages.sig made by another key", err, out)
	}
	if code := c.sign(p, "opkg-all", "signer"); code != 201 {
		t.Fatal("sign group", code)
	}
	if out, err := c.install(reader, "cratectl-opkg-hello", "opkg-all"); err != nil || !strings.Contains(out, "Hello from a governed opkg feed") {
		t.Fatal("opkg install through the group", err, out)
	}
	if out, err := c.install("not-a-valid-token-for-this-registry", "cratectl-opkg-hello", "opkg-all"); err == nil {
		t.Fatal("opkg installed without a valid credential", out)
	}

	if got := p.replicate("opkg-a"); got["copied"] != 2 {
		t.Fatal("replication opkg-a", got)
	}
	if got := p.replicate("opkg-b"); got["copied"] != 2 {
		t.Fatal("replication opkg-b", got)
	}
	if out, err := c.install(p.replicaReader, "cratectl-opkg-hello", "opkg-a", "opkg-b"); err != nil || !strings.Contains(out, "Hello from a governed opkg feed") {
		t.Fatal("opkg install from the replicas", err, out)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/opkg/opkg-a/"+basePath, string(base)); w.Code < 400 {
		t.Fatal("the replica accepted a publication", w.Code)
	}

	secure := provisionReader(t, p, "opkg-secure")
	if out, err := c.install(secure, "cratectl-opkg-hello", "opkg-private"); err == nil {
		t.Fatal("an ungranted reader installed", out)
	}
	grant := func(read bool, key string) {
		t.Helper()
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/repositories/opkg-private/grants", `{"actor": "opkg-secure", "read": `+map[bool]string{true: "true", false: "false"}[read]+`, "write": false}`, "Idempotency-Key", key); w.Code != 200 {
			t.Fatal("grant", w.Code, w.Body.String())
		}
	}
	grant(true, "opkg-grant")
	if out, err := c.install(secure, "cratectl-opkg-hello", "opkg-private"); err != nil || !strings.Contains(out, "Hello from a governed opkg feed") {
		t.Fatal("granted install", err, out)
	}
	grant(false, "opkg-revoke")
	if out, err := c.install(secure, "cratectl-opkg-hello", "opkg-private"); err == nil {
		t.Fatal("installed after revocation", out)
	}
	grant(true, "opkg-regrant")

	// The first member holding a package file owns it through the group:
	// opkg-b's copy of hello is not listed while opkg-a holds it, so a
	// denial at opkg-a withdraws hello from the group rather than releasing
	// it to opkg-b (ADR 0094).
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/opkg/opkg-b/"+helloPath, string(hello)); w.Code != 201 {
		t.Fatal("publish hello to the second member", w.Code, w.Body.String())
	}
	if code := c.sign(p, "opkg-b", "signer"); code != 201 {
		t.Fatal("sign the second member", code)
	}
	if out, err := c.available(reader, "cratectl-opkg-hello", "opkg-all"); err != nil || !strings.Contains(out, "cratectl-opkg-hello - 2.0-r1") {
		t.Fatal("opkg list through the group", err, out)
	}
	p.deny("opkg-a", helloPath, crypt.Digest(hello))
	if w := mavenHTTP(t, p.s, reader, "GET", "/opkg/opkg-all/Packages.sig", ""); w.Code != 409 {
		t.Fatal("a signature over a denied package was served", w.Code)
	}
	if code := c.sign(p, "opkg-all", "signer"); code != 201 {
		t.Fatal("re-sign group", code)
	}
	if out, err := c.install(reader, "cratectl-opkg-hello", "opkg-all"); err == nil {
		t.Fatal("opkg installed a denied package", out)
	}
	if out, err := c.available(reader, "cratectl-opkg-hello", "opkg-all"); err != nil || strings.Contains(out, "cratectl-opkg-hello - 2.0-r1") {
		t.Fatal("the group listed the second member's copy of a package its owner denies", err, out)
	}
	if out, err := c.available(reader, "cratectl-opkg-hello", "opkg-b"); err != nil || !strings.Contains(out, "cratectl-opkg-hello - 2.0-r1") {
		t.Fatal("opkg list of the second member's own copy", err, out)
	}
	w := mavenHTTP(t, p.s, secure, "GET", "/api/v1/search?q=cratectl-opkg-hello", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), `"repository":"opkg-a"`) || !strings.Contains(w.Body.String(), "opkg-private") {
		t.Fatal("search", w.Code, w.Body.String())
	}

	state, err := p.s.DB.ArtifactState(ctx, p.source, "opkg-private", helloPath)
	if err != nil {
		t.Fatal(err)
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	endpoint := "/api/v1/repositories/opkg-private/artifacts/lifecycle"
	input := store.ArtifactStateRequest{Path: helloPath, Digest: crypt.Digest(hello), Action: "delete", ExpectedRevision: state.Revision, Reason: "Retire the fixture package"}
	if w := api("PUT", endpoint, input, "opkg-delete"); w.Code != 200 {
		t.Fatal("retire", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, secure, "GET", "/opkg/opkg-private/Packages.sig", ""); w.Code != 409 {
		t.Fatal("a signature over a retired package was served", w.Code)
	}
	if code := c.sign(p, "opkg-private", "signer"); code != 201 {
		t.Fatal("re-sign after retirement", code)
	}
	if out, err := c.install(secure, "cratectl-opkg-hello", "opkg-private"); err == nil {
		t.Fatal("opkg installed a retired package", out)
	}
	state, err = p.s.DB.ArtifactState(ctx, p.source, "opkg-private", helloPath)
	if err != nil || !state.Deleted {
		t.Fatal("retirement state", state, err)
	}
	input.Action, input.ExpectedRevision, input.Reason = "restore", state.Revision, "Return the fixture package"
	if w := api("PUT", endpoint, input, "opkg-restore"); w.Code != 200 {
		t.Fatal("restore", w.Code, w.Body.String())
	}
	if code := c.sign(p, "opkg-private", "signer"); code != 201 {
		t.Fatal("re-sign after restore", code)
	}
	if out, err := c.install(secure, "cratectl-opkg-hello", "opkg-private"); err != nil || !strings.Contains(out, "Hello from a governed opkg feed") {
		t.Fatal("install after restore", err, out)
	}
	// Retention keeps each package's newest version per architecture (ADR
	// 0204): the older hello leaves the re-signed Packages, and opkg cannot
	// install it, until it is restored.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "opkg-retained", Format: store.OPKGFormat, Mode: "hosted", Access: "tenant"})
	oldPath := "cratectl-opkg-hello_1.0-r1_all.ipk"
	for _, f := range []struct {
		path string
		body []byte
	}{{basePath, base}, {oldPath, read(oldPath)}, {helloPath, hello}} {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/opkg/opkg-retained/"+f.path, string(f.body)); w.Code != 201 {
			t.Fatal("publish", f.path, w.Code, w.Body.String())
		}
	}
	if code := c.sign(p, "opkg-retained", "signer"); code != 201 {
		t.Fatal("sign the retained feed", code)
	}
	if out, err := c.installFile(reader, "opkg-retained", oldPath); err != nil || !strings.Contains(out, "Hello 1.0 from a governed opkg feed") {
		t.Fatal("opkg install of the older version", err, out)
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, "opkg-retained", 1)
	if progress["retired"] != int64(1) || items[oldPath].Status != "eligible" || items[helloPath].Status != "newest" || items[basePath].Status != "newest" {
		t.Fatal("package retention", progress, items)
	}
	if w := mavenHTTP(t, p.s, reader, "GET", "/opkg/opkg-retained/Packages.sig", ""); w.Code != 409 {
		t.Fatal("a signature over a retired package was served", w.Code)
	}
	if code := c.sign(p, "opkg-retained", "signer"); code != 201 {
		t.Fatal("re-sign after retention", code)
	}
	if out, err := c.available(reader, "cratectl-opkg-hello", "opkg-retained"); err != nil || strings.Contains(out, "1.0-r1") || !strings.Contains(out, "cratectl-opkg-hello - 2.0-r1") {
		t.Fatal("opkg list after retention", err, out)
	}
	if out, err := c.installFile(reader, "opkg-retained", oldPath); err == nil {
		t.Fatal("opkg installed a retired version", out)
	}
	if out, err := c.install(reader, "cratectl-opkg-hello", "opkg-retained"); err != nil || !strings.Contains(out, "Hello from a governed opkg feed") {
		t.Fatal("opkg install of the kept version", err, out)
	}
	restoreRetired(t, p.s, p.sourceOwner, "opkg-retained", items[oldPath])
	if code := c.sign(p, "opkg-retained", "signer"); code != 201 {
		t.Fatal("re-sign after the restore", code)
	}
	if out, err := c.installFile(reader, "opkg-retained", oldPath); err != nil || !strings.Contains(out, "Hello 1.0 from a governed opkg feed") {
		t.Fatal("opkg install of the restored version", err, out)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "GET", "/opkg/opkg-private/Packages.sig", ""); w.Code != 404 {
		t.Fatal("another tenant read the feed", w.Code)
	}
}

// Stock opkg installs through an opkg proxy of another tenant's hosted feed
// and verifies the upstream's own usign signature: the proxy caches the
// index, signature and packages, refuses publication and a package the
// index does not list, and a denial in the proxy's tenant refuses the
// download until it is lifted.
func TestOPKGProxyWithStockOpkg(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run opkg; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "opkg-proxy-other", true)
	defer done()
	ctx := context.Background()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "opkg-up", Format: store.OPKGFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "opkg-proxy", Format: store.OPKGFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: p.base + "/opkg/opkg-up/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-opkg"},
			Cache: store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	c, built := startOPKGClient(t, docker, p)
	basePath, helloPath := "cratectl-opkg-base_1.0-r1_all.ipk", "cratectl-opkg-hello_2.0-r1_all.ipk"
	hello, _ := os.ReadFile(filepath.Join(built, helloPath))
	for _, path := range []string{basePath, helloPath} {
		body, _ := os.ReadFile(filepath.Join(built, path))
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/opkg/opkg-up/"+path, string(body)); w.Code != 201 {
			t.Fatal("publish upstream", path, w.Code, w.Body.String())
		}
	}
	if code := c.sign(p, "opkg-up", "signer"); code != 201 {
		t.Fatal("sign upstream", code)
	}
	if out, err := c.install(p.replicaReader, "cratectl-opkg-hello", "opkg-proxy"); err != nil || !strings.Contains(out, "Hello from a governed opkg feed") {
		t.Fatal("opkg install through the proxy", err, out)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/opkg/opkg-proxy/"+helloPath, string(hello)); w.Code != 405 {
		t.Fatal("the proxy accepted a publication", w.Code)
	}
	cached := 0
	for _, path := range []string{"Packages.gz", "Packages.sig", basePath, helloPath} {
		if _, err := p.s.DB.ArtifactState(ctx, p.replica, "opkg-proxy", path); err == nil {
			cached++
		}
	}
	if cached != 4 {
		t.Fatal("proxy cache", cached)
	}
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/opkg/opkg-proxy/cratectl-unlisted_1.0-r0_all.ipk", ""); w.Code != 404 {
		t.Fatal("a package the index does not list was served", w.Code)
	}
	if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.replica, "opkg-proxy", helloPath, crypt.Digest(hello), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if out, err := c.install(p.replicaReader, "cratectl-opkg-hello", "opkg-proxy"); err == nil {
		t.Fatal("opkg installed a denied proxied package", out)
	}
	if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.replica, "opkg-proxy", helloPath, crypt.Digest(hello), "allowed")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if out, err := c.install(p.replicaReader, "cratectl-opkg-hello", "opkg-proxy"); err != nil || !strings.Contains(out, "Hello from a governed opkg feed") {
		t.Fatal("opkg install after the denial was lifted", err, out)
	}
	// A proxy that keeps nothing fresh installs from a revalidated feed
	// index, and with its source offline from its stale window.
	staleWindowCheck(t, p, "opkg-proxy", func(name string) {
		if out, err := c.install(p.replicaReader, "cratectl-opkg-hello", name); err != nil || !strings.Contains(out, "Hello from a governed opkg feed") {
			t.Fatal("opkg install through a never-fresh proxy", name, err, out)
		}
	})
}

// The opkg template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: in an OpenWrt container whose
// system trust holds the operator's CA and whose opkg keys include the
// publisher's, the template's curl publishes the ipk packages with a
// writer's header file, its usign steps sign the live Packages and publish
// the signature with an administrator's header file, and opkg installs
// through the customfeeds.conf line the template gives, with a reader's
// token.
func TestClientConfigurationOPKGTemplateWorksWithStockOpkg(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run opkg; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "opkg-template-other", true)
	defer done()
	p.s.PublicURL = strings.Replace(p.base, "127.0.0.1", "example.com", 1)
	const repo = "opkg-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.OPKGFormat, Mode: "hosted", Access: "tenant"})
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
	consume, rest, ok := strings.Cut(template, "\n\n# Sign the live Packages")
	sign, publish, ok2 := strings.Cut("# Sign the live Packages"+rest, "\n# Publish a package")
	if !ok || !ok2 {
		t.Fatal("the opkg template lost its signing or publication section", template)
	}
	publish = "# Publish a package" + publish
	var feedLine string
	for _, line := range strings.Split(consume, "\n") {
		if strings.HasPrefix(line, "src/gz ") {
			feedLine = line
		}
	}
	if feedLine == "" {
		t.Fatal("the opkg template has no feed line", consume)
	}
	c, built := startOPKGClient(t, docker, p)
	for name, body := range map[string]string{"writer.header": "Authorization: Bearer " + p.sourceOwner + "\n", "admin.header": "Authorization: Bearer " + p.sourceOwner + "\n"} {
		local := filepath.Join(c.private, name)
		if err := os.WriteFile(local, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		c.docker2(true, "cp", local, c.name+":/root/"+name)
	}
	// The fixture drops OpenWrt's own feeds; they return only while curl is
	// installed from them. The public mirror can fail for tens of seconds,
	// as it did for every attempt within six seconds on a CI runner, so
	// attempts back off for over a minute in all.
	feeds, err := exec.Command(docker, "run", "--rm", "--pull", "never", opkgClientImages[runtime.GOARCH], "cat", "/etc/opkg/distfeeds.conf").Output()
	if err != nil {
		t.Fatal("OpenWrt's feed configuration", err)
	}
	distfeeds := filepath.Join(c.private, "distfeeds.conf")
	if err := os.WriteFile(distfeeds, feeds, 0600); err != nil {
		t.Fatal(err)
	}
	c.docker2(true, "cp", distfeeds, c.name+":/etc/opkg/distfeeds.conf")
	if out, err := c.exec("for attempt in 1 2 3 4 5 6; do command -v curl >/dev/null && break; opkg update >/dev/null 2>&1; opkg install curl 2>&1 | tail -2; sleep $((attempt * 5)); done; rm -f /etc/opkg/distfeeds.conf; rm -rf /var/opkg-lists; command -v curl && " +
		"cat /root/ca.pem >> /etc/ssl/certs/ca-certificates.crt"); err != nil {
		t.Fatal("stock curl in the OpenWrt container", err, out)
	}
	packages, err := os.ReadDir(built)
	if err != nil || len(packages) < 2 {
		t.Fatal("built packages", err, len(packages))
	}
	for _, entry := range packages {
		if !strings.HasSuffix(entry.Name(), ".ipk") || strings.Contains(entry.Name(), "unsigned") {
			continue
		}
		script := fill(publish, "/private/path/writer.header", "/root/writer.header", "NAME_VERSION_ARCH.ipk", entry.Name())
		if out, err := c.exec("set -eu\ncd /fx\n" + script); err != nil {
			t.Fatal("publish with the template's curl", entry.Name(), err, out)
		}
	}
	script := fill(sign, "/private/path/admin.header", "/root/admin.header", "KEY.sec", "/root/signer.sec")
	if out, err := c.exec("set -eu\nmkdir -p /tmp/template-sign\ncd /tmp/template-sign\nrm -f Packages Packages.sig\n" + script); err != nil {
		t.Fatal("sign with the template's usign steps", err, out)
	}
	local := filepath.Join(c.private, "customfeeds.conf")
	if err := os.WriteFile(local, []byte(fill(feedLine, "READER_TOKEN", reader)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c.docker2(true, "cp", local, c.name+":/etc/opkg/customfeeds.conf")
	out, err := c.exec(`opkg remove --force-depends cratectl-opkg-hello cratectl-opkg-base >/dev/null 2>&1; rm -rf /var/opkg-lists;
opkg update 2>&1 && opkg install cratectl-opkg-hello 2>&1 && cratectl-opkg-hello`)
	if err != nil || !strings.Contains(out, "Hello from a governed opkg feed") {
		t.Fatal("opkg install through the template", err, out)
	}
}
