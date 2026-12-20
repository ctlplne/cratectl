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
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// vagrantClientImage is Debian 13's amd64 manifest: Vagrant publishes Linux
// builds for amd64 only, so arm64 hosts run it emulated.
const vagrantClientImage = "docker.io/library/debian@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d"

// vagrantPackage is the stock Vagrant 2.4.9 Debian package and its
// SHA-256 from HashiCorp's published SHA256SUMS.
const (
	vagrantPackage       = "vagrant_2.4.9-1_amd64.deb"
	vagrantPackageSHA256 = "42d830d05e6e9e647f8a5c854d9f5295e319dac74edd37d54b97b4f29cbbd70d"
)

func vagrantBox(t *testing.T, provider, note string) []byte {
	t.Helper()
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	tw := tar.NewWriter(z)
	for name, body := range map[string]string{"./metadata.json": `{"provider":"` + provider + `"}`, "./Vagrantfile": "# " + note + "\n", "./box.ovf": "<ovf/>\n"} {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))})
		tw.Write([]byte(body))
	}
	tw.Close()
	z.Close()
	return out.Bytes()
}

type vagrantClient struct {
	t                     *testing.T
	docker, name          string
	private, scheme, host string
}

func (c *vagrantClient) docker2(want bool, args ...string) string {
	c.t.Helper()
	var out bytes.Buffer
	cmd := exec.Command(c.docker, args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); (err == nil) != want {
		c.t.Fatal("docker", args[:min(len(args), 3)], err, out.String())
	}
	return out.String()
}

func (c *vagrantClient) exec(script string) (string, error) {
	var out bytes.Buffer
	cmd := exec.Command(c.docker, "exec", c.name, "sh", "-c", script)
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

// add runs stock vagrant box add for a catalog with the token as URL
// credentials after removing earlier boxes, and lists the boxes.
func (c *vagrantClient) add(token, repo, box string, extra ...string) (string, error) {
	c.t.Helper()
	// Vagrant authenticates every request to VAGRANT_SERVER_URL's host,
	// including box downloads, with VAGRANT_CLOUD_TOKEN.
	env := "VAGRANT_SERVER_URL=" + c.scheme + "://" + c.host + " VAGRANT_CLOUD_TOKEN=" + token
	return c.exec(env + ` vagrant box remove -f --all acme/` + box + ` >/dev/null 2>&1; ` + env + ` vagrant box add --no-tty --cacert /root/ca.pem --provider virtualbox ` + strings.Join(extra, " ") + ` ` +
		c.scheme + `://` + c.host + `/vagrant/` + repo + `/acme/` + box + ` 2>&1 && vagrant box list`)
}

// A release of Vagrant boxes: two versions of a box are published to a
// hosted build repository. Before promotion stock Vagrant cannot add the box
// from the stage. A release of the first version, approved and promoted,
// records it there, and Vagrant adds exactly that version, verifying the
// checksum the stage's catalog lists. A release of the second version makes
// it the stage's newest, which Vagrant adds by default, while the first stays
// available by version.
func TestVagrantReleasePromotionWithStockVagrant(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run vagrant; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	deb := filepath.Join(root, ".cache/cratectl-vagrant-2.4.9", vagrantPackage)
	raw, err := os.ReadFile(deb)
	if err != nil || crypt.Digest(raw) != vagrantPackageSHA256 {
		t.Fatal("the pinned stock Vagrant package is required at", deb, err)
	}
	const builds, prod = "boxes-builds", "boxes-prod"
	f, done := newReleaseFixtureWith(t, "vagrant-releases", store.VagrantFormat, builds, prod, true)
	defer done()
	p := f.p
	p.s.PublicURL = strings.Replace(p.base, "127.0.0.1", "example.com", 1)
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	base, _ := url.Parse(p.s.PublicURL)
	c := &vagrantClient{t: t, docker: docker, name: "cratectl-vagrant-" + strings.ToLower(token[:10]), private: t.TempDir(), scheme: base.Scheme, host: base.Host}
	if strings.TrimSpace(c.docker2(true, "images", "-q", vagrantClientImage)) == "" {
		c.docker2(true, "pull", "--platform", "linux/amd64", vagrantClientImage)
	}
	c.docker2(true, "run", "--detach", "--rm", "--platform", "linux/amd64", "--name", c.name, "--add-host", "example.com:host-gateway", vagrantClientImage, "sleep", "3600")
	defer exec.Command(docker, "stop", "--time", "1", c.name).Run()
	c.docker2(true, "cp", p.caFile, c.name+":/root/ca.pem")
	c.docker2(true, "cp", deb, c.name+":/root/"+vagrantPackage)
	if out, err := c.exec("dpkg -i /root/" + vagrantPackage + " >/dev/null 2>&1 && vagrant --version"); err != nil {
		t.Fatal("installing stock Vagrant", err, out)
	} else {
		t.Log(out)
	}
	for _, version := range []string{"1.0.0", "1.1.0"} {
		if w := mavenHTTP(t, p.s, f.builder, "PUT", "/vagrant/"+builds+"/acme/hello/"+version+"/virtualbox.box", string(vagrantBox(t, "virtualbox", "release "+version))); w.Code != 201 {
			t.Fatal("publish to the build repository", version, w.Code, w.Body.String())
		}
	}
	if out, err := c.add(f.reader, prod, "hello"); err == nil {
		t.Fatal("vagrant added the box from the stage before promotion", out)
	}
	if created := f.release("boxes", "1.0.0", "acme/hello/1.0.0/virtualbox.box"); len(created.Manifest) != 1 {
		t.Fatal("release manifest", created.Manifest)
	}
	f.promote("boxes", "1.0.0")
	if out, err := c.add(f.reader, prod, "hello"); err != nil || !strings.Contains(out, "acme/hello (virtualbox, 1.0.0") {
		t.Fatal("vagrant box add from the stage after promotion", err, out)
	}
	f.release("boxes", "1.1.0", "acme/hello/1.1.0/virtualbox.box")
	f.promote("boxes", "1.1.0")
	if out, err := c.add(f.reader, prod, "hello"); err != nil || !strings.Contains(out, "acme/hello (virtualbox, 1.1.0") {
		t.Fatal("vagrant box add of the newest promoted version", err, out)
	}
	if out, err := c.add(f.reader, prod, "hello", "--box-version", "1.0.0"); err != nil || !strings.Contains(out, "acme/hello (virtualbox, 1.0.0") {
		t.Fatal("vagrant box add of the first promoted version", err, out)
	}
}

// Stock Vagrant adds boxes from hosted and group repositories: it adds the
// newest version through a group (and a pinned one), refuses bad
// credentials and a box whose checksum differs, adds from a replica in
// another tenant, honours a restricted repository's grant and revocation,
// and a denied or retired version leaves the catalog until restored; a
// version denied at the group member holding it first leaves the group's
// catalog rather than giving way to a lower member's copy; a keep-one
// retention policy leaves only each box's newest version until a restore.
func TestVagrantBoxesWithStockVagrant(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run vagrant; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	deb := filepath.Join(root, ".cache/cratectl-vagrant-2.4.9", vagrantPackage)
	raw, err := os.ReadFile(deb)
	if err != nil || crypt.Digest(raw) != vagrantPackageSHA256 {
		t.Fatal("the pinned stock Vagrant package is required at", deb, err)
	}
	p, done := newReplicationPairWith(t, "vagrant-other", true)
	defer done()
	ctx := context.Background()
	p.s.PublicURL = strings.Replace(p.base, "127.0.0.1", "example.com", 1)
	p.repositories("boxes-a", store.VagrantFormat)
	p.repositories("boxes-b", store.VagrantFormat)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "boxes", Format: store.VagrantFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"boxes-a", "boxes-b"}}})
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "boxes-private", Format: store.VagrantFormat, Mode: "hosted", Access: "restricted"})

	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	base, _ := url.Parse(p.s.PublicURL)
	c := &vagrantClient{t: t, docker: docker, name: "cratectl-vagrant-" + strings.ToLower(token[:10]), private: t.TempDir(), scheme: base.Scheme, host: base.Host}
	if strings.TrimSpace(c.docker2(true, "images", "-q", vagrantClientImage)) == "" {
		c.docker2(true, "pull", "--platform", "linux/amd64", vagrantClientImage)
	}
	c.docker2(true, "run", "--detach", "--rm", "--platform", "linux/amd64", "--name", c.name, "--add-host", "example.com:host-gateway", vagrantClientImage, "sleep", "3600")
	defer exec.Command(docker, "stop", "--time", "1", c.name).Run()
	c.docker2(true, "cp", p.caFile, c.name+":/root/ca.pem")
	c.docker2(true, "cp", deb, c.name+":/root/"+vagrantPackage)
	if out, err := c.exec("dpkg -i /root/" + vagrantPackage + " >/dev/null 2>&1 && vagrant --version"); err != nil {
		t.Fatal("installing stock Vagrant", err, out)
	} else {
		t.Log(out)
	}
	v1, v2, other := vagrantBox(t, "virtualbox", "1.0.0"), vagrantBox(t, "virtualbox", "1.1.0"), vagrantBox(t, "virtualbox", "shadow")
	put := func(token, repo, path string, body []byte) int {
		return mavenHTTP(t, p.s, token, "PUT", "/vagrant/"+repo+"/"+path, string(body)).Code
	}
	if code := put(p.sourceOwner, "boxes-a", "acme/hello/1.0.0/libvirt.box", v1); code != 400 {
		t.Fatal("a box naming another provider was accepted", code)
	}
	for _, f := range []struct {
		repo, path string
		body       []byte
	}{{"boxes-a", "acme/hello/1.0.0/virtualbox.box", v1}, {"boxes-b", "acme/hello/1.1.0/virtualbox.box", v2}, {"boxes-b", "acme/hello/1.0.0/virtualbox.box", other},
		{"boxes-private", "acme/secure/1.0.0/virtualbox.box", v1}, {"boxes-private", "acme/secure/2.0.0/virtualbox.box", v2}} {
		if code := put(p.sourceOwner, f.repo, f.path, f.body); code != 201 {
			t.Fatal("publish", f.repo, f.path, code)
		}
	}
	if code := put(p.sourceOwner, "boxes", "acme/hello/9.0.0/virtualbox.box", v1); code != 405 {
		t.Fatal("a group accepted a publication", code)
	}
	reader := provisionReader(t, p, "box-consumer")
	out, err := c.add(reader, "boxes", "hello")
	if err != nil || !strings.Contains(out, "acme/hello (virtualbox, 1.1.0") {
		t.Fatal("vagrant box add through the group", err, out)
	}
	// A pinned version comes from the first member that holds it.
	if out, err := c.add(reader, "boxes", "hello", "--box-version", "1.0.0"); err != nil || !strings.Contains(out, "acme/hello (virtualbox, 1.0.0") {
		t.Fatal("pinned version", err, out)
	}
	if out, err := c.add("not-a-valid-token-for-this-registry", "boxes", "hello"); err == nil {
		t.Fatal("vagrant added a box without a valid credential", out)
	}

	// A replica in another tenant re-checks every box and serves vagrant.
	if got := p.replicate("boxes-b"); got["copied"] != 2 {
		t.Fatal("replication", got)
	}
	if out, err := c.add(p.replicaReader, "boxes-b", "hello"); err != nil || !strings.Contains(out, "acme/hello (virtualbox, 1.1.0") {
		t.Fatal("vagrant box add from the replica", err, out)
	}
	if code := put(p.replicaAdmin, "boxes-b", "acme/hello/3.0.0/virtualbox.box", v1); code < 400 {
		t.Fatal("the replica accepted a publication", code)
	}

	// A restricted repository serves vagrant only to granted readers.
	secure := provisionReader(t, p, "box-secure")
	if out, err := c.add(secure, "boxes-private", "secure"); err == nil {
		t.Fatal("an ungranted reader added a box", out)
	}
	grant := func(read bool, key string) {
		t.Helper()
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/repositories/boxes-private/grants", `{"actor": "box-secure", "read": `+map[bool]string{true: "true", false: "false"}[read]+`, "write": false}`, "Idempotency-Key", key); w.Code != 200 {
			t.Fatal("grant", w.Code, w.Body.String())
		}
	}
	grant(true, "box-grant")
	if out, err := c.add(secure, "boxes-private", "secure"); err != nil || !strings.Contains(out, "acme/secure (virtualbox, 2.0.0") {
		t.Fatal("granted add", err, out)
	}
	if code := put(secure, "boxes-private", "acme/secure/3.0.0/virtualbox.box", v1); code != 403 {
		t.Fatal("a reader published", code)
	}
	grant(false, "box-revoke")
	if out, err := c.add(secure, "boxes-private", "secure"); err == nil {
		t.Fatal("added after revocation", out)
	}
	grant(true, "box-regrant")

	// A denied version leaves the catalog: vagrant takes the newest
	// remaining version and cannot pin the denied one.
	p.deny("boxes-b", "acme/hello/1.1.0/virtualbox.box", crypt.Digest(v2))
	if out, err := c.add(reader, "boxes", "hello"); err != nil || !strings.Contains(out, "acme/hello (virtualbox, 1.0.0") {
		t.Fatal("vagrant after the denial", err, out)
	}
	if out, err := c.add(reader, "boxes", "hello", "--box-version", "1.1.0"); err == nil {
		t.Fatal("vagrant added a denied version", out)
	}
	w := mavenHTTP(t, p.s, secure, "GET", "/api/v1/search?q=acme", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "hello/1.1.0") || !strings.Contains(w.Body.String(), "acme/secure/2.0.0/virtualbox.box") {
		t.Fatal("search", w.Code, w.Body.String())
	}
	// boxes-a, which holds hello 1.0.0 first, owns it through the group:
	// denying it there leaves no 1.0.0 in the group's catalog rather than
	// boxes-b's shadow copy, and vagrant adds no hello at all until the
	// denial is lifted (ADR 0094).
	catalog := func() map[string]string {
		t.Helper()
		w := mavenHTTP(t, p.s, reader, "GET", "/vagrant/boxes/acme/hello", "")
		var metadata struct {
			Versions []struct {
				Version   string
				Providers []struct{ Name, Checksum string }
			}
		}
		if w.Code == 404 {
			return map[string]string{}
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &metadata) != nil {
			t.Fatal("group catalog", w.Code, w.Body.String())
		}
		versions := map[string]string{}
		for _, v := range metadata.Versions {
			for _, provider := range v.Providers {
				versions[v.Version] = provider.Checksum
			}
		}
		return versions
	}
	if got := catalog(); len(got) != 1 || got["1.0.0"] != crypt.Digest(v1) {
		t.Fatal("the group catalog before the owner's denial", got)
	}
	pairDecide(t, p, "boxes-a", "acme/hello/1.0.0/virtualbox.box", "denied")
	if got := catalog(); len(got) != 0 {
		t.Fatal("the group catalog listed a lower member's copy of a version its owner denies", got)
	}
	if out, err := c.add(reader, "boxes", "hello"); err == nil {
		t.Fatal("vagrant added a box version its owning member denies", out)
	}
	if out, err := c.add(reader, "boxes-b", "hello", "--box-version", "1.0.0"); err != nil || !strings.Contains(out, "acme/hello (virtualbox, 1.0.0") {
		t.Fatal("the second member's own copy", err, out)
	}
	pairDecide(t, p, "boxes-a", "acme/hello/1.0.0/virtualbox.box", "allowed")
	if out, err := c.add(reader, "boxes", "hello"); err != nil || !strings.Contains(out, "acme/hello (virtualbox, 1.0.0") {
		t.Fatal("vagrant after the denial was lifted", err, out)
	}

	// Lifecycle: retire the newest secure version, then restore it.
	path := "acme/secure/2.0.0/virtualbox.box"
	state, err := p.s.DB.ArtifactState(ctx, p.source, "boxes-private", path)
	if err != nil {
		t.Fatal(err)
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	endpoint := "/api/v1/repositories/boxes-private/artifacts/lifecycle"
	input := store.ArtifactStateRequest{Path: path, Digest: crypt.Digest(v2), Action: "delete", ExpectedRevision: state.Revision, Reason: "Retire the fixture box"}
	if w := api("PUT", endpoint, input, "box-delete"); w.Code != 200 {
		t.Fatal("retire", w.Code, w.Body.String())
	}
	if out, err := c.add(secure, "boxes-private", "secure"); err != nil || !strings.Contains(out, "acme/secure (virtualbox, 1.0.0") {
		t.Fatal("vagrant after retirement", err, out)
	}
	state, err = p.s.DB.ArtifactState(ctx, p.source, "boxes-private", path)
	if err != nil || !state.Deleted {
		t.Fatal("retirement state", state, err)
	}
	input.Action, input.ExpectedRevision, input.Reason = "restore", state.Revision, "Return the fixture box"
	if w := api("PUT", endpoint, input, "box-restore"); w.Code != 200 {
		t.Fatal("restore", w.Code, w.Body.String())
	}
	if out, err := c.add(secure, "boxes-private", "secure"); err != nil || !strings.Contains(out, "acme/secure (virtualbox, 2.0.0") {
		t.Fatal("vagrant after restore", err, out)
	}
	// Retention keeps each box's newest version per provider (ADR 0204):
	// older versions leave the catalog, and vagrant cannot add them, until
	// one is restored.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "boxes-retained", Format: store.VagrantFormat, Mode: "hosted", Access: "tenant"})
	for _, f := range []struct {
		path string
		body []byte
	}{{"acme/kept/1.0.0/virtualbox.box", v1}, {"acme/kept/1.1.0/virtualbox.box", v2}, {"acme/kept/2.0.0/virtualbox.box", other}} {
		if code := put(p.sourceOwner, "boxes-retained", f.path, f.body); code != 201 {
			t.Fatal("publish", f.path, code)
		}
	}
	// vagrant box list pads names to the longest installed one.
	listed := func(out, version string) bool {
		return regexp.MustCompile(`acme/kept\s+\(virtualbox, ` + regexp.QuoteMeta(version)).MatchString(out)
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, "boxes-retained", 1)
	if progress["retired"] != int64(2) || items["acme/kept/2.0.0/virtualbox.box"].Status != "newest" || items["acme/kept/1.1.0/virtualbox.box"].Status != "eligible" {
		t.Fatal("box retention", progress, items)
	}
	if out, err := c.add(reader, "boxes-retained", "kept"); err != nil || !listed(out, "2.0.0") {
		t.Fatal("vagrant after retention", err, out)
	}
	if out, err := c.add(reader, "boxes-retained", "kept", "--box-version", "1.1.0"); err == nil {
		t.Fatal("vagrant added a retired version", out)
	}
	restoreRetired(t, p.s, p.sourceOwner, "boxes-retained", items["acme/kept/1.1.0/virtualbox.box"])
	if out, err := c.add(reader, "boxes-retained", "kept", "--box-version", "1.1.0"); err != nil || !listed(out, "1.1.0") {
		t.Fatal("vagrant after a retired version was restored", err, out)
	}
	if out, err := c.add(reader, "boxes-retained", "kept", "--box-version", "1.0.0"); err == nil {
		t.Fatal("vagrant added a version still retired", out)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "GET", "/vagrant/boxes-private/acme/secure", ""); w.Code != 404 {
		t.Fatal("another tenant read the repository", w.Code)
	}
}

// Stock Vagrant adds boxes through a Vagrant proxy of an external catalog
// (served from loopback as Vagrant Cloud serves catalogs and storage): the
// proxy serves only SHA-256-checksummed providers pointing at itself,
// refuses a box whose bytes differ from the catalog's SHA-256, caches the
// admitted box, and a denial in the proxy's tenant refuses it until lifted.
func TestVagrantProxyWithStockVagrant(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run vagrant; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	deb := filepath.Join(root, ".cache/cratectl-vagrant-2.4.9", vagrantPackage)
	raw, err := os.ReadFile(deb)
	if err != nil || crypt.Digest(raw) != vagrantPackageSHA256 {
		t.Fatal("the pinned stock Vagrant package is required at", deb, err)
	}
	p, done := newReplicationPairWith(t, "vagrant-proxy-other", true)
	defer done()
	ctx := context.Background()
	p.s.PublicURL = strings.Replace(p.base, "127.0.0.1", "example.com", 1)
	good, tampered := vagrantBox(t, "virtualbox", "1.0.0"), vagrantBox(t, "virtualbox", "2.0.0")
	var upstreamURL string
	external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/catalog/acme/hello":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":"acme/hello","versions":[
{"version":"1.0.0","providers":[{"name":"virtualbox","url":"%[1]sfiles/1.0.0.box","checksum_type":"sha256","checksum":"%[2]s"}]},
{"version":"2.0.0","providers":[{"name":"virtualbox","url":"%[1]sfiles/2.0.0.box","checksum_type":"sha256","checksum":"%[3]s"}]},
{"version":"3.0.0","providers":[{"name":"virtualbox","url":"%[1]sfiles/3.0.0.box","checksum_type":"sha1","checksum":"0000000000000000000000000000000000000000"}]}]}`,
				upstreamURL, crypt.Digest(good), crypt.Digest(good))
		case "/catalog/files/1.0.0.box":
			w.Write(good)
		case "/catalog/files/2.0.0.box":
			w.Write(tampered)
		default:
			http.NotFound(w, r)
		}
	}))
	defer external.Close()
	upstreamURL = external.URL + "/catalog/"
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "boxes-proxy", Format: store.VagrantFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: upstreamURL, Networks: []string{"127.0.0.1/32"}},
			Cache: store.CacheSettings{FreshSeconds: 300, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	base, _ := url.Parse(p.s.PublicURL)
	c := &vagrantClient{t: t, docker: docker, name: "cratectl-vagrant-" + strings.ToLower(token[:10]), private: t.TempDir(), scheme: base.Scheme, host: base.Host}
	if strings.TrimSpace(c.docker2(true, "images", "-q", vagrantClientImage)) == "" {
		c.docker2(true, "pull", "--platform", "linux/amd64", vagrantClientImage)
	}
	c.docker2(true, "run", "--detach", "--rm", "--platform", "linux/amd64", "--name", c.name, "--add-host", "example.com:host-gateway", vagrantClientImage, "sleep", "3600")
	defer exec.Command(docker, "stop", "--time", "1", c.name).Run()
	c.docker2(true, "cp", p.caFile, c.name+":/root/ca.pem")
	c.docker2(true, "cp", deb, c.name+":/root/"+vagrantPackage)
	if out, err := c.exec("dpkg -i /root/" + vagrantPackage + " >/dev/null 2>&1 && vagrant --version"); err != nil {
		t.Fatal("installing stock Vagrant", err, out)
	}
	// The SHA-1-only version is not offered; the newest offered version's
	// bytes differ from its SHA-256 and are refused.
	w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/vagrant/boxes-proxy/acme/hello", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "3.0.0") || !strings.Contains(w.Body.String(), p.s.PublicURL+"/vagrant/boxes-proxy/acme/hello/1.0.0/virtualbox.box") {
		t.Fatal("proxy catalog", w.Code, w.Body.String())
	}
	if out, err := c.add(p.replicaReader, "boxes-proxy", "hello"); err == nil {
		t.Fatal("vagrant added a box whose bytes differ from the catalog", out)
	}
	if out, err := c.add(p.replicaReader, "boxes-proxy", "hello", "--box-version", "1.0.0"); err != nil || !strings.Contains(out, "acme/hello (virtualbox, 1.0.0") {
		t.Fatal("vagrant box add through the proxy", err, out)
	}
	if _, err := p.s.DB.ArtifactState(ctx, p.replica, "boxes-proxy", "acme/hello/1.0.0/virtualbox.box"); err != nil {
		t.Fatal("the proxy did not cache the box", err)
	}
	if _, err := p.s.DB.ArtifactState(ctx, p.replica, "boxes-proxy", "acme/hello/2.0.0/virtualbox.box"); err == nil {
		t.Fatal("the proxy cached a box whose bytes differ from the catalog")
	}
	if code := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/vagrant/boxes-proxy/acme/hello/9.0.0/virtualbox.box", string(good)).Code; code != 405 {
		t.Fatal("the proxy accepted a publication", code)
	}
	decide := func(decision string) {
		t.Helper()
		if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, p.replica, "boxes-proxy", "acme/hello/1.0.0/virtualbox.box", crypt.Digest(good), decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	if out, err := c.add(p.replicaReader, "boxes-proxy", "hello", "--box-version", "1.0.0"); err == nil {
		t.Fatal("vagrant added a denied proxied box", out)
	}
	decide("allowed")
	if out, err := c.add(p.replicaReader, "boxes-proxy", "hello", "--box-version", "1.0.0"); err != nil || !strings.Contains(out, "acme/hello (virtualbox, 1.0.0") {
		t.Fatal("vagrant after the denial was lifted", err, out)
	}
	// A proxy that keeps nothing fresh adds the box from revalidated
	// metadata, and with its source offline from its stale window.
	staleWindowCheck(t, p, "boxes-proxy", func(name string) {
		if out, err := c.add(p.replicaReader, name, "hello", "--box-version", "1.0.0"); err != nil || !strings.Contains(out, "acme/hello (virtualbox, 1.0.0") {
			t.Fatal("vagrant box add through a never-fresh proxy", name, err, out)
		}
	})
}

// The Vagrant template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: in a Debian container whose
// system trust holds the operator's CA, the template's curl publishes a box
// with a writer's header file, and stock Vagrant adds it through the
// VAGRANT_SERVER_URL and VAGRANT_CLOUD_TOKEN the template exports, with a
// reader's token file and the CA the template names.
func TestClientConfigurationVagrantTemplateWorksWithStockVagrant(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run vagrant; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	deb := filepath.Join(root, ".cache/cratectl-vagrant-2.4.9", vagrantPackage)
	raw, err := os.ReadFile(deb)
	if err != nil || crypt.Digest(raw) != vagrantPackageSHA256 {
		t.Fatal("the pinned stock Vagrant package is required at", deb, err)
	}
	p, done := newReplicationPairWith(t, "vagrant-template-other", true)
	defer done()
	p.s.PublicURL = strings.Replace(p.base, "127.0.0.1", "example.com", 1)
	const repo = "boxes-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.VagrantFormat, Mode: "hosted", Access: "tenant"})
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
	consume, publish, ok := strings.Cut(template, "\n\n# Publish a box")
	if !ok {
		t.Fatal("the Vagrant template lost its publication section", template)
	}
	publish = "# Publish a box" + publish
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	c := &vagrantClient{t: t, docker: docker, name: "cratectl-vagrant-" + strings.ToLower(token[:10]), private: t.TempDir()}
	if strings.TrimSpace(c.docker2(true, "images", "-q", vagrantClientImage)) == "" {
		c.docker2(true, "pull", "--platform", "linux/amd64", vagrantClientImage)
	}
	c.docker2(true, "run", "--detach", "--rm", "--platform", "linux/amd64", "--name", c.name, "--add-host", "example.com:host-gateway", vagrantClientImage, "sleep", "3600")
	defer exec.Command(docker, "stop", "--time", "1", c.name).Run()
	c.docker2(true, "cp", deb, c.name+":/root/"+vagrantPackage)
	c.docker2(true, "cp", p.caFile, c.name+":/root/ca.pem")
	if out, err := c.exec("dpkg -i /root/" + vagrantPackage + " >/dev/null 2>&1 && vagrant --version && " +
		"for attempt in 1 2 3; do apt-get -q update >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get -y -q install curl ca-certificates >/dev/null 2>&1; command -v curl >/dev/null && break; sleep 5; done; " +
		"cp /root/ca.pem /usr/local/share/ca-certificates/cratectl.crt && update-ca-certificates >/dev/null 2>&1 && command -v curl"); err != nil {
		t.Fatal("prepare stock Vagrant and curl", err, out)
	}
	files := map[string][]byte{"writer.header": []byte("Authorization: Bearer " + p.sourceOwner + "\n"), "reader.token": []byte(reader), "package.box": vagrantBox(t, "virtualbox", "template")}
	for name, body := range files {
		local := filepath.Join(c.private, name)
		if err := os.WriteFile(local, body, 0600); err != nil {
			t.Fatal(err)
		}
		c.docker2(true, "cp", local, c.name+":/root/"+name)
	}
	if out, err := c.exec("set -eu\ncd /root\n" + fill(publish, "/private/path/writer.header", "/root/writer.header", "ORG/BOX/VERSION/PROVIDER", "acme/hello/1.0.0/virtualbox")); err != nil {
		t.Fatal("publish with the template's curl", err, out)
	}
	out, err := c.exec("set -eu\ncd /root\n" + fill(consume, "/private/path/reader.token", "/root/reader.token", "/private/path/ca.crt", "/root/ca.pem", "ORG/BOX", "acme/hello") + "\nvagrant box list")
	if err != nil || !strings.Contains(out, "acme/hello (virtualbox, 1.0.0") {
		t.Fatal("vagrant box add through the template", err, out)
	}
}
