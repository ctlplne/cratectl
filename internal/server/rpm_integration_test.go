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
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// rpmClientImage is Fedora 43 (multi-architecture index), whose stock
// rpmbuild, rpmsign, gpg and dnf build, sign and install the fixtures.
const rpmClientImage = "docker.io/library/fedora@sha256:f01112b9a1f1d0504ad962d9adfa401425033f8ab067e0a821904ebdde5b8ca5"

const rpmFixtureSpecs = `mkdir -p /root/rpmbuild/SPECS && cd /root/rpmbuild/SPECS
cat > base.spec <<'SPEC'
Name: cratectl-base
Version: 1.0
Release: 1
Summary: Base fixture for cratectl RPM repositories
License: MIT
BuildArch: noarch
%description
A base package that hello depends on.
%install
mkdir -p %{buildroot}/usr/share/cratectl-base
echo base > %{buildroot}/usr/share/cratectl-base/base.txt
%files
/usr/share/cratectl-base/base.txt
SPEC
cat > hello.spec <<'SPEC'
Name: cratectl-hello
Version: 2.1
Release: 3
Epoch: 1
Summary: Hello fixture for cratectl RPM repositories
License: Apache-2.0
BuildArch: noarch
Requires: cratectl-base >= 1.0
%description
Prints a greeting.
%install
mkdir -p %{buildroot}/usr/share/cratectl-hello %{buildroot}/usr/bin
echo 'Hello from a governed RPM repository' > %{buildroot}/usr/share/cratectl-hello/hello.txt
printf '#!/bin/sh\ncat /usr/share/cratectl-hello/hello.txt\n' > %{buildroot}/usr/bin/cratectl-hello
chmod 755 %{buildroot}/usr/bin/cratectl-hello
%files
/usr/bin/cratectl-hello
/usr/share/cratectl-hello/hello.txt
SPEC
cat > hello-old.spec <<'SPEC'
Name: cratectl-hello
Version: 2.0
Release: 1
Epoch: 1
Summary: Hello fixture for cratectl RPM repositories
License: Apache-2.0
BuildArch: noarch
Requires: cratectl-base >= 1.0
%description
Prints an older greeting.
%install
mkdir -p %{buildroot}/usr/share/cratectl-hello %{buildroot}/usr/bin
echo 'Hello 2.0 from a governed RPM repository' > %{buildroot}/usr/share/cratectl-hello/hello.txt
printf '#!/bin/sh\ncat /usr/share/cratectl-hello/hello.txt\n' > %{buildroot}/usr/bin/cratectl-hello
chmod 755 %{buildroot}/usr/bin/cratectl-hello
%files
/usr/bin/cratectl-hello
/usr/share/cratectl-hello/hello.txt
SPEC
cat > unsigned.spec <<'SPEC'
Name: cratectl-unsigned
Version: 1.0
Release: 1
Summary: An unsigned fixture
License: MIT
BuildArch: noarch
%description
Never signed.
%install
mkdir -p %{buildroot}/usr/share/cratectl-unsigned
echo unsigned > %{buildroot}/usr/share/cratectl-unsigned/u.txt
%files
/usr/share/cratectl-unsigned/u.txt
SPEC
rpmbuild -bb --quiet base.spec hello.spec hello-old.spec unsigned.spec
cat > /tmp/key.batch <<'KEY'
%no-protection
Key-Type: RSA
Key-Length: 3072
Name-Real: cratectl fixture signer
Name-Email: signer@example.com
Expire-Date: 0
%commit
KEY
gpg --batch --quiet --gen-key /tmp/key.batch
gpg --export -a signer@example.com > /opt/key.pub
rpmsign --define '_gpg_name signer@example.com' --addsign /root/rpmbuild/RPMS/noarch/cratectl-base-1.0-1.noarch.rpm /root/rpmbuild/RPMS/noarch/cratectl-hello-2.1-3.noarch.rpm /root/rpmbuild/RPMS/noarch/cratectl-hello-2.0-1.noarch.rpm
rpm --import /opt/key.pub
rpm -K /root/rpmbuild/RPMS/noarch/cratectl-base-1.0-1.noarch.rpm /root/rpmbuild/RPMS/noarch/cratectl-hello-2.1-3.noarch.rpm /root/rpmbuild/RPMS/noarch/cratectl-hello-2.0-1.noarch.rpm
`

type rpmClient struct {
	t                *testing.T
	docker, name     string
	private, baseURL string
	// repoGPGCheck makes dnf verify repomd.xml.asc with the fixture key.
	repoGPGCheck bool
	// dnfOptions are added to dnf's install command line.
	dnfOptions string
	// plain marks a plain HTTP base URL, which needs no CA.
	plain bool
}

func (c *rpmClient) run(want bool, args ...string) string {
	c.t.Helper()
	var out bytes.Buffer
	cmd := exec.Command(c.docker, args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if (err == nil) != want {
		c.t.Fatal("docker", args[:min(len(args), 3)], err, out.String())
	}
	return out.String()
}

func (c *rpmClient) exec(script string) (string, error) {
	var out bytes.Buffer
	cmd := exec.Command(c.docker, "exec", c.name, "sh", "-c", script)
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

// configure points dnf at the named repositories with the token.
func (c *rpmClient) configure(token string, repos ...string) {
	c.t.Helper()
	var config strings.Builder
	repoGPGCheck := map[bool]string{true: "1", false: "0"}[c.repoGPGCheck]
	for _, repo := range repos {
		ca := "sslcacert=/opt/ca.pem\n"
		if c.plain {
			ca = ""
		}
		config.WriteString("[cratectl-" + repo + "]\nname=cratectl " + repo + "\nbaseurl=" + c.baseURL + "/rpm/" + repo + "/\n" + ca +
			"username=token\npassword=" + token + "\ngpgcheck=1\ngpgkey=file:///opt/key.pub\nrepo_gpgcheck=" + repoGPGCheck + "\nenabled=1\nmetadata_expire=0\nskip_if_unavailable=False\n\n")
	}
	file := filepath.Join(c.private, "cratectl.repo")
	if err := os.WriteFile(file, []byte(config.String()), 0600); err != nil {
		c.t.Fatal(err)
	}
	c.run(true, "cp", file, c.name+":/etc/yum.repos.d/cratectl.repo")
}

// available lists pkg among the named repositories' available packages
// with dnf, after clearing every cache; it fails when none offers it.
func (c *rpmClient) available(token, pkg string, repos ...string) (string, error) {
	c.t.Helper()
	c.configure(token, repos...)
	return c.exec(`dnf -q clean all >/dev/null 2>&1; dnf -q --disablerepo='*' --enablerepo='cratectl-*' list --available ` + pkg)
}

// install configures dnf with the named repositories and token, then
// installs pkg from them alone after clearing every cache and earlier
// fixture installation.
func (c *rpmClient) install(token, pkg string, repos ...string) (string, error) {
	c.t.Helper()
	c.configure(token, repos...)
	return c.exec(`for p in cratectl-hello cratectl-base cratectl-unsigned; do rpm -q $p >/dev/null && rpm -e --nodeps $p; done; dnf -q clean all >/dev/null 2>&1;
if rpm -q cratectl-hello >/dev/null; then echo 'fixture still installed'; exit 3; fi;
dnf -y ` + c.dnfOptions + ` --disablerepo='*' --enablerepo='cratectl-*' --setopt=install_weak_deps=False install ` + pkg + ` 2>&1 && if rpm -q cratectl-hello >/dev/null; then cratectl-hello; fi`)
}

// Stock rpmbuild, rpmsign and dnf use hosted and group RPM repositories:
// dnf installs a signed package and its dependency through a group, which
// keeps a package its owning member denies out of its repodata rather than
// listing a lower member's copy; dnf refuses an unsigned package under
// gpgcheck, installs from a replica in another tenant, honours grants and
// revocation on a restricted repository, stops installing a denied or
// retired package until it is restored, search hides a denied package, and
// a keep-one retention policy leaves only the newest version installable
// until a restore.
func TestRPMRepositoriesWithStockDNF(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run dnf; integration never silently skips", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "rpm-other", true)
	defer done()
	ctx := context.Background()
	p.repositories("rpm-a", store.RPMFormat)
	p.repositories("rpm-b", store.RPMFormat)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "rpm-all", Format: store.RPMFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"rpm-a", "rpm-b"}}})
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "rpm-private", Format: store.RPMFormat, Mode: "hosted", Access: "restricted"})

	c, built := startRPMClient(t, docker, p)
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(built, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	base, hello, unsigned := read("cratectl-base-1.0-1.noarch.rpm"), read("cratectl-hello-2.1-3.noarch.rpm"), read("cratectl-unsigned-1.0-1.noarch.rpm")
	// Publish with stock curl.
	header := filepath.Join(c.private, "owner.header")
	os.WriteFile(header, []byte("Authorization: Bearer "+p.sourceOwner+"\n"), 0600)
	publish := func(repo, path, file string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--cacert", p.caFile, "--header", "@"+header, "--upload-file", filepath.Join(built, file), "--output", "/dev/null", "--write-out", "%{http_code}", p.base+"/rpm/"+repo+"/"+path)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		return out.String()
	}
	if code := publish("rpm-a", "Packages/c/cratectl-base-9.9-9.noarch.rpm", "cratectl-base-1.0-1.noarch.rpm"); code != "409" {
		t.Fatal("a package was accepted at another coordinate", code)
	}
	for _, f := range []struct{ repo, file string }{{"rpm-b", "cratectl-base-1.0-1.noarch.rpm"}, {"rpm-a", "cratectl-hello-2.1-3.noarch.rpm"}, {"rpm-a", "cratectl-unsigned-1.0-1.noarch.rpm"},
		{"rpm-private", "cratectl-hello-2.1-3.noarch.rpm"}, {"rpm-private", "cratectl-base-1.0-1.noarch.rpm"}} {
		if code := publish(f.repo, "Packages/c/"+f.file, f.file); code != "201" {
			t.Fatal("publish", f, code)
		}
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/rpm/rpm-a/Packages/c/cratectl-junk-1-1.noarch.rpm", "not an rpm"); w.Code != 400 {
		t.Fatal("a non-RPM was accepted", w.Code)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/rpm/rpm-all/Packages/c/cratectl-base-1.0-1.noarch.rpm", string(base)); w.Code != 405 {
		t.Fatal("a group accepted a publication", w.Code)
	}

	// dnf installs the signed package and its dependency through the group.
	reader := provisionReader(t, p, "rpm-consumer")
	if out, err := c.install(reader, "cratectl-hello", "rpm-all"); err != nil || !strings.Contains(out, "Hello from a governed RPM repository") {
		t.Fatal("dnf install through the group", err, out)
	}
	if out, err := c.exec("rpm -q cratectl-base cratectl-hello"); err != nil || !strings.Contains(out, "cratectl-hello-2.1-3.noarch") {
		t.Fatal("installed packages", err, out)
	}
	// gpgcheck refuses the unsigned package; bad credentials fail.
	if out, err := c.install(reader, "cratectl-unsigned", "rpm-all"); err == nil {
		t.Fatal("dnf installed an unsigned package under gpgcheck", out)
	}
	if out, err := c.install("not-a-valid-token-for-this-registry", "cratectl-hello", "rpm-all"); err == nil {
		t.Fatal("dnf installed without a valid credential", out)
	}

	// A replica in another tenant re-reads every header and serves dnf.
	if got := p.replicate("rpm-a"); got["copied"] != 2 {
		t.Fatal("replication rpm-a", got)
	}
	if got := p.replicate("rpm-b"); got["copied"] != 1 {
		t.Fatal("replication rpm-b", got)
	}
	if out, err := c.install(p.replicaReader, "cratectl-hello", "rpm-a", "rpm-b"); err != nil || !strings.Contains(out, "Hello from a governed RPM repository") {
		t.Fatal("dnf install from the replica", err, out)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/rpm/rpm-a/Packages/c/cratectl-base-1.0-1.noarch.rpm", string(base)); w.Code < 400 {
		t.Fatal("the replica accepted a publication", w.Code)
	}

	// A restricted repository serves dnf only to granted readers.
	secure := provisionReader(t, p, "rpm-secure")
	if out, err := c.install(secure, "cratectl-hello", "rpm-private"); err == nil {
		t.Fatal("an ungranted reader installed", out)
	}
	grant := func(read bool, key string) {
		t.Helper()
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/repositories/rpm-private/grants", `{"actor": "rpm-secure", "read": `+map[bool]string{true: "true", false: "false"}[read]+`, "write": false}`, "Idempotency-Key", key); w.Code != 200 {
			t.Fatal("grant", w.Code, w.Body.String())
		}
	}
	grant(true, "rpm-grant")
	if out, err := c.install(secure, "cratectl-hello", "rpm-private"); err != nil || !strings.Contains(out, "Hello from a governed RPM repository") {
		t.Fatal("granted install", err, out)
	}
	if w := mavenHTTP(t, p.s, secure, "PUT", "/rpm/rpm-private/Packages/c/cratectl-unsigned-1.0-1.noarch.rpm", string(unsigned)); w.Code != 403 {
		t.Fatal("a reader published", w.Code)
	}
	grant(false, "rpm-revoke")
	if out, err := c.install(secure, "cratectl-hello", "rpm-private"); err == nil {
		t.Fatal("installed after revocation", out)
	}
	grant(true, "rpm-regrant")

	// Signed repository metadata (ADR 0124). cratectl never signs: an
	// administrator publishes the customer's key, signs the live repomd.xml
	// with stock gpg, and dnf with repo_gpgcheck verifies the signature.
	sign := func(repo, file string) int {
		t.Helper()
		w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/rpm/"+repo+"/repodata/repomd.xml", "")
		if w.Code != 200 {
			t.Fatal("repomd.xml to sign", repo, w.Code)
		}
		local := filepath.Join(c.private, "repomd.xml")
		if err := os.WriteFile(local, w.Body.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		c.run(true, "cp", local, c.name+":/tmp/repomd.xml")
		if out, err := c.exec("rm -f /tmp/repomd.xml.asc && gpg --batch --yes --armor --detach-sign --local-user signer@example.com --output /tmp/repomd.xml.asc " + file); err != nil {
			t.Fatal("gpg", err, out)
		}
		c.run(true, "cp", c.name+":/tmp/repomd.xml.asc", local+".asc")
		signature, err := os.ReadFile(local + ".asc")
		if err != nil {
			t.Fatal(err)
		}
		return mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/rpm/"+repo+"/repodata/repomd.xml.asc", string(signature)).Code
	}
	key, err := c.exec("cat /opt/key.pub")
	if err != nil {
		t.Fatal(err)
	}
	if code := sign("rpm-private", "/tmp/repomd.xml"); code != 409 {
		t.Fatal("a signature was accepted before the key", code)
	}
	if w := mavenHTTP(t, p.s, secure, "PUT", "/rpm/rpm-private/repodata/repomd.xml.key", key); w.Code != 403 {
		t.Fatal("a reader published the signing key", w.Code)
	}
	for _, repo := range []string{"rpm-private", "rpm-all"} {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/rpm/"+repo+"/repodata/repomd.xml.key", key); w.Code != 201 {
			t.Fatal("publish the signing key", repo, w.Code, w.Body.String())
		}
	}
	if code := sign("rpm-private", "/etc/hostname"); code != 422 {
		t.Fatal("a signature over other bytes was accepted", code)
	}
	c.repoGPGCheck = true
	if out, err := c.install(secure, "cratectl-hello", "rpm-private"); err == nil {
		t.Fatal("dnf accepted unsigned repodata under repo_gpgcheck", out)
	}
	for _, repo := range []string{"rpm-private", "rpm-all"} {
		if code := sign(repo, "/tmp/repomd.xml"); code != 201 {
			t.Fatal("sign repomd.xml", repo, code)
		}
	}
	if out, err := c.install(secure, "cratectl-hello", "rpm-private"); err != nil || !strings.Contains(out, "Hello from a governed RPM repository") {
		t.Fatal("dnf install with signed repodata", err, out)
	}
	if out, err := c.install(reader, "cratectl-hello", "rpm-all"); err != nil || !strings.Contains(out, "Hello from a governed RPM repository") {
		t.Fatal("dnf install through a group with signed repodata", err, out)
	}
	// A change to the repository fences the signature until it is signed
	// again.
	if code := publish("rpm-private", "Packages/c/cratectl-unsigned-1.0-1.noarch.rpm", "cratectl-unsigned-1.0-1.noarch.rpm"); code != "201" {
		t.Fatal("publish another package", code)
	}
	if w := mavenHTTP(t, p.s, secure, "GET", "/rpm/rpm-private/repodata/repomd.xml.asc", ""); w.Code != 404 {
		t.Fatal("a stale signature was served", w.Code)
	}
	if out, err := c.install(secure, "cratectl-hello", "rpm-private"); err == nil {
		t.Fatal("dnf accepted repodata whose signature is stale", out)
	}
	if code := sign("rpm-private", "/tmp/repomd.xml"); code != 201 {
		t.Fatal("re-sign repomd.xml", code)
	}
	if out, err := c.install(secure, "cratectl-hello", "rpm-private"); err != nil || !strings.Contains(out, "Hello from a governed RPM repository") {
		t.Fatal("dnf install after re-signing", err, out)
	}
	// A replica serves the source's signatures: it renders the same packages
	// with their source publication times into the same repomd.xml.
	for _, repo := range []string{"rpm-a", "rpm-b"} {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/rpm/"+repo+"/repodata/repomd.xml.key", key); w.Code != 201 {
			t.Fatal("publish the signing key", repo, w.Code, w.Body.String())
		}
		if code := sign(repo, "/tmp/repomd.xml"); code != 201 {
			t.Fatal("sign repomd.xml", repo, code)
		}
		if got := p.replicate(repo); got["copied"] != 2 {
			t.Fatal("replicate the key and signature", repo, got)
		}
		source := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/rpm/"+repo+"/repodata/repomd.xml", "")
		replica := mavenHTTP(t, p.s, p.replicaReader, "GET", "/rpm/"+repo+"/repodata/repomd.xml", "")
		if replica.Code != 200 || !bytes.Equal(replica.Body.Bytes(), source.Body.Bytes()) {
			t.Fatal("the replica's repomd.xml differs from the source's", repo, replica.Code, replica.Body.String(), source.Body.String())
		}
		if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/rpm/"+repo+"/repodata/repomd.xml.asc", ""); w.Code != 200 {
			t.Fatal("the replica did not serve the signature", repo, w.Code)
		}
	}
	if out, err := c.install(p.replicaReader, "cratectl-hello", "rpm-a", "rpm-b"); err != nil || !strings.Contains(out, "Hello from a governed RPM repository") {
		t.Fatal("dnf install from the replica with signed repodata", err, out)
	}
	c.repoGPGCheck = false

	// A denied package leaves repodata and search. The first member holding
	// a package location owns it through the group: rpm-b's copy of hello
	// is not listed while rpm-a holds it, so the denial at rpm-a withdraws
	// hello from the group rather than releasing it to rpm-b (ADR 0094).
	path := "Packages/c/cratectl-hello-2.1-3.noarch.rpm"
	if code := publish("rpm-b", path, "cratectl-hello-2.1-3.noarch.rpm"); code != "201" {
		t.Fatal("publish hello to the second member", code)
	}
	if out, err := c.available(reader, "cratectl-hello", "rpm-all"); err != nil || !strings.Contains(out, "cratectl-hello") {
		t.Fatal("dnf list through the group", err, out)
	}
	p.deny("rpm-a", path, crypt.Digest(hello))
	if out, err := c.install(reader, "cratectl-hello", "rpm-all"); err == nil {
		t.Fatal("dnf installed a denied package", out)
	}
	if out, err := c.available(reader, "cratectl-hello", "rpm-all"); err == nil {
		t.Fatal("the group listed the second member's copy of a package its owner denies", out)
	}
	if out, err := c.available(reader, "cratectl-hello", "rpm-b"); err != nil || !strings.Contains(out, "cratectl-hello") {
		t.Fatal("dnf list of the second member's own copy", err, out)
	}
	w := mavenHTTP(t, p.s, secure, "GET", "/api/v1/search?q=cratectl-hello", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), `"repository":"rpm-a"`) || !strings.Contains(w.Body.String(), "rpm-private") {
		t.Fatal("search", w.Code, w.Body.String())
	}

	// Lifecycle: retire the package, then restore it.
	state, err := p.s.DB.ArtifactState(ctx, p.source, "rpm-private", path)
	if err != nil {
		t.Fatal(err)
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	endpoint := "/api/v1/repositories/rpm-private/artifacts/lifecycle"
	input := store.ArtifactStateRequest{Path: path, Digest: crypt.Digest(hello), Action: "delete", ExpectedRevision: state.Revision, Reason: "Retire the fixture package"}
	if w := api("PUT", endpoint, input, "rpm-delete"); w.Code != 200 {
		t.Fatal("retire", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, secure, "GET", "/rpm/rpm-private/repodata/repomd.xml", ""); w.Code != 200 {
		t.Fatal("repomd after retirement", w.Code)
	}
	if out, err := c.install(secure, "cratectl-hello", "rpm-private"); err == nil {
		t.Fatal("dnf installed a retired package", out)
	}
	// Retirement changed the repodata, so its signature is withheld.
	if w := mavenHTTP(t, p.s, secure, "GET", "/rpm/rpm-private/repodata/repomd.xml.asc", ""); w.Code != 404 {
		t.Fatal("the signature was served after a retirement", w.Code)
	}
	state, err = p.s.DB.ArtifactState(ctx, p.source, "rpm-private", path)
	if err != nil || !state.Deleted {
		t.Fatal("retirement state", state, err)
	}
	input.Action, input.ExpectedRevision, input.Reason = "restore", state.Revision, "Return the fixture package"
	if w := api("PUT", endpoint, input, "rpm-restore"); w.Code != 200 {
		t.Fatal("restore", w.Code, w.Body.String())
	}
	if out, err := c.install(secure, "cratectl-hello", "rpm-private"); err != nil || !strings.Contains(out, "Hello from a governed RPM repository") {
		t.Fatal("install after restore", err, out)
	}
	// Restoring exactly the signed state serves the signature again, and dnf
	// verifies it.
	if w := mavenHTTP(t, p.s, secure, "GET", "/rpm/rpm-private/repodata/repomd.xml.asc", ""); w.Code != 200 {
		t.Fatal("the signature was withheld after an exact restore", w.Code)
	}
	c.repoGPGCheck = true
	if out, err := c.install(secure, "cratectl-hello", "rpm-private"); err != nil || !strings.Contains(out, "Hello from a governed RPM repository") {
		t.Fatal("dnf install with the restored signature", err, out)
	}
	c.repoGPGCheck = false
	// Retention keeps each package's newest version per architecture (ADR
	// 0204): dnf cannot install the older hello until it is restored.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "rpm-retained", Format: store.RPMFormat, Mode: "hosted", Access: "tenant"})
	oldPath := "Packages/c/cratectl-hello-2.0-1.noarch.rpm"
	for _, file := range []string{"cratectl-base-1.0-1.noarch.rpm", "cratectl-hello-2.0-1.noarch.rpm", "cratectl-hello-2.1-3.noarch.rpm"} {
		if code := publish("rpm-retained", "Packages/c/"+file, file); code != "201" {
			t.Fatal("publish", file, code)
		}
	}
	if out, err := c.install(reader, "cratectl-hello-1:2.0-1.noarch", "rpm-retained"); err != nil || !strings.Contains(out, "Hello 2.0 from a governed RPM repository") {
		t.Fatal("dnf install of the older version", err, out)
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, "rpm-retained", 1)
	if progress["retired"] != int64(1) || items[oldPath].Status != "eligible" || items[path].Status != "newest" || items["Packages/c/cratectl-base-1.0-1.noarch.rpm"].Status != "newest" {
		t.Fatal("package retention", progress, items)
	}
	if out, err := c.install(reader, "cratectl-hello-1:2.0-1.noarch", "rpm-retained"); err == nil {
		t.Fatal("dnf installed a retired version", out)
	}
	if out, err := c.install(reader, "cratectl-hello", "rpm-retained"); err != nil || !strings.Contains(out, "Hello from a governed RPM repository") {
		t.Fatal("dnf install of the kept version", err, out)
	}
	restoreRetired(t, p.s, p.sourceOwner, "rpm-retained", items[oldPath])
	if out, err := c.install(reader, "cratectl-hello-1:2.0-1.noarch", "rpm-retained"); err != nil || !strings.Contains(out, "Hello 2.0 from a governed RPM repository") {
		t.Fatal("dnf install of the restored version", err, out)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "GET", "/rpm/rpm-private/repodata/repomd.xml", ""); w.Code != 404 {
		t.Fatal("another tenant read the repository", w.Code)
	}
}

// startRPMClient starts a Fedora client container that reaches the test
// server as example.com, builds and signs the fixtures with stock rpmbuild
// and rpmsign, and copies them to the returned directory. The container
// stops when the test ends.
func startRPMClient(t *testing.T, docker string, p *replicationPair) (*rpmClient, string) {
	t.Helper()
	return startRPMClientAt(t, docker, strings.Replace(p.base, "127.0.0.1", "example.com", 1), p.caFile)
}

// startRPMClientAt starts the client for a server at baseURL, trusting caFile
// unless it is empty, as for a plain HTTP baseURL.
func startRPMClientAt(t *testing.T, docker, baseURL, caFile string) (*rpmClient, string) {
	t.Helper()
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	c := &rpmClient{t: t, docker: docker, name: "cratectl-rpm-" + strings.ToLower(token[:10]), private: t.TempDir(), baseURL: baseURL, plain: caFile == ""}
	if strings.TrimSpace(c.run(true, "images", "-q", rpmClientImage)) == "" {
		c.run(true, "pull", rpmClientImage)
	}
	c.run(true, "run", "--detach", "--rm", "--name", c.name, "--add-host", "example.com:host-gateway", rpmClientImage, "sleep", "1800")
	t.Cleanup(func() { exec.Command(docker, "stop", "--time", "1", c.name).Run() })
	if caFile != "" {
		c.run(true, "cp", caFile, c.name+":/opt/ca.pem")
	}
	// Package mirrors fail transiently; retry and require the tools.
	out, err := c.exec("for attempt in 1 2 3; do dnf -y -q install rpm-build rpm-sign gnupg2 >/dev/null 2>&1; command -v rpmbuild >/dev/null && command -v rpmsign >/dev/null && break; sleep 5; done; " +
		"command -v rpmbuild >/dev/null && command -v rpmsign >/dev/null && rpm --version && " + rpmFixtureSpecs)
	if err != nil {
		t.Fatal("building fixtures", err, out)
	}
	t.Log(out)
	built := filepath.Join(c.private, "built")
	c.run(true, "cp", c.name+":/root/rpmbuild/RPMS/noarch", built)
	return c, built
}

// Stock dnf installs through an RPM proxy of another tenant's hosted
// repository: the proxy caches repomd.xml, the data files it names and the
// packages; a data file repomd.xml does not name is refused; a denial in
// the proxy's tenant refuses the package download until it is lifted.
func TestRPMProxyWithStockDNF(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run dnf; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "rpm-proxy-other", true)
	defer done()
	ctx := context.Background()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "rpm-up", Format: store.RPMFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "rpm-proxy", Format: store.RPMFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: p.base + "/rpm/rpm-up/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-rpm"},
			Cache: store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	c, built := startRPMClient(t, docker, p)
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(built, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	base, hello := read("cratectl-base-1.0-1.noarch.rpm"), read("cratectl-hello-2.1-3.noarch.rpm")
	for path, body := range map[string][]byte{"Packages/c/cratectl-base-1.0-1.noarch.rpm": base, "Packages/c/cratectl-hello-2.1-3.noarch.rpm": hello} {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/rpm/rpm-up/"+path, string(body)); w.Code != 201 {
			t.Fatal("publish upstream", path, w.Code, w.Body.String())
		}
	}
	if out, err := c.install(p.replicaReader, "cratectl-hello", "rpm-proxy"); err != nil || !strings.Contains(out, "Hello from a governed RPM repository") {
		t.Fatal("dnf install through the proxy", err, out)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/rpm/rpm-proxy/Packages/c/cratectl-base-1.0-1.noarch.rpm", string(base)); w.Code != 405 {
		t.Fatal("the proxy accepted a publication", w.Code)
	}
	// The proxy cached repomd.xml, the data files and both packages.
	cached := 0
	for _, path := range []string{"repodata/repomd.xml", "Packages/c/cratectl-base-1.0-1.noarch.rpm", "Packages/c/cratectl-hello-2.1-3.noarch.rpm"} {
		if _, err := p.s.DB.ArtifactState(ctx, p.replica, "rpm-proxy", path); err == nil {
			cached++
		}
	}
	if cached != 3 {
		t.Fatal("proxy cache", cached)
	}
	// A data file the cached repomd.xml does not name is refused.
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/rpm/rpm-proxy/repodata/0000-primary.xml.gz", ""); w.Code != 404 {
		t.Fatal("an unnamed data file was served", w.Code)
	}
	// A denial in the proxy's tenant refuses the download.
	helloPath := "Packages/c/cratectl-hello-2.1-3.noarch.rpm"
	if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.replica, "rpm-proxy", helloPath, crypt.Digest(hello), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if out, err := c.install(p.replicaReader, "cratectl-hello", "rpm-proxy"); err == nil {
		t.Fatal("dnf installed a denied proxied package", out)
	}
	// Lifting the denial serves the cached package again.
	if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.replica, "rpm-proxy", helloPath, crypt.Digest(hello), "allowed")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/rpm/rpm-proxy/"+helloPath, ""); w.Code != 200 || crypt.Digest(w.Body.Bytes()) != crypt.Digest(hello) {
		t.Fatal("cached package after allowing", w.Code)
	}
	if out, err := c.install(p.replicaReader, "cratectl-hello", "rpm-proxy"); err != nil || !strings.Contains(out, "Hello from a governed RPM repository") {
		t.Fatal("dnf install after the denial was lifted", err, out)
	}
	// A proxy that keeps nothing fresh installs from revalidated repository
	// metadata, and with its source offline from its stale window.
	staleWindowCheck(t, p, "rpm-proxy", func(name string) {
		if out, err := c.install(p.replicaReader, "cratectl-hello", name); err != nil || !strings.Contains(out, "Hello from a governed RPM repository") {
			t.Fatal("dnf install through a never-fresh proxy", name, err, out)
		}
	})
}

// Stock dnf installs jq and its dependency from the public Fedora 43
// Everything repository through a cratectl RPM proxy, verifying each
// package's signature with the image's Fedora key; the proxy caches
// repomd.xml, the data files it names and the packages, and a denial of the
// cached jq package refuses it until the denial is lifted.
// A client that gives up on a slow cold fill does not end it (ADR 0198,
// DEFECT.0208). A mirror-like origin serves a repository cacheably but takes
// four seconds to answer every request for its primary metadata. With
// dnf's timeout at two seconds, dnf's first transfer gives up while the
// proxy's fill keeps going; dnf's retries join that fill, so dnf installs
// the package, and the origin is read once for the file.
func TestRPMProxyFillOutlivesAClientThatGaveUpWithStockDNF(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run dnf; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "rpm-slow-other", true)
	defer done()
	c, built := startRPMClient(t, docker, p)
	// The hosted repository builds the repodata the mirror serves.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "rpm-slow-up", Format: store.RPMFormat, Mode: "hosted", Access: "tenant"})
	files := map[string][]byte{}
	for _, name := range []string{"cratectl-base-1.0-1.noarch.rpm", "cratectl-hello-2.1-3.noarch.rpm"} {
		body, err := os.ReadFile(filepath.Join(built, name))
		if err != nil {
			t.Fatal(err)
		}
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/rpm/rpm-slow-up/Packages/c/"+name, string(body)); w.Code != 201 {
			t.Fatal("publish upstream", name, w.Code, w.Body.String())
		}
		files["Packages/c/"+name] = body
	}
	read := func(path string) []byte {
		t.Helper()
		w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/rpm/rpm-slow-up/"+path, "")
		if w.Code != 200 {
			t.Fatal("read the hosted repository", path, w.Code)
		}
		return w.Body.Bytes()
	}
	files["repodata/repomd.xml"] = read("repodata/repomd.xml")
	for _, m := range regexp.MustCompile(`<location href="(repodata/[^"]+)"`).FindAllStringSubmatch(string(files["repodata/repomd.xml"]), -1) {
		files[m[1]] = read(m[1])
	}
	var primaryReads atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/")
		body, ok := files[path]
		if !ok {
			w.WriteHeader(404)
			return
		}
		if strings.Contains(path, "primary") {
			primaryReads.Add(1)
			time.Sleep(4 * time.Second)
		}
		w.Header().Set("Cache-Control", "max-age=3600")
		w.Write(body)
	}))
	defer origin.Close()
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "rpm-slow", Format: store.RPMFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: origin.URL + "/", Networks: p.s.PrivateUpstreamNetworks},
			Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 3600, NegativeSeconds: 1}}})
	c.dnfOptions = "--setopt=timeout=2"
	if out, err := c.install(p.replicaReader, "cratectl-hello", "rpm-slow"); err != nil || !strings.Contains(out, "Hello from a governed RPM repository") {
		t.Fatal("dnf install through a slow cold proxy", err, out, failedRetrievals(t, p.ownerDSN, p.replica.Tenant, "rpm-slow"))
	}
	if n := primaryReads.Load(); n != 1 {
		t.Fatal("the proxy restarted the primary metadata fill", n)
	}
}

func TestRPMProxyOfThePublicFedoraMirrorWithStockDNF(t *testing.T) {
	if publicJourney(t) {
		return
	}
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run dnf; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "rpm-public-other", true)
	defer done()
	// Fedora's repository metadata exceeds the harness's 1 MiB object limit.
	blobs, err := blob.New(t.TempDir(), 512<<20)
	if err != nil {
		t.Fatal(err)
	}
	p.s.Blobs = blobs
	c, _ := startRPMClient(t, docker, p)
	arch, err := c.exec("uname -m")
	if err != nil {
		t.Fatal("client architecture", err, arch)
	}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "fedora-everything", Format: store.RPMFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: "https://dl.fedoraproject.org/pub/fedora/linux/releases/43/Everything/" + strings.TrimSpace(arch) + "/os/",
			Networks: []string{"0.0.0.0/0", "::/0"}}, Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}})
	// dnf keeps its default 30-second timeout: a fill it gives up on goes on,
	// and its retries wait for it (ADR 0198, DEFECT.0208).
	config := "[cratectl-fedora]\nname=cratectl fedora\nbaseurl=" + c.baseURL + "/rpm/fedora-everything/\nsslcacert=/opt/ca.pem\nusername=token\npassword=" + p.sourceOwner +
		"\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-43-" + strings.TrimSpace(arch) + "\nrepo_gpgcheck=0\nenabled=1\nmetadata_expire=0\nskip_if_unavailable=False\n"
	file := filepath.Join(c.private, "fedora.repo")
	if err := os.WriteFile(file, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	c.run(true, "cp", file, c.name+":/etc/yum.repos.d/cratectl-fedora.repo")
	install := func() (string, error) {
		var out string
		var err error
		for attempt := 0; attempt < 3; attempt++ {
			out, err = c.exec(`rpm -q jq >/dev/null && rpm -e --nodeps jq; dnf -q clean all >/dev/null 2>&1;
dnf -y --disablerepo='*' --enablerepo='cratectl-fedora' --setopt=install_weak_deps=False install jq 2>&1 && jq --version`)
			if err == nil || strings.Contains(out, "403") {
				break
			}
		}
		return out, err
	}
	out, err := install()
	if err != nil || !strings.Contains(out, "jq-") {
		t.Fatal("dnf install jq through the public proxy", err, out, failedRetrievals(t, p.ownerDSN, p.source.Tenant, "fedora-everything"))
	}
	t.Log(out)
	w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/repositories/fedora-everything/artifacts?limit=200&metadata=omit", "")
	var listing struct {
		Items []struct{ Path, Digest string }
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &listing) != nil {
		t.Fatal("proxy listing", w.Code, w.Body.String())
	}
	var jq struct{ Path, Digest string }
	repomd := false
	for _, item := range listing.Items {
		switch {
		case item.Path == "repodata/repomd.xml":
			repomd = true
		case strings.HasPrefix(item.Path, "Packages/j/jq-") && strings.HasSuffix(item.Path, ".rpm"):
			jq = item
		}
	}
	if !repomd || jq.Path == "" {
		t.Fatal("the proxy did not cache repomd.xml and jq", listing.Items)
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	decide := func(decision, key string) {
		t.Helper()
		if w := api("PUT", "/api/v1/repositories/fedora-everything/decisions", map[string]any{"path": jq.Path, "digest": jq.Digest, "decision": decision}, key); w.Code != 200 {
			t.Fatal("decision", decision, w.Code, w.Body.String())
		}
	}
	decide("denied", "rpm-public-deny")
	if out, err := install(); err == nil {
		t.Fatal("dnf installed a denied cached package", out)
	}
	decide("allowed", "rpm-public-allow")
	if out, err := install(); err != nil || !strings.Contains(out, "jq-") {
		t.Fatal("dnf install jq after the denial was lifted", err, out)
	}
}

// failedRetrievals reports a proxy's failed fills (path, upstream status and
// failure class), so a failure against a public source, whose client may
// print truncated URLs, names its cause.
func failedRetrievals(t *testing.T, ownerDSN, tenant, repo string) string {
	t.Helper()
	ctx := context.Background()
	owner, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		return "failed retrievals unavailable: " + err.Error()
	}
	defer owner.Close(ctx)
	rows, err := owner.Query(ctx, `SELECT left(path,200),last_status,left(last_error,100) FROM cratectl.retrievals WHERE tenant=$1 AND repository=$2 AND state='failed' ORDER BY path LIMIT 10`, tenant, repo)
	if err != nil {
		return "failed retrievals unavailable: " + err.Error()
	}
	defer rows.Close()
	var report []string
	for rows.Next() {
		var path, failure string
		var status int
		if rows.Scan(&path, &status, &failure) == nil {
			report = append(report, path+": upstream_status="+strconv.Itoa(status)+" failure="+failure)
		}
	}
	return "failed retrievals: " + strings.Join(report, "; ")
}

// The RPM template, copied from the console in stock Chromium, works as
// written once its placeholders are filled. In a Fedora container whose
// system trust holds the operator's CA, the template's curl publishes the
// signed packages rpmbuild produced, with a writer's header file, and dnf
// installs through the .repo file the template names, with a reader's token
// and the publisher's key.
func TestClientConfigurationRPMTemplateWorksWithStockDNF(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run dnf; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "rpm-template-other", true)
	defer done()
	p.s.PublicURL = strings.Replace(p.base, "127.0.0.1", "example.com", 1)
	const repo = "rpm-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.RPMFormat, Mode: "hosted", Access: "tenant"})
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
	repoBlock, publish, ok := strings.Cut(template, "\n\n# Publish a package")
	if !ok {
		t.Fatal("the RPM template lost its publication section", template)
	}
	publish = "# Publish a package" + publish
	first, repoFile, _ := strings.Cut(repoBlock, "\n")
	repoPath, _, ok := strings.Cut(strings.TrimPrefix(first, "# "), " ")
	if !ok || !strings.HasPrefix(repoPath, "/etc/yum.repos.d/") {
		t.Fatal("the RPM template names no .repo file", first)
	}
	c, _ := startRPMClient(t, docker, p)
	if out, err := c.exec("cp /opt/ca.pem /etc/pki/ca-trust/source/anchors/cratectl.pem && update-ca-trust"); err != nil {
		t.Fatal("trust the operator's CA", err, out)
	}
	header := filepath.Join(c.private, "writer.header")
	if err := os.WriteFile(header, []byte("Authorization: Bearer "+p.sourceOwner+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c.run(true, "cp", header, c.name+":/opt/writer.header")
	for _, rpm := range []string{"cratectl-base-1.0-1.noarch.rpm", "cratectl-hello-2.1-3.noarch.rpm"} {
		script := fill(publish, "/private/path/writer.header", "/opt/writer.header", "NAME-VERSION-RELEASE.ARCH.rpm", rpm, "FIRST-LETTER", rpm[:1])
		if out, err := c.exec("set -eu\ncd /root/rpmbuild/RPMS/noarch\n" + script); err != nil {
			t.Fatal("publish with the template's curl", rpm, err, out)
		}
	}
	local := filepath.Join(c.private, "template.repo")
	if err := os.WriteFile(local, []byte(fill(repoFile, "/private/path/ca.crt", "/opt/ca.pem", "READER_TOKEN", reader, "/private/path/package-signing-key.asc", "/opt/key.pub")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c.run(true, "cp", local, c.name+":"+repoPath)
	out, err := c.exec("chmod 0600 " + repoPath + " && dnf -q clean all >/dev/null 2>&1; dnf -y --disablerepo='*' --enablerepo='cratectl-" + repo + "' --setopt=install_weak_deps=False install cratectl-hello 2>&1 && cratectl-hello")
	if err != nil || !strings.Contains(out, "Hello from a governed RPM repository") {
		t.Fatal("dnf install through the template", err, out)
	}
}
