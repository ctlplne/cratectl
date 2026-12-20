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
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/nix"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// nixClientImage is Nix 2.32.4 (multi-architecture index).
const nixClientImage = "docker.io/nixos/nix@sha256:0d9c872db1ca2f3eaa4a095baa57ed9b72c09d53a0905a4428813f61f0ea98db"

// nixFixtures builds a store path that references another, makes two
// signing keys, and prints both paths and the trusted public key.
const nixFixtures = `set -e
nix key generate-secret --key-name cratectl-signer > /root/signer.sec
nix key generate-secret --key-name cratectl-other > /root/other.sec
echo dep > /tmp/dep
DEP=$(nix-store --add /tmp/dep)
OUT=$(nix-build --no-out-link -E "derivation { name = \"cratectl-nix-hello\"; system = builtins.currentSystem; builder = \"/bin/sh\"; args = [\"-c\" \"echo Hello from a governed Nix cache > \$out; echo \${builtins.storePath \"$DEP\"} >> \$out\"]; }" 2>/dev/null)
echo "DEP=$DEP"
echo "OUT=$OUT"
echo "DRV=$(nix-store -q --deriver $OUT)"
echo "PUB=$(nix key convert-secret-to-public < /root/signer.sec)"
`

type nixClient struct {
	t                     *testing.T
	docker, name          string
	private, scheme, host string
	dep, out, drv, pub    string
}

func (c *nixClient) docker2(want bool, args ...string) string {
	c.t.Helper()
	var out bytes.Buffer
	cmd := exec.Command(c.docker, args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); (err == nil) != want {
		c.t.Fatal("docker", args[:min(len(args), 3)], err, out.String())
	}
	return out.String()
}

func (c *nixClient) exec(script string) (string, error) {
	var out bytes.Buffer
	cmd := exec.Command(c.docker, "exec", "-e", "NIX_CONFIG=experimental-features = nix-command\nnetrc-file = /root/.netrc\nssl-cert-file = /root/ca.pem\nnarinfo-cache-negative-ttl = 0\nnarinfo-cache-positive-ttl = 0", c.name, "sh", "-c", script)
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func (c *nixClient) netrc(token string) {
	c.t.Helper()
	local := filepath.Join(c.private, "netrc")
	if err := os.WriteFile(local, []byte("machine "+strings.Split(c.host, ":")[0]+" login token password "+token+"\n"), 0600); err != nil {
		c.t.Fatal(err)
	}
	c.docker2(true, "cp", local, c.name+":/root/.netrc")
}

func (c *nixClient) cache(repo string) string { return c.scheme + "://" + c.host + "/nix/" + repo }

// upload copies a store path's closure to a hosted cache with stock nix
// copy, signing with the named key.
func (c *nixClient) upload(token, repo, key, path string) (string, error) {
	c.t.Helper()
	c.netrc(token)
	return c.exec(`nix copy --to '` + c.cache(repo) + `?secret-key=/root/` + key + `.sec&compression=xz' ` + path + ` 2>&1`)
}

// realise deletes both fixture paths locally, then substitutes the
// referencing path from the named caches alone with stock nix-store.
func (c *nixClient) realise(token string, repos ...string) (string, error) {
	c.t.Helper()
	c.netrc(token)
	var caches []string
	for _, repo := range repos {
		caches = append(caches, c.cache(repo))
	}
	// The derivation keeps its input alive, so it is deleted too.
	return c.exec(`nix-store --delete ` + c.out + ` ` + c.drv + ` ` + c.dep + ` >/dev/null 2>&1; rm -rf /root/.cache/nix; test ! -e ` + c.out + ` && test ! -e ` + c.dep + ` &&
nix-store -r ` + c.out + ` --option substituters '` + strings.Join(caches, " ") + `' --option trusted-public-keys '` + c.pub + `' 2>&1 && cat ` + c.out)
}

func startNixClient(t *testing.T, docker string, p *replicationPair) *nixClient {
	t.Helper()
	return startNixClientAt(t, docker, strings.Replace(p.base, "127.0.0.1", "example.com", 1), p.caFile)
}

// startNixClientAt starts the client for a server at baseURL, trusting
// caFile unless it is empty, as for a plain HTTP baseURL.
func startNixClientAt(t *testing.T, docker, baseURL, caFile string) *nixClient {
	t.Helper()
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	c := &nixClient{t: t, docker: docker, name: "cratectl-nix-" + strings.ToLower(token[:10]), private: t.TempDir(), scheme: base.Scheme, host: base.Host}
	if strings.TrimSpace(c.docker2(true, "images", "-q", nixClientImage)) == "" {
		c.docker2(true, "pull", nixClientImage)
	}
	c.docker2(true, "run", "--detach", "--rm", "--name", c.name, "--add-host", "example.com:host-gateway", nixClientImage, "sleep", "3600")
	t.Cleanup(func() { exec.Command(docker, "stop", "--time", "1", c.name).Run() })
	if caFile == "" {
		// nix reads /root/ca.pem as its certificate file; plain HTTP needs
		// no CA, so it stays empty.
		caFile = filepath.Join(c.private, "no-ca.pem")
		if err := os.WriteFile(caFile, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c.docker2(true, "cp", caFile, c.name+":/root/ca.pem")
	out, err := c.exec(nixFixtures)
	if err != nil {
		t.Fatal("building fixtures", err, out)
	}
	for line := range strings.SplitSeq(out, "\n") {
		if v, ok := strings.CutPrefix(line, "DEP="); ok {
			c.dep = v
		} else if v, ok := strings.CutPrefix(line, "OUT="); ok {
			c.out = v
		} else if v, ok := strings.CutPrefix(line, "DRV="); ok {
			c.drv = v
		} else if v, ok := strings.CutPrefix(line, "PUB="); ok {
			c.pub = v
		}
	}
	if c.dep == "" || c.out == "" || c.drv == "" || c.pub == "" {
		t.Fatal("fixtures", out)
	}
	return c
}

// narInfoPath is the cache path of a store path's .narinfo.
func narInfoPath(storePath string) string {
	return storePath[len("/nix/store/"):len("/nix/store/")+32] + ".narinfo"
}

// A release of Nix store paths: stock nix copy uploads a signed closure (a
// path and its dependency) to a hosted build cache. Before promotion stock
// nix-store cannot substitute the path from the stage. A release naming both
// paths' .narinfo files records each with its NAR; approved and promoted,
// they are at the stage, and nix-store substitutes the closure from there,
// checking the publisher's signatures. A release cannot name a NAR alone.
func TestNixReleasePromotionWithStockNix(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run nix; integration never silently skips", err)
	}
	const builds, prod = "nix-builds", "nix-prod"
	f, done := newReleaseFixtureWith(t, "nix-releases", store.NixFormat, builds, prod, true)
	defer done()
	c := startNixClient(t, docker, f.p)
	if out, err := c.upload(f.builder, builds, "signer", c.out); err != nil {
		t.Fatal("nix copy to the build cache", err, out)
	}
	if out, err := c.realise(f.reader, prod); err == nil {
		t.Fatal("nix-store substituted from the stage before promotion", out)
	}
	created := f.release("hello", "1.0.0", narInfoPath(c.out), narInfoPath(c.dep))
	nars := 0
	for _, a := range created.Manifest {
		if strings.HasPrefix(a.Path, "nar/") {
			nars++
		}
	}
	if len(created.Manifest) != 4 || nars != 2 {
		t.Fatal("the release did not record each .narinfo with its NAR", created.Manifest)
	}
	for _, a := range created.Manifest {
		if strings.HasPrefix(a.Path, "nar/") {
			body, _ := json.Marshal(map[string]any{"name": "hello-nar", "version": "1.0.0", "artifacts": []map[string]string{{"repository": builds, "path": a.Path}}})
			if code, out := f.call(f.builder, "POST", "/api/v1/releases", string(body)); code != 409 || !strings.Contains(out, "not a .narinfo") {
				t.Fatal("a release named a NAR alone", code, out)
			}
			break
		}
	}
	f.promote("hello", "1.0.0")
	if out, err := c.realise(f.reader, prod); err != nil || !strings.Contains(out, "Hello from a governed Nix cache") {
		t.Fatal("nix-store -r from the stage after promotion", err, out)
	}
}

// Stock nix copy uploads signed closures to hosted Nix caches, and stock
// nix-store substitutes them: through a group whose members split the
// closure, refusing paths signed by an untrusted key and bad credentials,
// from a replica in another tenant, and from a restricted cache only while
// granted. A denied or retired NAR makes its path unavailable until
// allowed or restored; through a group, a NAR denied at the member holding
// the path first leaves it absent rather than served from a lower member.
func TestNixCachesWithStockNix(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run nix; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "nix-other", true)
	defer done()
	ctx := context.Background()
	p.repositories("nix-a", store.NixFormat)
	p.repositories("nix-b", store.NixFormat)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "nix-all", Format: store.NixFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"nix-a", "nix-b"}}})
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "nix-untrusted", Format: store.NixFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "nix-private", Format: store.NixFormat, Mode: "hosted", Access: "restricted"})
	c := startNixClient(t, docker, p)
	// nix-a holds the whole closure, nix-b the dependency alone.
	for _, u := range []struct{ repo, key, path string }{{"nix-a", "signer", c.out}, {"nix-b", "signer", c.dep}, {"nix-untrusted", "other", c.out}, {"nix-private", "signer", c.out}} {
		if out, err := c.upload(p.sourceOwner, u.repo, u.key, u.path); err != nil {
			t.Fatal("nix copy", u, err, out)
		}
	}
	reader := provisionReader(t, p, "nix-consumer")
	if w := mavenHTTP(t, p.s, reader, "PUT", "/nix/nix-a/"+narInfoPath(c.out), "x"); w.Code != 403 {
		t.Fatal("a reader published", w.Code)
	}
	if out, err := c.realise(reader, "nix-all"); err != nil || !strings.Contains(out, "Hello from a governed Nix cache") {
		t.Fatal("nix-store -r through the group", err, out)
	}
	// Search finds the .narinfo by the package name in its store path.
	if w := mavenHTTP(t, p.s, reader, "GET", "/api/v1/search?q=cratectl-nix-hello", ""); w.Code != 200 || !strings.Contains(w.Body.String(), narInfoPath(c.out)) {
		t.Fatal("search by store-path name", w.Code, w.Body.String())
	}
	if out, err := c.realise(reader, "nix-untrusted"); err == nil {
		t.Fatal("nix substituted paths signed by an untrusted key", out)
	}
	if out, err := c.realise("not-a-valid-token-for-this-registry", "nix-all"); err == nil {
		t.Fatal("nix substituted without a valid credential", out)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/nix/nix-all/"+narInfoPath(c.out), "x"); w.Code != 405 {
		t.Fatal("a group accepted a publication", w.Code)
	}

	// A replica in another tenant re-checks every object and serves nix.
	if got := p.replicate("nix-a"); got["copied"] != 4 {
		t.Fatal("replication", got)
	}
	if out, err := c.realise(p.replicaReader, "nix-a"); err != nil || !strings.Contains(out, "Hello from a governed Nix cache") {
		t.Fatal("nix-store -r from the replica", err, out)
	}

	// A restricted cache serves only granted readers.
	secure := provisionReader(t, p, "nix-secure")
	if out, err := c.realise(secure, "nix-private"); err == nil {
		t.Fatal("an ungranted reader substituted", out)
	}
	grant := func(read bool, key string) {
		t.Helper()
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/repositories/nix-private/grants", `{"actor": "nix-secure", "read": `+map[bool]string{true: "true", false: "false"}[read]+`, "write": false}`, "Idempotency-Key", key); w.Code != 200 {
			t.Fatal("grant", w.Code, w.Body.String())
		}
	}
	grant(true, "nix-grant")
	if out, err := c.realise(secure, "nix-private"); err != nil || !strings.Contains(out, "Hello from a governed Nix cache") {
		t.Fatal("granted substitution", err, out)
	}
	grant(false, "nix-revoke")
	if out, err := c.realise(secure, "nix-private"); err == nil {
		t.Fatal("substituted after revocation", out)
	}
	grant(true, "nix-regrant")

	// nix-b now holds the whole closure too. nix-a, which holds the path
	// first, owns it through the group: denying its NAR there makes the
	// path absent from the group rather than served from nix-b's copy
	// (ADR 0094), while nix-b still serves its own. The path is substituted
	// from nix-a first, since earlier substitutions deleted it locally.
	if out, err := c.realise(reader, "nix-a"); err != nil || !strings.Contains(out, "Hello from a governed Nix cache") {
		t.Fatal("nix-store -r from the first member", err, out)
	}
	if out, err := c.upload(p.sourceOwner, "nix-b", "signer", c.out); err != nil {
		t.Fatal("nix copy to the second member", err, out)
	}
	if out, err := c.realise(reader, "nix-b"); err != nil || !strings.Contains(out, "Hello from a governed Nix cache") {
		t.Fatal("nix-store -r from the second member", err, out)
	}
	stored := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/nix/nix-a/"+narInfoPath(c.out), "")
	parsed, err := nix.ParseNarInfo(stored.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	p.deny("nix-a", parsed.URL, parsed.FileSHA256)
	if w := mavenHTTP(t, p.s, reader, "GET", "/nix/nix-all/"+narInfoPath(c.out), ""); w.Code != 404 {
		t.Fatal("a .narinfo whose NAR is denied was served", w.Code)
	}
	if out, err := c.realise(reader, "nix-all"); err == nil {
		t.Fatal("nix substituted a path whose NAR is denied", out)
	}
	if out, err := c.realise(reader, "nix-b"); err != nil || !strings.Contains(out, "Hello from a governed Nix cache") {
		t.Fatal("the second member's own copy", err, out)
	}

	// Lifecycle: retire the .narinfo, then restore it.
	path := narInfoPath(c.out)
	state, err := p.s.DB.ArtifactState(ctx, p.source, "nix-private", path)
	if err != nil {
		t.Fatal(err)
	}
	privateInfo := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/nix/nix-private/"+path, "")
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	endpoint := "/api/v1/repositories/nix-private/artifacts/lifecycle"
	input := store.ArtifactStateRequest{Path: path, Digest: crypt.Digest(privateInfo.Body.Bytes()), Action: "delete", ExpectedRevision: state.Revision, Reason: "Retire the fixture path"}
	if w := api("PUT", endpoint, input, "nix-delete"); w.Code != 200 {
		t.Fatal("retire", w.Code, w.Body.String())
	}
	if out, err := c.realise(secure, "nix-private"); err == nil {
		t.Fatal("nix substituted a retired path", out)
	}
	state, err = p.s.DB.ArtifactState(ctx, p.source, "nix-private", path)
	if err != nil || !state.Deleted {
		t.Fatal("retirement state", state, err)
	}
	input.Action, input.ExpectedRevision, input.Reason = "restore", state.Revision, "Return the fixture path"
	if w := api("PUT", endpoint, input, "nix-restore"); w.Code != 200 {
		t.Fatal("restore", w.Code, w.Body.String())
	}
	if out, err := c.realise(secure, "nix-private"); err != nil || !strings.Contains(out, "Hello from a governed Nix cache") {
		t.Fatal("substitution after restore", err, out)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "GET", "/nix/nix-private/"+path, ""); w.Code != 404 {
		t.Fatal("another tenant read the cache", w.Code)
	}
}

// Stock nix-store substitutes through a Nix cache proxy of another
// tenant's hosted cache and verifies the publisher's signatures: the proxy
// caches .narinfo files and NARs (each NAR only with the SHA-256 its name
// encodes), refuses uploads, and a denial in the proxy's tenant refuses the
// NAR until lifted.
func TestNixProxyWithStockNix(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run nix; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "nix-proxy-other", true)
	defer done()
	ctx := context.Background()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "nix-up", Format: store.NixFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "nix-proxy", Format: store.NixFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: p.base + "/nix/nix-up/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-nix"},
			Cache: store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	c := startNixClient(t, docker, p)
	if out, err := c.upload(p.sourceOwner, "nix-up", "signer", c.out); err != nil {
		t.Fatal("nix copy upstream", err, out)
	}
	if out, err := c.realise(p.replicaReader, "nix-proxy"); err != nil || !strings.Contains(out, "Hello from a governed Nix cache") {
		t.Fatal("nix-store -r through the proxy", err, out)
	}
	info := mavenHTTP(t, p.s, p.replicaReader, "GET", "/nix/nix-proxy/"+narInfoPath(c.out), "")
	parsed, err := nix.ParseNarInfo(info.Body.Bytes())
	if err != nil {
		t.Fatal("proxied narinfo", err)
	}
	for _, path := range []string{narInfoPath(c.out), narInfoPath(c.dep), parsed.URL} {
		if _, err := p.s.DB.ArtifactState(ctx, p.replica, "nix-proxy", path); err != nil {
			t.Fatal("the proxy did not cache", path, err)
		}
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/nix/nix-proxy/"+narInfoPath(c.out), info.Body.String()); w.Code != 405 {
		t.Fatal("the proxy accepted an upload", w.Code)
	}
	decide := func(decision string) {
		t.Helper()
		if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, p.replica, "nix-proxy", parsed.URL, parsed.FileSHA256, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	if out, err := c.realise(p.replicaReader, "nix-proxy"); err == nil {
		t.Fatal("nix substituted a denied proxied NAR", out)
	}
	decide("allowed")
	if out, err := c.realise(p.replicaReader, "nix-proxy"); err != nil || !strings.Contains(out, "Hello from a governed Nix cache") {
		t.Fatal("nix-store -r after the denial was lifted", err, out)
	}
	// A proxy that keeps nothing fresh substitutes from revalidated narinfo,
	// and with its source offline from its stale window.
	staleWindowCheck(t, p, "nix-proxy", func(name string) {
		if out, err := c.realise(p.replicaReader, name); err != nil || !strings.Contains(out, "Hello from a governed Nix cache") {
			t.Fatal("nix-store -r through a never-fresh proxy", name, err, out)
		}
	})
}

// The Nix template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: in a Nix container whose CA
// bundle holds the operator's CA, the template's nix copy uploads a signed
// closure with a writer's netrc, and with the nix.conf lines the template
// gives (netrc-file, substituters and trusted-public-keys) and a reader's
// netrc, stock nix-store substitutes the closure from the cache.
func TestClientConfigurationNixTemplateWorksWithStockNix(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run nix; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "nix-template-other", true)
	defer done()
	p.s.PublicURL = strings.Replace(p.base, "127.0.0.1", "example.com", 1)
	const repo = "nix-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.NixFormat, Mode: "hosted", Access: "tenant"})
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
	consume, upload, ok := strings.Cut(template, "\n\n# Upload a closure")
	if !ok {
		t.Fatal("the Nix template lost its upload section", template)
	}
	upload = "# Upload a closure" + upload
	c := startNixClient(t, docker, p)
	// The template's netrc entry, from its comment, and its nix.conf lines.
	entry := ""
	var conf []string
	for _, line := range strings.Split(consume, "\n") {
		if value, ok := strings.CutPrefix(line, "#   machine "); ok {
			entry = "machine " + value
		} else if line != "" && !strings.HasPrefix(line, "#") {
			conf = append(conf, line)
		}
	}
	if entry == "" || len(conf) != 3 {
		t.Fatal("the Nix template's netrc entry or nix.conf lines changed", consume)
	}
	nixConf := fill(strings.Join(conf, "\n"), "/private/path/netrc", "/root/template.netrc", "YOUR-SIGNING-KEY-NAME:PUBLIC-KEY", c.pub) + "\n"
	local := filepath.Join(c.private, "template.conf")
	if err := os.WriteFile(local, []byte(nixConf), 0600); err != nil {
		t.Fatal(err)
	}
	c.docker2(true, "cp", local, c.name+":/root/template.conf")
	netrc := func(token string) {
		t.Helper()
		local := filepath.Join(c.private, "template.netrc")
		if err := os.WriteFile(local, []byte(fill(entry, "READER_TOKEN", token)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		c.docker2(true, "cp", local, c.name+":/root/template.netrc")
	}
	run := func(script string) (string, error) {
		var out bytes.Buffer
		cmd := exec.Command(docker, "exec", "-e", "NIX_CONFIG=experimental-features = nix-command", c.name, "sh", "-c", script)
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	if out, err := run(`set -e; bundle="${NIX_SSL_CERT_FILE:-/etc/ssl/certs/ca-bundle.crt}"; cat /root/ca.pem >> "$(readlink -f "$bundle")"; mkdir -p /etc/nix; cat /root/template.conf >> /etc/nix/nix.conf`); err != nil {
		t.Fatal("trust the CA and apply the template's nix.conf", err, out)
	}
	netrc(p.sourceOwner)
	if out, err := run(fill(upload, "/private/path/signing.sec", "/root/signer.sec", "STORE-PATH", c.out) + " 2>&1"); err != nil {
		t.Fatal("nix copy with the template", err, out)
	}
	netrc(reader)
	out, err := run(`nix-store --delete ` + c.out + ` ` + c.drv + ` ` + c.dep + ` >/dev/null 2>&1; rm -rf /root/.cache/nix; test ! -e ` + c.out + ` && nix-store -r ` + c.out + ` 2>&1 && cat ` + c.out)
	if err != nil || !strings.Contains(out, "Hello from a governed Nix cache") {
		t.Fatal("nix-store -r through the template's nix.conf", err, out)
	}
}
