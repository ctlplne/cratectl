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
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/hex"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// elixirImage is stock Elixir 1.19.7 (Erlang/OTP 28) slim, linux/arm64 and
// amd64 index.
const elixirImage = "docker.io/library/elixir@sha256:f6154f53926ec313d54c18b70cf66ab80af912e7b56658b42cfeffacb3e914c8"

type hexClient struct {
	t                  *testing.T
	docker, name, host string
	private            string
}

func (c *hexClient) run(want bool, script string) string {
	c.t.Helper()
	var out bytes.Buffer
	cmd := exec.Command(c.docker, "exec", c.name, "sh", "-c", script)
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if (err == nil) != want {
		c.t.Fatal("client", err, out.String())
	}
	return out.String()
}

// get resolves greeter ~> 0.1 from repo with mix deps.get.
func (c *hexClient) get(token, repo, key string) (string, error) {
	return c.getDeps(token, repo, key, `{:greeter, "~> 0.1", repo: "acme"}`, "greeter")
}

// getDeps resolves deps from repo and checks that each named package's
// source was fetched.
func (c *hexClient) getDeps(token, repo, key, deps string, packages ...string) (string, error) {
	check := ""
	for _, name := range packages {
		check += " && test -f deps/" + name + "/lib/" + name + ".ex"
	}
	var out bytes.Buffer
	cmd := exec.Command(c.docker, "exec", c.name, "sh", "-c", `set -e
rm -rf /work/app /root/.hex/cache* /root/.hex/packages /root/.cache && mkdir -p /work/app && cd /work/app
printf 'defmodule App.MixProject do\n  use Mix.Project\n  def project, do: [app: :app, version: "0.1.0", deps: [`+deps+`]]\nend\n' > mix.exs
if test -f /opt/ca.pem; then export HEX_CACERTS_PATH=/opt/ca.pem; fi
mix hex.repo remove acme >/dev/null 2>&1 || true
mix hex.repo add acme `+c.host+`/hex/`+repo+` --public-key `+key+` --auth-key='`+token+`'
mix deps.get 2>&1
true`+check+` && echo GREETER_FETCHED`)
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

// Hosted Hex repositories with stock mix: the registry mix hex.registry
// build signs is published file by file and checked against the
// repository's public key and stored tarballs; mix deps.get resolves a
// dependency through cratectl with an auth key; replication carries it to
// a replica; and replacing the public key withholds the old signed files.
func TestHexRepositoriesWithStockMix(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run mix; integration never silently skips", err)
	}
	// mix reaches this server over TLS with a certificate issued by a local
	// CA: Erlang refuses the harness's usual self-signed leaf even when it is
	// trusted.
	p, done := newReplicationPairWithIdentity(t, "hex-other")
	defer done()
	p.repositories("hex-a", store.HexFormat)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "hex-b", Format: store.HexFormat, Mode: "hosted", Access: "tenant"})
	c, built := startHexClient(t, docker, p)
	read := func(path string) string {
		b, err := os.ReadFile(filepath.Join(built, path))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	put := func(want int, token, repo, path, body string) string {
		t.Helper()
		w := mavenHTTP(t, p.s, token, "PUT", "/hex/"+repo+"/"+path, body)
		if w.Code != want {
			t.Fatal("PUT", repo, path, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	writer, _ := crypt.Token()
	if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, "hex-writer", "writer", writer, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Publication order and trust are enforced.
	put(409, writer, "hex-b", "packages/greeter", read("key/packages/greeter"))
	put(403, writer, "hex-b", "public_key", read("key/public_key"))
	put(201, p.sourceOwner, "hex-b", "public_key", read("key/public_key"))
	if body := put(409, writer, "hex-b", "packages/greeter", read("key/packages/greeter")); !strings.Contains(body, "tarballs/greeter-0.1.0.tar") {
		t.Fatal("a package resource was accepted before its tarball", body)
	}
	put(409, writer, "hex-b", "names", read("other/names"))
	put(400, writer, "hex-b", "tarballs/greeter-9.9.9.tar", read("greeter-0.1.0.tar"))
	put(400, writer, "hex-b", "tarballs/greeter-0.1.0.tar", "not a tarball")
	// A restricted repository is invisible to a reader without a grant.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "hex-private", Format: store.HexFormat, Mode: "hosted", Access: "restricted"})
	put(201, p.sourceOwner, "hex-private", "public_key", read("key/public_key"))
	outsider := provisionReader(t, p, "hex-outsider")
	if w := mavenHTTP(t, p.s, outsider, "GET", "/hex/hex-private/public_key", ""); w.Code != 403 && w.Code != 404 {
		t.Fatal("a reader without a grant read a restricted Hex repository", w.Code)
	}
	// The full registry.
	put(201, p.sourceOwner, "hex-a", "public_key", read("key/public_key"))
	for _, path := range []string{"tarballs/greeter-0.1.0.tar", "packages/greeter", "versions", "names"} {
		put(201, writer, "hex-a", path, read("key/"+path))
	}
	reader := provisionReader(t, p, "hex-consumer")
	if out, err := c.get(reader, "hex-a", "/fx/key/public_key"); err != nil || !strings.Contains(out, "GREETER_FETCHED") {
		t.Fatal("mix deps.get through cratectl", err, out)
	}
	if out, err := c.get("not-a-valid-token-for-this-registry-0000", "hex-a", "/fx/key/public_key"); err == nil || strings.Contains(out, "GREETER_FETCHED") {
		t.Fatal("mix fetched without a valid credential", out)
	}
	if out, err := c.get(reader, "hex-a", "/fx/other/public_key"); err == nil || strings.Contains(out, "GREETER_FETCHED") {
		t.Fatal("mix accepted the registry under another public key", out)
	}
	// mix verifies the server's chain: without the local CA it refuses.
	c.run(true, "mv /opt/ca.pem /opt/ca.pem.off")
	if out, err := c.get(reader, "hex-a", "/fx/key/public_key"); err == nil || strings.Contains(out, "GREETER_FETCHED") {
		t.Fatal("mix fetched over TLS without trusting the server's CA", out)
	}
	c.run(true, "mv /opt/ca.pem.off /opt/ca.pem")
	// Search finds the package for readers of the repository.
	if w := mavenHTTP(t, p.s, reader, "GET", "/api/v1/search?q=greeter", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"repository":"hex-a"`) || !strings.Contains(w.Body.String(), "tarballs/greeter-0.1.0.tar") {
		t.Fatal("search", w.Code, w.Body.String())
	}
	// Lifecycle: retiring the tarball stops mix; restoring it returns it.
	tarball := "tarballs/greeter-0.1.0.tar"
	state, err := p.s.DB.ArtifactState(context.Background(), p.source, "hex-a", tarball)
	if err != nil {
		t.Fatal(err)
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	endpoint := "/api/v1/repositories/hex-a/artifacts/lifecycle"
	input := store.ArtifactStateRequest{Path: tarball, Digest: crypt.Digest([]byte(read("greeter-0.1.0.tar"))), Action: "delete", ExpectedRevision: state.Revision, Reason: "Retire the fixture release"}
	if w := api("PUT", endpoint, input, "hex-delete"); w.Code != 200 {
		t.Fatal("retire", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, reader, "GET", "/hex/hex-a/"+tarball, ""); w.Code < 400 {
		t.Fatal("a retired tarball was served", w.Code)
	}
	if out, err := c.get(reader, "hex-a", "/fx/key/public_key"); err == nil || strings.Contains(out, "GREETER_FETCHED") {
		t.Fatal("mix fetched a retired tarball", out)
	}
	if state, err = p.s.DB.ArtifactState(context.Background(), p.source, "hex-a", tarball); err != nil || !state.Deleted {
		t.Fatal("retirement state", state, err)
	}
	input.Action, input.ExpectedRevision, input.Reason = "restore", state.Revision, "Return the fixture release"
	if w := api("PUT", endpoint, input, "hex-restore"); w.Code != 200 {
		t.Fatal("restore", w.Code, w.Body.String())
	}
	if out, err := c.get(reader, "hex-a", "/fx/key/public_key"); err != nil || !strings.Contains(out, "GREETER_FETCHED") {
		t.Fatal("mix after restore", err, out)
	}
	// Replication carries the registry to the replica tenant.
	if got := p.replicate("hex-a"); got["copied"] != 5 {
		t.Fatal("replication", got)
	}
	if out, err := c.get(p.replicaReader, "hex-a", "/fx/key/public_key"); err != nil || !strings.Contains(out, "GREETER_FETCHED") {
		t.Fatal("mix deps.get from the replica", err, out)
	}
	// A group of two hosted members serves packages from both under the
	// group administrator's own signed names and versions.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "hex-c", Format: store.HexFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "hex-all", Format: store.HexFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"hex-a", "hex-c"}}},
		store.Repository{Name: "hex-empty", Format: store.HexFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"hex-b"}}})
	put(201, p.sourceOwner, "hex-c", "public_key", read("key/public_key"))
	put(201, writer, "hex-c", "tarballs/welcome-0.1.0.tar", read("welcome-0.1.0.tar"))
	put(201, writer, "hex-c", "packages/welcome", read("all/packages/welcome"))
	put(403, writer, "hex-all", "public_key", read("key/public_key"))
	put(201, p.sourceOwner, "hex-all", "public_key", read("key/public_key"))
	put(409, p.sourceOwner, "hex-all", "names", read("other/names"))
	put(405, p.sourceOwner, "hex-all", "tarballs/welcome-0.1.0.tar", read("welcome-0.1.0.tar"))
	put(201, p.sourceOwner, "hex-empty", "public_key", read("key/public_key"))
	put(409, p.sourceOwner, "hex-empty", "names", read("all/names"))
	put(201, p.sourceOwner, "hex-all", "versions", read("all/versions"))
	put(201, p.sourceOwner, "hex-all", "names", read("all/names"))
	if out, err := c.getDeps(reader, "hex-all", "/fx/key/public_key", `{:greeter, "~> 0.1", repo: "acme"}, {:welcome, "~> 0.1", repo: "acme"}`, "greeter", "welcome"); err != nil || !strings.Contains(out, "GREETER_FETCHED") {
		t.Fatal("mix deps.get through the group", err, out)
	}
	if w := mavenHTTP(t, p.s, reader, "GET", "/hex/hex-all/names", ""); w.Code != 200 || w.Body.String() != read("all/names") {
		t.Fatal("group names", w.Code)
	}
	// Replacing the public key withholds files signed with the old key.
	put(201, p.sourceOwner, "hex-a", "public_key", read("other/public_key"))
	if w := mavenHTTP(t, p.s, reader, "GET", "/hex/hex-a/packages/greeter", ""); w.Code != 409 {
		t.Fatal("a package signed with a replaced key was served", w.Code)
	}
	if w := mavenHTTP(t, p.s, reader, "GET", "/hex/hex-a/tarballs/greeter-0.1.0.tar", ""); w.Code != 200 || w.Body.String() != read("greeter-0.1.0.tar") {
		t.Fatal("tarball", w.Code)
	}
}

// startHexClient starts a stock Elixir container that reaches the test
// server as example.com (over TLS, through a relay on its own 127.0.0.1),
// installs Hex and builds the fixtures: greeter 0.1.0 and registries signed
// with key.pem (key/) and other.pem (other/).
func startHexClient(t *testing.T, docker string, p *replicationPair) (*hexClient, string) {
	t.Helper()
	return startHexClientAt(t, docker, p.base, p.caFile)
}

// startHexClientAt starts the client for the server at serverURL, over TLS
// when caFile names the CA that issued the server's certificate.
func startHexClientAt(t *testing.T, docker, serverURL, caFile string) (*hexClient, string) {
	t.Helper()
	token, _ := crypt.Token()
	base, _ := url.Parse(strings.Replace(serverURL, "127.0.0.1", "example.com", 1))
	c := &hexClient{t: t, docker: docker, name: "cratectl-hex-" + strings.ToLower(token[:10]), host: base.String(), private: t.TempDir()}
	if out, err := exec.Command(docker, "run", "--detach", "--rm", "--name", c.name, "--add-host", "example.com:host-gateway", elixirImage, "sleep", "1800").CombinedOutput(); err != nil {
		t.Fatal("start client", err, string(out))
	}
	t.Cleanup(func() { exec.Command(docker, "stop", "--time", "1", c.name).Run() })
	for attempt := 0; ; attempt++ {
		out, err := exec.Command(docker, "exec", c.name, "sh", "-c", `set -e
apt-get update -qq >/dev/null && apt-get install -y -qq ca-certificates openssl socat >/dev/null
mix local.hex --force >/dev/null
mkdir -p /fx && cd /tmp && rm -rf greeter && mix new greeter >/dev/null && cd greeter
sed -i 's/deps: deps()/deps: deps(), description: "Greets", package: [licenses: ["Apache-2.0"], links: %{}]/' mix.exs
mix hex.build >/dev/null && cp greeter-0.1.0.tar /fx/
openssl genrsa -out /fx/key.pem 2048 2>/dev/null && openssl genrsa -out /fx/other.pem 2048 2>/dev/null
cd /tmp && rm -rf welcome && mix new welcome >/dev/null && cd welcome
sed -i 's/deps: deps()/deps: deps(), description: "Welcomes", package: [licenses: ["Apache-2.0"], links: %{}]/' mix.exs
mix hex.build >/dev/null && cp welcome-0.2.0.tar /fx/ 2>/dev/null || cp welcome-0.1.0.tar /fx/
for k in key other; do mkdir -p /fx/$k/tarballs && cp /fx/greeter-0.1.0.tar /fx/$k/tarballs/ && cd /fx && mix hex.registry build $k --name=acme --private-key=$k.pem >/dev/null; done
mkdir -p /fx/all/tarballs && cp /fx/greeter-0.1.0.tar /fx/welcome-0.1.0.tar /fx/all/tarballs/ && cd /fx && mix hex.registry build all --name=acme --private-key=key.pem >/dev/null
echo BUILT`).CombinedOutput()
		if err == nil && strings.Contains(string(out), "BUILT") {
			break
		}
		if attempt == 2 {
			t.Fatal("build fixtures", err, string(out))
		}
		time.Sleep(10 * time.Second)
	}
	built := filepath.Join(c.private, "fx")
	if out, err := exec.Command(docker, "cp", c.name+":/fx", built).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	if caFile != "" {
		// The server's certificate names 127.0.0.1 only, so stock socat
		// relays the container's 127.0.0.1:38443 to the server, and mix
		// verifies the issued chain against the local CA.
		if out, err := exec.Command(docker, "cp", caFile, c.name+":/opt/ca.pem").CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
		target, _ := url.Parse(serverURL)
		if out, err := exec.Command(docker, "exec", "--detach", c.name, "socat", "TCP-LISTEN:"+target.Port()+",bind=127.0.0.1,fork,reuseaddr", "TCP:example.com:"+target.Port()).CombinedOutput(); err != nil {
			t.Fatal("relay", err, string(out))
		}
		c.host = serverURL
		for attempt := 0; ; attempt++ {
			out, err := exec.Command(docker, "exec", c.name, "openssl", "s_client", "-connect", target.Host, "-CAfile", "/opt/ca.pem", "-verify_return_error", "-verify_ip", target.Hostname()).CombinedOutput()
			if err == nil && strings.Contains(string(out), "Verify return code: 0 (ok)") {
				break
			}
			if attempt == 20 {
				t.Fatal("TLS through the relay", err, string(out))
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	return c, built
}

// A Hex proxy in another tenant serves the upstream's signed registry to
// stock mix unchanged, admitting only resources that verify with its
// configured key and tarballs matching the verified package checksums; a
// proxy configured with another key admits nothing.
func TestHexProxyWithStockMix(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run mix; integration never silently skips", err)
	}
	p, done := newReplicationPairWithIdentity(t, "hex-proxy-other")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "hex-src", Format: store.HexFormat, Mode: "hosted", Access: "tenant"})
	c, built := startHexClient(t, docker, p)
	read := func(path string) string {
		b, err := os.ReadFile(filepath.Join(built, path))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/hex/hex-src/public_key", read("key/public_key")); w.Code != 201 {
		t.Fatal("public_key", w.Code, w.Body.String())
	}
	for _, path := range []string{"tarballs/greeter-0.1.0.tar", "packages/greeter", "versions", "names"} {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/hex/hex-src/"+path, read("key/"+path)); w.Code != 201 {
			t.Fatal(path, w.Code, w.Body.String())
		}
	}
	proxy := func(name, key string) {
		mavenRepositories(t, p.s, p.replica, store.Repository{Name: name, Format: store.HexFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
			HexPublicKey: key, Upstream: &upstream.Config{URL: p.base + "/hex/hex-src/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-hex"},
			Cache: store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	}
	proxy("hex-proxy", read("key/public_key"))
	proxy("hex-wrong", read("other/public_key"))
	if out, err := c.get(p.replicaReader, "hex-proxy", "/fx/key/public_key"); err != nil || !strings.Contains(out, "GREETER_FETCHED") {
		t.Fatal("mix deps.get through the proxy", err, out)
	}
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/hex/hex-proxy/public_key", ""); w.Code != 200 || w.Body.String() != read("key/public_key") {
		t.Fatal("proxy public_key", w.Code)
	}
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/hex/hex-wrong/packages/greeter", ""); w.Code < 400 {
		t.Fatal("a proxy admitted a resource its key does not verify", w.Code)
	}
	if out, err := c.get(p.replicaReader, "hex-wrong", "/fx/other/public_key"); err == nil || strings.Contains(out, "GREETER_FETCHED") {
		t.Fatal("mix fetched through a proxy with the wrong key", out)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/hex/hex-proxy/names", read("key/names")); w.Code < 400 {
		t.Fatal("a proxy accepted a publication", w.Code)
	}
}

// hexPMPublicKey is repo.hex.pm's published registry key
// (https://repo.hex.pm/public_key), which the Hex client also embeds.
const hexPMPublicKey = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApqREcFDt5vV21JVe2QNB
Edvzk6w36aNFhVGWN5toNJRjRJ6m4hIuG4KaXtDWVLjnvct6MYMfqhC79HAGwyF+
IqR6Q6a5bbFSsImgBJwz1oadoVKD6ZNetAuCIK84cjMrEFRkELtEIPNHblCzUkkM
3rS9+DPlnfG8hBvGi6tvQIuZmXGCxF/73hU0/MyGhbmEjIKRtG6b0sJYKelRLTPW
XgK7s5pESgiwf2YC/2MGDXjAJfpfCd0RpLdvd4eRiXtVlE9qO9bND94E7PgQ/xqZ
J1i2xWFndWa6nfFnRxZmCStCOZWYYPlaxr+FZceFbpMwzTNs4g3d4tLNUcbKAIH4
0wIDAQAB
-----END PUBLIC KEY-----
`

// Stock mix resolves jason from the public repo.hex.pm through a cratectl
// Hex proxy over verified TLS. The built-in hexpm repository is pointed at
// the proxy with repo.hex.pm's published key pinned, so mix verifies the
// registry's RSA signatures and origin rather than the Hex.pm key lists,
// which Hex 2.8 fetches without the repository's credentials. OAuth
// exchange is off, so mix sends the cratectl token only to cratectl. The proxy
// admits registry records only under the same key and tarballs only with
// their verified checksums; a denial of the cached tarball stops mix until
// it is lifted.
func TestHexProxyOfRepoHexPmWithStockMix(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run mix; integration never silently skips", err)
	}
	p, done := newReplicationPairWithIdentity(t, "hex-public-other")
	defer done()
	blobs, err := blob.New(t.TempDir(), 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	p.s.Blobs = blobs
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "hexpm", Format: store.HexFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
		HexPublicKey: hexPMPublicKey, Upstream: &upstream.Config{URL: "https://repo.hex.pm/", Networks: []string{"0.0.0.0/0", "::/0"}},
		Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}})
	c, _ := startHexClient(t, docker, p)
	key := filepath.Join(c.private, "hexpm.pem")
	if err := os.WriteFile(key, []byte(hexPMPublicKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(docker, "cp", key, c.name+":/opt/hexpm.pem").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	reader := provisionReader(t, p, "hex-public-consumer")
	get := func() (string, error) {
		var out bytes.Buffer
		var err error
		for attempt := 0; attempt < 3; attempt++ {
			out.Reset()
			cmd := exec.Command(c.docker, "exec", c.name, "sh", "-c", `set -e
export HEX_CACERTS_PATH=/opt/ca.pem
rm -rf /work/app /root/.hex/cache* /root/.hex/packages /root/.cache && mkdir -p /work/app && cd /work/app
printf 'defmodule App.MixProject do\n  use Mix.Project\n  def project, do: [app: :app, version: "0.1.0", deps: [{:jason, "~> 1.4"}]]\nend\n' > mix.exs
mix hex.repo set hexpm --url `+c.host+`/hex/hexpm --public-key /opt/hexpm.pem --auth-key '`+reader+`' --no-oauth-exchange
mix deps.get 2>&1
test -f deps/jason/lib/jason.ex && echo JASON_FETCHED`)
			cmd.Stdout, cmd.Stderr = &out, &out
			if err = cmd.Run(); err == nil || strings.Contains(out.String(), "403") {
				break
			}
		}
		return out.String(), err
	}
	if out, err := get(); err != nil || !strings.Contains(out, "JASON_FETCHED") {
		t.Fatal("mix deps.get through the proxy of repo.hex.pm", err, out)
	}
	w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/repositories/hexpm/artifacts?limit=200&metadata=omit", "")
	var listing struct {
		Items []struct{ Path, Digest string }
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &listing) != nil {
		t.Fatal("proxy listing", w.Code, w.Body.String())
	}
	var tarball struct{ Path, Digest string }
	registry := false
	for _, item := range listing.Items {
		switch {
		case item.Path == "packages/jason":
			registry = true
		case strings.HasPrefix(item.Path, "tarballs/jason-") && strings.HasSuffix(item.Path, ".tar"):
			tarball = item
		}
	}
	if !registry || tarball.Path == "" {
		t.Fatal("the proxy did not cache jason's registry record and tarball", listing.Items)
	}
	t.Log("cached", tarball.Path)
	// For clients that verify with Hex.pm's key lists, the proxy relays the
	// upstream's signed freshness with each registry record and serves the
	// key lists to authenticated readers.
	w = mavenHTTP(t, p.s, reader, "GET", "/hex/hexpm/packages/jason", "")
	if expires, ok := hex.Freshness(w.Header().Get(hex.FreshnessHeader)); w.Code != 200 || !ok || expires <= time.Now().Unix() {
		t.Fatal("the proxy did not relay repo.hex.pm's freshness", w.Code, w.Header())
	}
	for _, list := range []string{"keys/intermediate", "keys/signing"} {
		if w := mavenHTTP(t, p.s, reader, "GET", "/hex/hexpm/"+list, ""); w.Code != 200 || w.Body.Len() == 0 {
			t.Fatal("key list", list, w.Code)
		}
		if w := mavenHTTP(t, p.s, "", "GET", "/hex/hexpm/"+list, ""); w.Code != 401 {
			t.Fatal("an anonymous client read a key list", list, w.Code)
		}
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	decide := func(decision, key string) {
		t.Helper()
		if w := api("PUT", "/api/v1/repositories/hexpm/decisions", map[string]any{"path": tarball.Path, "digest": tarball.Digest, "decision": decision}, key); w.Code != 200 {
			t.Fatal("decision", decision, w.Code, w.Body.String())
		}
	}
	decide("denied", "hex-public-deny")
	if out, err := get(); err == nil || strings.Contains(out, "JASON_FETCHED") {
		t.Fatal("mix fetched a denied cached tarball", out)
	}
	decide("allowed", "hex-public-allow")
	if out, err := get(); err != nil || !strings.Contains(out, "JASON_FETCHED") {
		t.Fatal("mix after the denial was lifted", err, out)
	}
}
