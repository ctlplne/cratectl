//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

const (
	hexOld = "tarballs/greeter-0.1.0.tar"
	hexNew = "tarballs/greeter-0.2.0.tar"
	hexKey = "/fx/key/public_key"
)

// hexReleases builds two releases of greeter under one signed registry
// (two/), and another publisher's greeter 0.1.0 with other bytes under its
// own key (foreign/). Each release's source names itself, so an install
// shows which bytes mix fetched. It returns a reader of the built files.
func hexReleases(t *testing.T, c *hexClient) func(string) []byte {
	t.Helper()
	c.run(true, `set -e
build() {
rm -rf /tmp/b && mkdir /tmp/b && cd /tmp/b && mix new greeter >/dev/null && cd greeter
sed -i 's/version: "0.1.0"/version: "'$1'"/; s/deps: deps()/deps: deps(), description: "Greets", package: [licenses: ["Apache-2.0"], links: %{}]/' mix.exs
printf 'defmodule Greeter do\n  def release, do: "%s"\nend\n' "$2" > lib/greeter.ex
mix hex.build >/dev/null && mkdir -p /fx/$3/tarballs && cp greeter-$1.tar /fx/$3/tarballs/
}
build 0.1.0 "acme greeter 0.1.0" two
build 0.2.0 "acme greeter 0.2.0" two
build 0.1.0 "foreign greeter 0.1.0" foreign
cd /fx && mix hex.registry build two --name=acme --private-key=key.pem >/dev/null
mix hex.registry build foreign --name=acme --private-key=other.pem >/dev/null`)
	built := filepath.Join(c.private, "releases")
	if out, err := exec.Command(c.docker, "cp", c.name+":/fx", built).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	return func(path string) []byte { return mustRead(t, filepath.Join(built, path)) }
}

// release resolves greeter with the requirement and returns the source line
// that names the fetched release, or "" when mix failed, and mix's output.
func (c *hexClient) release(token, repo, key, requirement string) (string, string) {
	c.t.Helper()
	out, err := c.getDeps(token, repo, key, `{:greeter, "`+requirement+`", repo: "acme"}`, "greeter")
	if err != nil {
		return "", out
	}
	return c.run(true, "sed -n 's/.*release, do: \"\\(.*\\)\"/\\1/p' /work/app/deps/greeter/lib/greeter.ex | tr -d '\\n'"), out
}

// expect resolves greeter and checks which release mix fetched; an empty
// want means mix must fail.
func (c *hexClient) expect(step, token, repo, key, requirement, want string) {
	c.t.Helper()
	if got, out := c.release(token, repo, key, requirement); got != want {
		c.t.Fatalf("%s: mix fetched %q, want %q\n%s", step, got, want, strings.ReplaceAll(out, token, "[redacted]"))
	}
}

func publishHexRelease(t *testing.T, s *Server, token, repo, from string, read func(string) []byte) {
	t.Helper()
	paths := []string{"public_key", hexOld, hexNew, "packages/greeter", "versions", "names"}
	if from == "foreign" {
		paths = []string{"public_key", hexOld, "packages/greeter", "versions", "names"}
	}
	for _, path := range paths {
		if w := mavenHTTP(t, s, token, "PUT", "/hex/"+repo+"/"+path, string(read(from+"/"+path))); w.Code != 201 {
			t.Fatal("publish", repo, path, w.Code, w.Body.String())
		}
	}
}

func hexDocker(t *testing.T) string {
	t.Helper()
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run mix; integration never silently skips", err)
	}
	return docker
}

// Stock mix under access and content policy: a reader needs a grant and
// cannot publish, a revoked credential stops mix, another tenant's
// repository of the same name and coordinates serves only its own bytes, a
// denied release fails closed while the other still resolves, and a
// keep-one retention policy retires the older release until it is restored.
// The registry is signed by its publisher, so a withheld release stays in
// the signed index and mix fails on its tarball.
func TestHexGovernanceWithStockMix(t *testing.T) {
	docker := hexDocker(t)
	p, done := newReplicationPairWithIdentity(t, "hex-neighbor")
	defer done()
	const repo = "hex-team"
	restricted := store.Repository{Name: repo, Format: store.HexFormat, Mode: "hosted", Access: "restricted"}
	mavenRepositories(t, p.s, p.source, restricted)
	mavenRepositories(t, p.s, p.replica, restricted)
	c, _ := startHexClient(t, docker, p)
	read := hexReleases(t, c)
	publishHexRelease(t, p.s, p.sourceOwner, repo, "two", read)
	publishHexRelease(t, p.s, p.replicaAdmin, repo, "foreign", read)

	reader := provisionReader(t, p, "hex-grantee")
	c.expect("without a grant", reader, repo, hexKey, "~> 0.1", "")
	galleryGrant(t, p.s, p.source, repo, "hex-grantee", true, false)
	c.expect("with a grant", reader, repo, hexKey, "~> 0.1", "acme greeter 0.2.0")
	c.expect("by exact version", reader, repo, hexKey, "== 0.1.0", "acme greeter 0.1.0")
	if w := mavenHTTP(t, p.s, reader, "PUT", "/hex/"+repo+"/"+hexNew, string(read("two/"+hexNew))); w.Code != 403 {
		t.Fatal("a reader published", w.Code)
	}
	// The same repository and coordinates in another tenant are its own.
	neighbor := galleryToken(t, p.replicaDSN, p.replica.Tenant, "hex-neighbor", "reader")
	galleryGrant(t, p.s, p.replica, repo, "hex-neighbor", true, false)
	c.expect("the other tenant", neighbor, repo, "/fx/other/public_key", "~> 0.1", "foreign greeter 0.1.0")
	c.expect("the other tenant under this tenant's key", neighbor, repo, hexKey, "~> 0.1", "")

	galleryDecide(t, p.s, p.source, repo, hexNew, read("two/"+hexNew), "denied")
	c.expect("a denied release", reader, repo, hexKey, "~> 0.1", "")
	c.expect("beside a denied release", reader, repo, hexKey, "== 0.1.0", "acme greeter 0.1.0")
	galleryDecide(t, p.s, p.source, repo, hexNew, read("two/"+hexNew), "allowed")
	c.expect("after the denial", reader, repo, hexKey, "~> 0.1", "acme greeter 0.2.0")

	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, repo, 1)
	if progress["retired"] != int64(1) || items[hexOld].Status != "eligible" || items[hexNew].Status != "newest" {
		t.Fatal("retention", progress, items)
	}
	c.expect("a retired release", reader, repo, hexKey, "== 0.1.0", "")
	c.expect("the kept release", reader, repo, hexKey, "~> 0.1", "acme greeter 0.2.0")
	restoreRetired(t, p.s, p.sourceOwner, repo, items[hexOld])
	c.expect("a restored release", reader, repo, hexKey, "== 0.1.0", "acme greeter 0.1.0")

	if err := store.Revoke(t.Context(), p.ownerDSN, reader); err != nil {
		t.Fatal(err)
	}
	c.expect("a revoked credential", reader, repo, hexKey, "~> 0.1", "")
}

// Two members hold greeter with different releases under one key. The group
// serves it from its first member only: a denial there fails closed instead
// of releasing the second member's copy, and so does losing the grant on it.
func TestHexGroupFailsClosedWithStockMix(t *testing.T) {
	docker := hexDocker(t)
	p, done := newReplicationPairWithIdentity(t, "hex-group-other")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "hex-first", Format: store.HexFormat, Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "hex-second", Format: store.HexFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "hex-joint", Format: store.HexFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"hex-first", "hex-second"}}})
	c, _ := startHexClient(t, docker, p)
	read := hexReleases(t, c)
	publishHexRelease(t, p.s, p.sourceOwner, "hex-first", "two", read)
	publishHexRelease(t, p.s, p.sourceOwner, "hex-second", "two", read)
	for _, path := range []string{"public_key", "versions", "names"} {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/hex/hex-joint/"+path, string(read("two/"+path))); w.Code != 201 {
			t.Fatal("group", path, w.Code, w.Body.String())
		}
	}
	reader := provisionReader(t, p, "hex-joint-reader")
	galleryGrant(t, p.s, p.source, "hex-first", "hex-joint-reader", true, false)
	c.expect("through the group", reader, "hex-joint", hexKey, "~> 0.1", "acme greeter 0.2.0")
	galleryDecide(t, p.s, p.source, "hex-first", hexNew, read("two/"+hexNew), "denied")
	c.expect("denied at the owning member", reader, "hex-joint", hexKey, "~> 0.1", "")
	c.expect("the second member itself", reader, "hex-second", hexKey, "~> 0.1", "acme greeter 0.2.0")
	galleryDecide(t, p.s, p.source, "hex-first", hexNew, read("two/"+hexNew), "allowed")
	c.expect("after the denial", reader, "hex-joint", hexKey, "~> 0.1", "acme greeter 0.2.0")
	galleryGrant(t, p.s, p.source, "hex-first", "hex-joint-reader", false, false)
	c.expect("without a grant on the owning member", reader, "hex-joint", hexKey, "~> 0.1", "")
}

// A Hex proxy serves cached releases to stock mix through an upstream outage
// within its stale window, fetches nothing new meanwhile, and honors an
// origin that requires revalidation by serving nothing stale.
func TestHexProxyServesCachedReleasesThroughAnOutageWithStockMix(t *testing.T) {
	docker := hexDocker(t)
	p, done := newReplicationPairWithIdentity(t, "hex-outage")
	defer done()
	c, _ := startHexClient(t, docker, p)
	read := hexReleases(t, c)
	var down atomic.Bool
	var directive atomic.Value
	directive.Store("public, max-age=1")
	origin := func(w http.ResponseWriter, r *http.Request) bool {
		path, ok := strings.CutPrefix(r.URL.Path, "/hex/origin/")
		if !ok {
			return false
		}
		if down.Load() {
			w.WriteHeader(503)
			return true
		}
		w.Header().Set("Cache-Control", directive.Load().(string))
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(read("two/"+path)))
		return true
	}
	p.intercept.Store(&origin)
	proxy := func(name string) {
		mavenRepositories(t, p.s, p.replica, store.Repository{Name: name, Format: store.HexFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
			HexPublicKey: string(read("two/public_key")), Upstream: &upstream.Config{URL: p.base + "/hex/origin/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-hex"},
			Cache: store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1}}})
	}
	proxy("hex-cached")
	c.expect("filling the cache", p.replicaReader, "hex-cached", hexKey, "~> 0.1", "acme greeter 0.2.0")
	down.Store(true)
	time.Sleep(1500 * time.Millisecond)
	c.expect("during the outage", p.replicaReader, "hex-cached", hexKey, "~> 0.1", "acme greeter 0.2.0")
	c.expect("an uncached release during the outage", p.replicaReader, "hex-cached", hexKey, "== 0.1.0", "")
	galleryDecide(t, p.s, p.replica, "hex-cached", hexNew, read("two/"+hexNew), "denied")
	c.expect("a denial during the outage", p.replicaReader, "hex-cached", hexKey, "~> 0.1", "")
	galleryDecide(t, p.s, p.replica, "hex-cached", hexNew, read("two/"+hexNew), "allowed")
	down.Store(false)
	c.expect("after the outage", p.replicaReader, "hex-cached", hexKey, "== 0.1.0", "acme greeter 0.1.0")

	directive.Store("max-age=1, must-revalidate")
	proxy("hex-strict")
	c.expect("filling the strict cache", p.replicaReader, "hex-strict", hexKey, "~> 0.1", "acme greeter 0.2.0")
	down.Store(true)
	time.Sleep(1500 * time.Millisecond)
	c.expect("an origin that requires revalidation", p.replicaReader, "hex-strict", hexKey, "~> 0.1", "")
}

// Two installations, each with its own database, store and address: stock
// mix resolves from the replica installation, follows a denial at the
// source and its reversal, and the replica refuses a publication.
func TestReplicationAcrossInstallationsHexPackagesWithStockMix(t *testing.T) {
	docker := hexDocker(t)
	p, done := newReplicationPairOn(t, "hex-far", false, true)
	defer done()
	const repo = "hex-shared"
	p.repositories(repo, store.HexFormat)
	c, _ := startHexClientAt(t, docker, p.rbase, "")
	read := hexReleases(t, c)
	publishHexRelease(t, p.s, p.sourceOwner, repo, "two", read)
	if got := p.replicate(repo); got["copied"] != 6 {
		t.Fatal("first pass", got)
	}
	c.expect("from the replica", p.replicaReader, repo, hexKey, "~> 0.1", "acme greeter 0.2.0")
	if w := mavenHTTP(t, p.rs, p.replicaAdmin, "PUT", "/hex/"+repo+"/"+hexNew, string(read("two/"+hexNew))); w.Code != 405 && w.Code != 403 && w.Code != 409 {
		t.Fatal("the replica accepted a publication", w.Code)
	}
	galleryDecide(t, p.s, p.source, repo, hexNew, read("two/"+hexNew), "denied")
	if got := p.replicate(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	c.expect("withdrawn at the source", p.replicaReader, repo, hexKey, "~> 0.1", "")
	c.expect("beside the withdrawn release", p.replicaReader, repo, hexKey, "== 0.1.0", "acme greeter 0.1.0")
	galleryDecide(t, p.s, p.source, repo, hexNew, read("two/"+hexNew), "allowed")
	if got := p.replicate(repo); got["restored"] != 1 {
		t.Fatal("restoring pass", got)
	}
	c.expect("restored at the source", p.replicaReader, repo, hexKey, "~> 0.1", "acme greeter 0.2.0")
}

// Stock mix against a real cratectld process: a tarball cut off midway is
// not published, so its signed package record is refused; after a full
// publication the daemon is killed and restarted, and mix fetches both
// releases with the stored bytes intact.
func TestHexSurviveDaemonRestartAndInterruptedPublication(t *testing.T) {
	docker := hexDocker(t)
	const tenant, repo = "hex-process", "hexes"
	f := newReclaimProcesses(t, tenant)
	serve := serveForContainers(t, f, "cratectld-hex")
	if code, out := f.request("POST", "/api/v1/repositories", "hex-process-repository", map[string]any{"name": repo, "format": store.HexFormat, "mode": "hosted"}); code != 0 {
		t.Fatal("create the Hex repository", string(out))
	}
	reader := processReader(t, f, tenant, "hex-reader")
	c, _ := startHexClientAt(t, docker, reclaimPublicURL, "")
	read := hexReleases(t, c)
	put := func(want int, path, from string) {
		t.Helper()
		if code, out := f.hosted("PUT", "/hex/"+repo+"/"+path, read(from)); code != want {
			t.Fatal("PUT", path, code, want, string(out))
		}
	}
	put(201, "public_key", "two/public_key")
	put(201, hexOld, "two/"+hexOld)
	interruptUpload(t, f, "/hex/"+repo+"/"+hexNew, read("two/"+hexNew))
	if code, _ := f.hosted("GET", "/hex/"+repo+"/"+hexNew, nil); code != 404 {
		t.Fatal("an interrupted upload published a tarball", code)
	}
	put(409, "packages/greeter", "two/packages/greeter")
	for _, path := range []string{hexNew, "packages/greeter", "versions", "names"} {
		put(201, path, "two/"+path)
	}
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-hex-restarted")
	c.expect("after the restart", reader, repo, hexKey, "~> 0.1", "acme greeter 0.2.0")
	c.expect("the earlier release", reader, repo, hexKey, "== 0.1.0", "acme greeter 0.1.0")
	if code, raw := f.hosted("GET", "/hex/"+repo+"/"+hexNew, nil); code != 200 || !bytes.Equal(raw, read("two/"+hexNew)) {
		t.Fatal("the restarted daemon served other bytes", code)
	}
	put(400, "tarballs/greeter-9.9.9.tar", "two/"+hexNew)
	put(409, hexOld, "foreign/"+hexOld)
}

// The Hex template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: its mix command builds the
// registry under the name it gives mix, its curl lines publish that registry
// with an administrator's and a writer's header files, and its hex.repo line
// lets stock mix resolve the dependency line it shows.
func TestClientConfigurationHexTemplateWorksWithStockMix(t *testing.T) {
	docker := hexDocker(t)
	p, done := newReplicationPairWithIdentity(t, "hex-template-other")
	defer done()
	const repo = "hex-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.HexFormat, Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "template-reader")
	writer := galleryToken(t, p.ownerDSN, p.source.Tenant, "template-writer", "writer")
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
	line := func(prefix string) string {
		t.Helper()
		for _, text := range strings.Split(template, "\n") {
			if strings.HasPrefix(text, prefix) {
				return text
			}
		}
		t.Fatal("the template has no line", prefix, template)
		return ""
	}
	fill := func(text string, pairs ...string) string {
		t.Helper()
		for n := 0; n < len(pairs); n += 2 {
			if !strings.Contains(text, pairs[n]) {
				t.Fatal("the template has no placeholder", pairs[n], text)
			}
			text = strings.ReplaceAll(text, pairs[n], pairs[n+1])
		}
		return text
	}
	build := strings.TrimPrefix(line("# mix hex.registry build"), "# ")
	add := fill(line("mix hex.repo add"), "READER_TOKEN", reader)
	dependency := fill(strings.TrimPrefix(line("# mix.exs: "), "# mix.exs: "), ":package", ":greeter", "~> 1.0", "~> 0.1")
	_, publish, ok := strings.Cut(template, "\n# Publish the built registry")
	if !ok {
		t.Fatal("the template lost its publication section", template)
	}
	publish = fill("#"+publish, "/private/path/admin.header", "/root/admin.header", "/private/path/writer.header", "/root/writer.header")

	c, _ := startHexClient(t, docker, p)
	for name, token := range map[string]string{"admin.header": p.sourceOwner, "writer.header": writer} {
		local := filepath.Join(c.private, name)
		if err := os.WriteFile(local, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(docker, "cp", local, c.name+":/root/"+name).CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
	}
	c.run(true, `set -eu
apt-get install -y -qq curl >/dev/null
cp /opt/ca.pem /usr/local/share/ca-certificates/operator.crt && update-ca-certificates >/dev/null
mkdir -p /reg/public/tarballs && cd /reg && cp /fx/key.pem private_key.pem && cp /fx/greeter-0.1.0.tar public/tarballs/
`+build+"\n"+publish)
	out := c.run(true, `set -eu
export HEX_CACERTS_PATH=/opt/ca.pem
cd /reg && `+add+`
mkdir -p /work/template && cd /work/template
cat > mix.exs <<'MIX'
defmodule App.MixProject do
  use Mix.Project
  def project, do: [app: :app, version: "0.1.0", deps: [`+dependency+`]]
end
MIX
mix deps.get 2>&1
test -f deps/greeter/lib/greeter.ex && echo TEMPLATE_FETCHED`)
	if !strings.Contains(out, "TEMPLATE_FETCHED") {
		t.Fatal("mix with the template", strings.ReplaceAll(out, reader, "[redacted]"))
	}
}
