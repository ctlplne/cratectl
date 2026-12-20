//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Stock gem builds gems signed with certificates stock gem cert issued
// (ADR 0218). A hosted repository whose signature policy trusts one of them
// and requires signatures refuses an unsigned gem and one signed under the
// other certificate (422), and accepts the trusted one, which stock gem
// install -P HighSecurity, trusting the certificate, installs. When the
// policy stops trusting that root the gem leaves the indexes and its
// download is refused (403), until the root is trusted again. A proxy of an
// origin without a policy, under the same policy, caches and serves the
// trusted gem and refuses the others; a hosted replica under the policy
// verifies what it pulls itself, and a pass carrying an unsigned gem fails.
func TestRubyGemsSignaturesWithStockGem(t *testing.T) {
	gemTool, err := exec.LookPath("gem")
	if err != nil {
		t.Fatal("stock gem is required; integration never silently skips", err)
	}
	ruby, err := exec.LookPath("ruby")
	if err != nil {
		t.Fatal("stock ruby is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("openssl is required to make the signing keys; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "gems-signed-other", false, false)
	defer done()
	const origin, edgeOrigin, signedRepo, proxy, replica = "gems-sig-origin", "gems-sig-edge-origin", "gems-sig-hosted", "gems-sig-proxy", "gems-sig-replica"
	originURL := p.base + "/rubygems/" + origin + "/"
	p.s.UpstreamCredentials[p.source.Tenant+"/gems-sig-origin"] = UpstreamCredential{Value: p.sourceOwner, AllowedURL: originURL}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: origin, Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: edgeOrigin, Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: signedRepo, Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: proxy, Format: store.RubyGemsFormat, Mode: "proxy", Access: "tenant",
			Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: originURL, Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "gems-sig-origin"},
				Cache: store.CacheSettings{FreshSeconds: 600, StaleSeconds: 600, NegativeSeconds: 1, AllowNoStore: true}}})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: replica, Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
			Source: upstream.Config{URL: p.base + "/api/v1/repositories/" + edgeOrigin + "/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}}}})
	reader := provisionReader(t, p, "gems-signed-reader")

	private := t.TempDir()
	runs := 0
	run := func(tool, dir string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		for _, path := range []string{filepath.Join(home, ".gem"), filepath.Join(private, "tmp"), dir} {
			if err := os.MkdirAll(path, 0700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(home, ".gem", "credentials"), []byte("---\n:rubygems_api_key: "+p.sourceOwner+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(tool, args...)
		cmd.Env = []string{"PATH=" + filepath.Dir(ruby) + ":" + filepath.Dir(gemTool) + ":/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + filepath.Join(private, "tmp"),
			"LANG=C.UTF-8", "NO_PROXY=*", "no_proxy=*", "GEM_HOME=" + filepath.Join(home, "gems"), "GEM_PATH=" + filepath.Join(home, "gems")}
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	must := func(tool, dir string, args ...string) string {
		t.Helper()
		out, err := run(tool, dir, args...)
		if err != nil {
			t.Fatal(filepath.Base(tool), args, err, out)
		}
		return out
	}
	version, _ := run(gemTool, private, "--version")
	t.Log("stock gem", strings.TrimSpace(version))
	// Two publishers' keys, each with a certificate stock gem cert issued.
	certificates := map[string]string{}
	for _, publisher := range []string{"trusted", "other"} {
		dir := filepath.Join(private, "keys", publisher)
		must(openssl, dir, "genrsa", "-out", filepath.Join(dir, "key.pem"), "3072")
		must(gemTool, dir, "cert", "--build", publisher+"@example.com", "--private-key", filepath.Join(dir, "key.pem"), "--days", "30")
		certificates[publisher] = string(mustRead(t, filepath.Join(dir, "gem-public_cert.pem")))
	}
	build := func(name, version, publisher string) string {
		t.Helper()
		dir := filepath.Join(private, "source", name+"-"+version+"-"+publisher)
		signing := ""
		if publisher != "" {
			keys := filepath.Join(private, "keys", publisher)
			signing = "  s.signing_key = \"" + filepath.Join(keys, "key.pem") + "\"; s.cert_chain = [\"" + filepath.Join(keys, "gem-public_cert.pem") + "\"]\n"
		}
		if err := os.MkdirAll(filepath.Join(dir, "lib"), 0700); err != nil || os.WriteFile(filepath.Join(dir, "lib", name+".rb"), []byte("module Signed\n  def self.said\n    \""+name+" "+version+"\"\n  end\nend\n"), 0600) != nil ||
			os.WriteFile(filepath.Join(dir, name+".gemspec"), []byte("Gem::Specification.new do |s|\n  s.name = \""+name+"\"; s.version = \""+version+
				"\"; s.summary = \"Signed\"; s.authors = [\"Owned platform\"]\n  s.files = [\"lib/"+name+".rb\"]; s.license = \"MIT\"\n"+signing+"end\n"), 0600) != nil {
			t.Fatal("gem source")
		}
		must(gemTool, dir, "build", name+".gemspec")
		return filepath.Join(dir, name+"-"+version+".gem")
	}
	trusted, untrusted, unsigned := build("words", "1.0.0", "trusted"), build("words", "1.1.0", "other"), build("plain", "1.0.0", "")
	policy := func(server *Server, token, repo string, roots ...string) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"policy": map[string]any{"rubygems_certificates": roots, "require_signed": true}})
		if w := mavenHTTP(t, server, token, "PUT", "/api/v1/repositories/"+repo+"/signature-policy", string(body)); w.Code != 200 {
			t.Fatal("signature policy", repo, w.Code, w.Body.String())
		}
	}
	policy(p.s, p.sourceOwner, signedRepo, certificates["trusted"])
	policy(p.s, p.sourceOwner, proxy, certificates["trusted"])
	policy(p.rs, p.replicaAdmin, replica, certificates["trusted"])
	push := func(repo, file string) (string, error) {
		return run(gemTool, private, "push", file, "--host", p.base+"/rubygems/"+repo)
	}
	if out, err := push(signedRepo, unsigned); err == nil || !strings.Contains(out, "accepts only signed gems") {
		t.Fatal("an unsigned gem was published under a policy requiring signatures", err, out)
	}
	if out, err := push(signedRepo, untrusted); err == nil || !strings.Contains(out, "must verify") {
		t.Fatal("a gem signed under an untrusted root was published", err, out)
	}
	must(gemTool, private, "push", trusted, "--host", p.base+"/rubygems/"+signedRepo)

	// Stock gem verifies the signature it received, trusting the certificate.
	install := func(base, name, version, token string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", "install-"+strconv.Itoa(runs))
		trust := filepath.Join(private, "keys", "trusted", "gem-public_cert.pem")
		env := []string{"PATH=" + filepath.Dir(ruby) + ":" + filepath.Dir(gemTool) + ":/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + filepath.Join(private, "tmp"),
			"LANG=C.UTF-8", "NO_PROXY=*", "no_proxy=*", "GEM_HOME=" + filepath.Join(home, "gems"), "GEM_PATH=" + filepath.Join(home, "gems")}
		if err := os.MkdirAll(home, 0700); err != nil {
			t.Fatal(err)
		}
		add := exec.Command(gemTool, "cert", "--add", trust)
		add.Env = env
		if out, err := add.CombinedOutput(); err != nil {
			t.Fatal("gem cert --add", err, string(out))
		}
		source, err := url.Parse(base + "/")
		if err != nil {
			t.Fatal(err)
		}
		source.User = url.UserPassword("reader", token)
		cmd := exec.Command(gemTool, "install", name, "-v", version, "-P", "HighSecurity", "--clear-sources", "--source", source.String(), "--no-document")
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			return string(out), err
		}
		said := exec.Command(ruby, "-e", `require "`+name+`"; print Signed.said`)
		said.Env = env
		if got, err := said.CombinedOutput(); err != nil || string(got) != name+" "+version {
			t.Fatal("installed gem", err, string(got))
		}
		return string(out), nil
	}
	hosted := p.base + "/rubygems/" + signedRepo
	if out, err := install(hosted, "words", "1.0.0", reader); err != nil {
		t.Fatal("gem install -P HighSecurity of the trusted gem", err, out)
	}

	// Removing the root withholds the gem it signed, until restored.
	policy(p.s, p.sourceOwner, signedRepo, certificates["other"])
	if w := mavenHTTP(t, p.s, reader, "GET", "/rubygems/"+signedRepo+"/gems/words-1.0.0.gem", ""); w.Code != 403 || !strings.Contains(w.Body.String(), "rubygems_signature_policy_unsatisfied") {
		t.Fatal("a gem whose root is no longer trusted was served", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, reader, "GET", "/rubygems/"+signedRepo+"/info/words", ""); w.Code != 404 {
		t.Fatal("a gem whose root is no longer trusted stayed listed", w.Code, w.Body.String())
	}
	if out, err := install(hosted, "words", "1.0.0", reader); err == nil {
		t.Fatal("installed a gem whose root is no longer trusted", out)
	}
	policy(p.s, p.sourceOwner, signedRepo, certificates["trusted"])
	if out, err := install(hosted, "words", "1.0.0", reader); err != nil {
		t.Fatal("gem install after the root was trusted again", err, out)
	}

	// A proxy under the policy caches only what verifies.
	for _, file := range []string{trusted, untrusted, unsigned} {
		must(gemTool, private, "push", file, "--host", p.base+"/rubygems/"+origin)
	}
	through := p.base + "/rubygems/" + proxy
	if out, err := install(through, "words", "1.0.0", reader); err != nil {
		t.Fatal("gem install through the proxy of the trusted gem", err, out)
	}
	for _, refused := range []string{"words-1.1.0", "plain-1.0.0"} {
		if w := mavenHTTP(t, p.s, reader, "GET", "/rubygems/"+proxy+"/gems/"+refused+".gem", ""); w.Code != 502 {
			t.Fatal("the proxy served a gem its policy refuses", refused, w.Code, w.Body.String())
		}
	}

	// A replica under the policy verifies what it pulls itself.
	must(gemTool, private, "push", trusted, "--host", p.base+"/rubygems/"+edgeOrigin)
	if got := p.replicate(replica); got["copied"] != 1 {
		t.Fatal("first pass", got)
	}
	if out, err := install(p.rbase+"/rubygems/"+replica, "words", "1.0.0", p.replicaReader); err != nil {
		t.Fatal("gem install -P HighSecurity from the replica", err, out)
	}
	must(gemTool, private, "push", unsigned, "--host", p.base+"/rubygems/"+edgeOrigin)
	w := mavenHTTP(t, p.rs, p.replicaAdmin, "POST", "/api/v1/repositories/"+replica+"/replication/run", "")
	var pass struct {
		Failure string `json:"failure"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &pass) != nil || pass.Failure != "upstream_signature_required" {
		t.Fatal("a pass carrying an unsigned gem to a replica requiring signatures", w.Code, w.Body.String())
	}
}
