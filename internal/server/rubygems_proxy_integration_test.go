//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/rubygem"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock gem and Bundler install and run a dependency graph through a
// RubyGems proxy of an owned compact index origin. The proxy passes the
// upstream versions index through, rebuilds each info file from the
// admitted upstream file under current policy, and stores every archive
// under the SHA-256 its info line advertised. Changed origin bytes, an
// archive whose specification differs from its info line, current denial,
// review, another tenant and publication fail closed; cached exact bytes
// survive an offline origin and a restart.
func TestRubyGemsProxyWithStockGemAndBundlerPinsUpstreamDigests(t *testing.T) {
	gemTool, err := exec.LookPath("gem")
	if err != nil {
		t.Fatal("stock gem is required; integration never silently skips", err)
	}
	bundle, err := exec.LookPath("bundle")
	if err != nil {
		t.Fatal("stock bundler is required; integration never silently skips", err)
	}
	ruby, err := exec.LookPath("ruby")
	if err != nil {
		t.Fatal("stock ruby is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	const repo, reviewRepo = "cratectl-gems-proxy", "cratectl-gems-proxy-review"
	const originBase = "/cratectl-gems-origin/"
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "gems-proxy-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	private := t.TempDir()
	env := func(home string, extra ...string) []string {
		return append([]string{"PATH=" + filepath.Dir(ruby) + ":" + filepath.Dir(gemTool) + ":" + filepath.Dir(bundle) + ":/usr/bin:/bin",
			"HOME=" + home, "TMPDIR=" + filepath.Join(private, "tmp"), "LANG=C.UTF-8", "NO_PROXY=*", "no_proxy=*",
			"GEM_HOME=" + filepath.Join(home, "gems"), "GEM_PATH=" + filepath.Join(home, "gems")}, extra...)
	}
	run := func(home, dir, tool string, extra []string, args ...string) (string, error) {
		t.Helper()
		for _, path := range []string{home, dir, filepath.Join(private, "tmp")} {
			if err := os.MkdirAll(path, 0700); err != nil {
				t.Fatal(err)
			}
		}
		var out bytes.Buffer
		cmd := exec.Command(tool, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env(home, extra...), dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	must := func(home, dir, tool string, extra []string, args ...string) string {
		t.Helper()
		out, err := run(home, dir, tool, extra, args...)
		if err != nil {
			t.Fatal(filepath.Base(tool), args, err, out)
		}
		return out
	}
	builder := filepath.Join(private, "home", "builder")
	t.Logf("stock gem %s, bundler %s, %s", strings.TrimSpace(must(builder, private, gemTool, nil, "--version")),
		strings.TrimSpace(must(builder, private, bundle, nil, "--version")), strings.TrimSpace(must(builder, private, ruby, nil, "--version")))

	// Owned gems built with stock gem build. words 0.9.0 is the tamper
	// target; words 2.0.0.pre1 is advertised without the Ruby requirement its
	// archive declares, so it is not the release its info line describes.
	build := func(name, version, suffix string) []byte {
		t.Helper()
		dir := filepath.Join(private, "source", name+"-"+version)
		files := map[string]string{}
		switch name {
		case "words":
			files["lib/words.rb"] = "module Words\n  def self.hello\n    \"Hello" + suffix + "\"\n  end\nend\n"
			files["words.gemspec"] = `Gem::Specification.new do |s|
  s.name = "words"; s.version = "` + version + `"; s.summary = "Owned words"; s.authors = ["Owned platform"]
  s.files = ["lib/words.rb"]; s.license = "MIT"; s.required_ruby_version = ">= 2.3"
end
`
		case "greeter":
			files["lib/greeter.rb"] = "require \"words\"\nmodule Greeter\n  def self.greet(name)\n    \"#{Words.hello}, #{name}!\"\n  end\nend\n"
			files["greeter.gemspec"] = `Gem::Specification.new do |s|
  s.name = "greeter"; s.version = "` + version + `"; s.summary = "Owned greeter"; s.authors = ["Owned platform"]
  s.files = ["lib/greeter.rb"]; s.license = "MIT"
  s.add_runtime_dependency "words", "~> 1.0"
  s.add_development_dependency "rake", ">= 12"
end
`
		}
		for file, body := range files {
			path := filepath.Join(dir, file)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
				t.Fatal("gem source", path, err)
			}
		}
		must(builder, dir, gemTool, nil, "build", name+".gemspec")
		raw, err := os.ReadFile(filepath.Join(dir, name+"-"+version+".gem"))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	archives := map[string][]byte{
		"words-0.9.0": build("words", "0.9.0", " old"), "words-1.0.0": build("words", "1.0.0", " one"),
		"words-1.1.0": build("words", "1.1.0", ""), "words-2.0.0.pre1": build("words", "2.0.0.pre1", " pre"),
		"greeter-1.0.0": build("greeter", "1.0.0", ""),
	}
	changed := build("words", "0.9.0", " changed")
	digest := func(key string) string { return crypt.Digest(archives[key]) }
	line := func(key string) string {
		t.Helper()
		spec, err := rubygem.Inspect(ctx, bytes.NewReader(archives[key]), int64(len(archives[key])))
		if err != nil {
			t.Fatal(key, err)
		}
		if key == "words-2.0.0.pre1" {
			spec.RequiredRubyVersion = nil
		}
		return spec.CompactInfoLine(digest(key))
	}
	infos := map[string]string{
		"words": "---\n" + line("words-0.9.0") + line("words-1.0.0") + line("words-1.1.0") + line("words-2.0.0.pre1") +
			"1.5.0 |checksum:not-a-sha256\n",
		"greeter": "---\n" + line("greeter-1.0.0"),
	}
	md5 := func(body string) string {
		sum := crypt.CompatibilityHash("md5")
		sum.Write([]byte(body))
		return hex.EncodeToString(sum.Sum(nil))
	}
	versions := "created_at: 2026-12-04T00:00:00Z\n---\ngreeter 1.0.0 " + md5(infos["greeter"]) +
		"\nwords 0.9.0,1.0.0,1.1.0,1.5.0,2.0.0.pre1 " + md5(infos["words"]) + "\n"

	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	credential, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	// rebound advertises words 1.1.0, unchanged bytes, with a dependency its
	// archive does not declare.
	rebound := strings.Replace(infos["words"], line("words-1.1.0"), strings.Replace(line("words-1.1.0"), "1.1.0 |", "1.1.0 rake:>= 0|", 1), 1)
	if rebound == infos["words"] {
		t.Fatal("rebound info line was not built")
	}
	var offline, tamper, rebind atomic.Bool
	var versionCalls, infoCalls, archiveCalls, foreignAuth atomic.Int64
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/rubygems/") {
			s.ServeHTTP(w, r)
			return
		}
		if offline.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+credential {
			foreignAuth.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Cache-Control", "max-age=180")
		file, _ := strings.CutPrefix(r.URL.Path, originBase)
		if file == "versions" {
			versionCalls.Add(1)
			_, _ = w.Write([]byte(versions))
			return
		}
		if name, ok := strings.CutPrefix(file, "info/"); ok && infos[name] != "" {
			infoCalls.Add(1)
			if rebind.Load() && name == "words" {
				_, _ = w.Write([]byte(rebound))
				return
			}
			_, _ = w.Write([]byte(infos[name]))
			return
		}
		key, ok := strings.CutPrefix(strings.TrimSuffix(file, ".gem"), "gems/")
		if !ok || archives[key] == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		archiveCalls.Add(1)
		body := archives[key]
		if tamper.Load() && key == "words-0.9.0" {
			body = changed
		}
		_, _ = w.Write(body)
	})}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	config := upstream.Config{URL: server.URL + originBase, Networks: s.PrivateUpstreamNetworks, CredentialRef: "cratectl-gems-origin"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	cache := store.CacheSettings{FreshSeconds: 180, StaleSeconds: 120, NegativeSeconds: 20}
	mavenRepositories(t, s, admin,
		store.Repository{Name: repo, Format: store.RubyGemsFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{Upstream: &config, Cache: cache}},
		store.Repository{Name: reviewRepo, Format: store.RubyGemsFormat, Mode: "proxy", Access: "tenant", RequireReview: true,
			Settings: store.RepositorySettings{Upstream: &config, Cache: cache}})
	host := func(name string) string { return server.URL + "/rubygems/" + name }
	source := func(name, token string) string {
		u, err := url.Parse(host(name) + "/")
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword("reader", token)
		return u.String()
	}
	get := func(token, name, path string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := nugetHTTP(t, s, token, http.MethodGet, "/rubygems/"+name+"/"+path, nil, "")
		if w.Code != want {
			t.Fatalf("RubyGems proxy %s %s: got %d, want %d: %.300s", name, path, w.Code, want, w.Body.String())
		}
		return w
	}
	// listed returns the releases an info file offers; none for a 404.
	listed := func(token, name, gem string) string {
		t.Helper()
		w := nugetHTTP(t, s, token, http.MethodGet, "/rubygems/"+name+"/info/"+gem, nil, "")
		if w.Code == 404 {
			return ""
		}
		if w.Code != 200 {
			t.Fatalf("info %s %d %s", gem, w.Code, w.Body.String())
		}
		entries, err := rubygem.ParseInfo(w.Body.Bytes(), 100)
		if err != nil {
			t.Fatal("proxy info file", err, w.Body.String())
		}
		out := []string{}
		for _, entry := range entries {
			out = append(out, entry.Version)
		}
		return strings.Join(out, ",")
	}

	// The versions index is the upstream's, unchanged, with a digest of the
	// whole representation. Info files are rebuilt with a preamble, list only
	// well-formed releases and carry the upstream SHA-256 of each archive.
	// The source root answers, so RubyGems 3.4, which probes it with HEAD,
	// resolves through the compact index rather than the absent Marshal
	// specs indexes.
	get(reader, repo, "", 200)
	if w := nugetHTTP(t, s, reader, http.MethodHead, "/rubygems/"+repo+"/", nil, ""); w.Code != 200 {
		t.Fatal("HEAD on the proxy source root", w.Code)
	}
	index := get(reader, repo, "versions", 200)
	if index.Body.String() != versions || !strings.HasPrefix(index.Header().Get("Repr-Digest"), "sha-256=:") {
		t.Fatalf("versions index %q %v", index.Body.String(), index.Header())
	}
	words := get(reader, repo, "info/words", 200).Body.String()
	if !strings.HasPrefix(words, "cratectl-catalog: sha256:") || listed(reader, repo, "words") != "0.9.0,1.0.0,1.1.0,2.0.0.pre1" {
		t.Fatalf("proxy info %q", words)
	}
	for _, key := range []string{"words-0.9.0", "words-1.0.0", "words-1.1.0", "words-2.0.0.pre1"} {
		if !strings.Contains(words, "|checksum:"+digest(key)) {
			t.Fatal("info file did not carry the upstream digest", key, words)
		}
	}
	if archiveCalls.Load() != 0 || versionCalls.Load() != 1 || infoCalls.Load() != 1 || foreignAuth.Load() != 0 {
		t.Fatal("metadata reads fetched archives or presented another credential", archiveCalls.Load(), versionCalls.Load(), infoCalls.Load(), foreignAuth.Load())
	}
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		if w := nugetHTTP(t, s, owner, method, "/rubygems/"+repo+"/api/v1/gems", nil, ""); w.Code != 405 {
			t.Fatal("proxy accepted publication", method, w.Code)
		}
	}
	get(reader, repo, "info/absent", 404)
	get(reader, repo, "gems/absent-1.0.0.gem", 404)
	get(reader, repo, "gems/words-1.5.0.gem", 404)
	get(reader, repo, "gems/words-9.9.9.gem", 404)
	get(reader, repo, rubygem.PinnedPath(rubygem.NameTuple{Name: "words", Version: "1.1.0"}, digest("words-1.1.0")), 404)
	// The Marshal specs index, derived from the versions index for RubyGems
	// before 4 (ADR 0229), names the upstream's gems.
	if w := nugetHTTP(t, s, reader, http.MethodGet, "/rubygems/"+repo+"/specs.4.8.gz", nil, ""); w.Code != 200 || !bytes.Contains(gunzipped(t, w.Body.Bytes()), []byte("greeter")) {
		t.Fatal("the proxy's specs index", w.Code)
	}

	// Stock gem resolves through the info files, reads generated gemspecs,
	// downloads the pinned archives and runs the installed gem.
	gemHome := filepath.Join(private, "home", "gem")
	consumer := filepath.Join(private, "consumer")
	installed := must(gemHome, consumer, gemTool, nil, "install", "greeter", "--remote", "--clear-sources", "--source", source(repo, reader), "--no-document")
	if !strings.Contains(installed, "greeter-1.0.0") || !strings.Contains(installed, "words-1.1.0") || strings.Contains(installed, "rake") {
		t.Fatal("gem install through the proxy", installed)
	}
	if out := must(gemHome, private, ruby, nil, "-e", `require "greeter"; puts Greeter.greet("proxy")`); strings.TrimSpace(out) != "Hello, proxy!" {
		t.Fatal("installed gem output", out)
	}
	if archiveCalls.Load() != 2 || foreignAuth.Load() != 0 {
		t.Fatal("origin archive requests after gem install", archiveCalls.Load(), foreignAuth.Load())
	}

	// Stock Bundler resolves through the passed-through versions index and
	// the rebuilt info files, with a fresh compact index cache each time.
	bundledFrom := func(from, label, gemfile string) (string, string, error) {
		t.Helper()
		home := filepath.Join(private, "home", "bundle-"+label)
		app := filepath.Join(private, "app-"+label)
		if err := os.MkdirAll(app, 0700); err != nil || os.WriteFile(filepath.Join(app, "Gemfile"), []byte("source \""+host(from)+"/\"\n"+gemfile), 0600) != nil {
			t.Fatal("Gemfile", err)
		}
		extra := []string{"BUNDLE_PATH=" + filepath.Join(app, "vendor"), "BUNDLE_GEMFILE=" + filepath.Join(app, "Gemfile"), "BUNDLE_USER_HOME=" + filepath.Join(home, "bundle")}
		must(home, app, bundle, extra, "config", host(from)+"/", "reader:"+reader)
		out, err := run(home, app, bundle, extra, "install")
		if err != nil {
			return out, "", err
		}
		lock, err := os.ReadFile(filepath.Join(app, "Gemfile.lock"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(lock), "remote: "+host(from)+"/") || strings.Contains(string(lock), reader) {
			t.Fatal("Gemfile.lock source", string(lock))
		}
		ran := must(home, app, bundle, extra, "exec", "ruby", "-e", `require "greeter"; puts Greeter.greet("bundle")`)
		return string(lock), strings.TrimSpace(ran), nil
	}
	bundled := func(label, gemfile string) (string, string, error) { return bundledFrom(repo, label, gemfile) }
	lock, ran, err := bundled("first", "gem \"greeter\", \"~> 1.0\"\n")
	if err != nil || !strings.Contains(lock, "words (1.1.0)") || !strings.Contains(lock, "greeter (1.0.0)") || ran != "Hello, bundle!" {
		t.Fatal("bundle install through the proxy", err, lock, ran)
	}
	if archiveCalls.Load() != 2 {
		t.Fatal("Bundler fetched cached archives from the origin again", archiveCalls.Load())
	}
	if w := get(reader, repo, "gems/words-1.1.0.gem", 200); !bytes.Equal(w.Body.Bytes(), archives["words-1.1.0"]) || w.Header().Get("X-Checksum-Sha256") != digest("words-1.1.0") {
		t.Fatal("cached archive changed")
	}
	var dependencies []struct {
		Name         string      `json:"name"`
		Number       string      `json:"number"`
		Platform     string      `json:"platform"`
		Dependencies [][2]string `json:"dependencies"`
	}
	if err := json.Unmarshal(get(reader, repo, "api/v1/dependencies.json?gems=greeter", 200).Body.Bytes(), &dependencies); err != nil ||
		len(dependencies) != 1 || dependencies[0].Number != "1.0.0" || len(dependencies[0].Dependencies) != 1 || dependencies[0].Dependencies[0] != [2]string{"words", "~> 1.0"} {
		t.Fatal("dependency API through the proxy", dependencies, err)
	}

	// Origin bytes that do not match the advertised digest are never cached,
	// and the failed fill withdraws the release until its retry window ends.
	// The listing must follow the failure promptly to see the two-second
	// window; only a listing more than 1.5 seconds later is retried.
	tamper.Store(true)
	for attempt := 1; ; attempt++ {
		started := time.Now()
		get(reader, repo, "gems/words-0.9.0.gem", 502)
		got := listed(reader, repo, "words")
		if got == "1.0.0,1.1.0,2.0.0.pre1" {
			break
		}
		if time.Since(started) < 1500*time.Millisecond || attempt == 5 {
			t.Fatal("failed fill remained listed", got, time.Since(started))
		}
	}
	if out, _, err := bundled("tampered", "gem \"words\", \"0.9.0\"\n"); err == nil {
		t.Fatal("stock Bundler installed through changed origin bytes", out)
	}
	tamper.Store(false)
	// An archive whose specification differs from its info line is refused.
	get(reader, repo, "gems/words-2.0.0.pre1.gem", 409)

	// Current denial withdraws the exact digest from info and download, and
	// Bundler resolves the previous release.
	decide := func(name, path, sum, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, name, path, sum, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	pinned := func(key string) string {
		name, version, _ := strings.Cut(key, "-")
		return rubygem.PinnedPath(rubygem.NameTuple{Name: name, Version: version}, digest(key))
	}
	decide(repo, pinned("words-1.1.0"), digest("words-1.1.0"), "denied")
	get(reader, repo, "gems/words-1.1.0.gem", 403)
	get(reader, repo, "quick/Marshal.4.8/words-1.1.0.gemspec.rz", 403)
	if got := listed(reader, repo, "words"); strings.Contains(got, "1.1.0") {
		t.Fatal("denied digest remained listed", got)
	}
	lock, ran, err = bundled("denied", "gem \"greeter\", \"~> 1.0\"\n")
	if err != nil || !strings.Contains(lock, "words (1.0.0)") || ran != "Hello one, bundle!" {
		t.Fatal("bundle install after denial", err, lock, ran)
	}
	decide(repo, pinned("words-1.1.0"), digest("words-1.1.0"), "allowed")

	// Under review a release never stored is listed. Its first request
	// stores it for review and is refused, and it is withheld from then on
	// until its exact cached bytes are allowed.
	if got := listed(reader, reviewRepo, "greeter"); got != "1.0.0" {
		t.Fatal("review proxy did not list a release never stored", got)
	}
	if w := nugetHTTP(t, s, reader, http.MethodGet, "/rubygems/"+reviewRepo+"/gems/greeter-1.0.0.gem", nil, ""); w.Code != 403 {
		t.Fatal("review proxy did not refuse unreviewed bytes", w.Code, w.Body.String())
	}
	if got := listed(reader, reviewRepo, "greeter"); got != "" {
		t.Fatal("review proxy listed a stored release awaiting review", got)
	}
	decide(reviewRepo, pinned("greeter-1.0.0"), digest("greeter-1.0.0"), "allowed")
	if !bytes.Equal(get(reader, reviewRepo, "gems/greeter-1.0.0.gem", 200).Body.Bytes(), archives["greeter-1.0.0"]) {
		t.Fatal("approved review proxy changed bytes")
	}
	if got := listed(reader, reviewRepo, "greeter"); got != "1.0.0" {
		t.Fatal("review proxy info after approval", got)
	}

	// A group may list the proxy (ADR 0098). words, which a hosted member
	// holds, comes only from it although the proxy is listed first; greeter,
	// which no hosted member holds, comes through the proxy member. The
	// group's versions index merges the proxy's lines for greeter with the
	// hosted words, so stock Bundler resolves through it, and the group
	// answers the source probe so stock gem reads its compact index.
	const local, mix, pinnedMix, reviewedMix = "cratectl-gems-local", "cratectl-gems-mix", "cratectl-gems-pinned", "cratectl-gems-reviewed"
	mavenRepositories(t, s, admin, store.Repository{Name: local, Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, s, admin,
		store.Repository{Name: mix, Format: store.RubyGemsFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{repo, local}}},
		store.Repository{Name: pinnedMix, Format: store.RubyGemsFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{repo, local}, NamespaceOwners: map[string]string{"greeter/": local}}},
		store.Repository{Name: reviewedMix, Format: store.RubyGemsFormat, Mode: "group", Access: "tenant", RequireReview: true,
			Settings: store.RepositorySettings{Members: []string{repo, local}}})
	if w := nugetHTTP(t, s, owner, http.MethodPost, "/rubygems/"+local+"/api/v1/gems", build("words", "1.2.0", " local"), "application/octet-stream"); w.Code != 200 && w.Code != 201 {
		t.Fatal("push words to the hosted member", w.Code, w.Body.String())
	}
	if merged := get(reader, mix, "versions", 200).Body.String(); !strings.HasPrefix(merged, "created_at: 2026-12-04T00:00:00Z\n---\ngreeter 1.0.0 ") ||
		!strings.Contains(merged, "\nwords 1.2.0 ") || strings.Contains(merged, "words 0.9.0") {
		t.Fatalf("merged versions index %q", merged)
	}
	if w := nugetHTTP(t, s, reader, http.MethodHead, "/rubygems/"+mix+"/", nil, ""); w.Code != 200 {
		t.Fatal("HEAD on the group source root", w.Code)
	}
	if got := listed(reader, mix, "words") + "|" + listed(reader, mix, "greeter"); got != "1.2.0|1.0.0" {
		t.Fatal("info files through the mixed group", got)
	}
	get(reader, mix, "gems/words-1.1.0.gem", 404)
	if !bytes.Equal(get(reader, mix, "gems/greeter-1.0.0.gem", 200).Body.Bytes(), archives["greeter-1.0.0"]) {
		t.Fatal("greeter through the mixed group")
	}
	lock, ran, err = bundledFrom(mix, "mixed", "gem \"greeter\", \"~> 1.0\"\n")
	if err != nil || !strings.Contains(lock, "words (1.2.0)") || !strings.Contains(lock, "greeter (1.0.0)") || ran != "Hello local, bundle!" {
		t.Fatal("bundle install through the mixed group", err, lock, ran)
	}
	mixHome := filepath.Join(private, "home", "gem-mix")
	if out := must(mixHome, consumer, gemTool, nil, "install", "greeter", "--remote", "--clear-sources", "--source", source(mix, reader), "--no-document"); !strings.Contains(out, "greeter-1.0.0") || !strings.Contains(out, "words-1.2.0") {
		t.Fatal("gem install through the mixed group", out)
	}
	if out := must(mixHome, private, ruby, nil, "-e", `require "greeter"; puts Greeter.greet("gem")`); strings.TrimSpace(out) != "Hello local, gem!" {
		t.Fatal("gem installed through the mixed group", out)
	}
	if err := json.Unmarshal(get(reader, mix, "api/v1/dependencies.json?gems=greeter,words", 200).Body.Bytes(), &dependencies); err != nil || len(dependencies) != 2 ||
		dependencies[0].Name != "greeter" || dependencies[1].Name != "words" || dependencies[1].Number != "1.2.0" {
		t.Fatal("dependency API through the mixed group", dependencies, err)
	}
	// A namespace owner pinning greeter to the hosted member confines it
	// there: the group never falls through to the proxy for it.
	if got := listed(reader, pinnedMix, "greeter"); got != "" {
		t.Fatal("a gem pinned to the hosted member came through the proxy", got)
	}
	if strings.Contains(get(reader, pinnedMix, "versions", 200).Body.String(), "greeter") {
		t.Fatal("the pinned group's index listed the proxy's greeter")
	}
	get(reader, pinnedMix, "gems/greeter-1.0.0.gem", 404)
	// A reviewed group lists and serves only what is allowed in the proxy.
	if got := listed(reader, reviewedMix, "greeter"); got != "" {
		t.Fatal("a reviewed group listed an unassessed proxy release", got)
	}
	if w := nugetHTTP(t, s, reader, http.MethodGet, "/rubygems/"+reviewedMix+"/gems/greeter-1.0.0.gem", nil, ""); w.Code == 200 {
		t.Fatal("a reviewed group served an unassessed proxy release")
	}
	decide(repo, pinned("greeter-1.0.0"), digest("greeter-1.0.0"), "allowed")
	if got := listed(reader, reviewedMix, "greeter"); got != "1.0.0" {
		t.Fatal("a reviewed group after approval in the proxy", got)
	}
	if !bytes.Equal(get(reader, reviewedMix, "gems/greeter-1.0.0.gem", 200).Body.Bytes(), archives["greeter-1.0.0"]) {
		t.Fatal("a reviewed group after approval changed bytes")
	}

	// When the upstream info line for a cached digest changes what it
	// advertises, the cached archive no longer binds the admitted catalog
	// and is refused rather than served under the new metadata.
	expire := func() {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `UPDATE cratectl.retrievals SET fresh_until=clock_timestamp()-interval '1 second'
WHERE repository=$1 AND path=$2 AND state='ready'`, repo, store.RubyGemsProxyCatalogPath("words"))
			if err == nil && tag.RowsAffected() != 1 {
				return errors.New("expected one ready words catalog")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	rebind.Store(true)
	expire()
	if got := listed(reader, repo, "words"); !strings.Contains(got, "1.1.0") {
		t.Fatal("rebound catalog was not admitted", got)
	}
	get(reader, repo, "gems/words-1.1.0.gem", 409)
	rebind.Store(false)
	expire()
	if !bytes.Equal(get(reader, repo, "gems/words-1.1.0.gem", 200).Body.Bytes(), archives["words-1.1.0"]) {
		t.Fatal("restored catalog did not bind the cached archive")
	}

	// Another tenant cannot see this tenant's proxy or its cached bytes.
	otherToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "cratectl-gems-proxy-other", "operator", "admin", otherToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"gems/words-1.1.0.gem", "info/words", "versions"} {
		if w := nugetHTTP(t, s, otherToken, http.MethodGet, "/rubygems/"+repo+"/"+path, nil, ""); w.Code == 200 {
			t.Fatal("another tenant read the proxy", path, w.Code)
		}
	}

	// A proxy over the same origin that keeps nothing fresh serves every
	// read from revalidated metadata (ADR 0097).
	unfresh := repo + "-unfresh"
	mavenRepositories(t, s, admin, store.Repository{Name: unfresh, Format: store.RubyGemsFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &config, Cache: store.CacheSettings{StaleSeconds: 600}}})
	unfreshInstall := func(label string) {
		t.Helper()
		if out := must(filepath.Join(private, "home", "gem-"+label), consumer, gemTool, nil, "install", "greeter", "--remote", "--clear-sources", "--source", source(unfresh, reader), "--no-document"); !strings.Contains(out, "greeter-1.0.0") {
			t.Fatal("gem install through a never-fresh proxy", label, out)
		}
	}
	unfreshInstall("unfresh-first")
	unfreshInstall("unfresh-second")

	// An offline origin and a restarted server keep serving the admitted
	// index, info files and exact cached archives to fresh stock clients; an
	// uncached archive stays unavailable.
	offline.Store(true)
	db, blobs := s.DB, s.Blobs
	s = New(db, blobs, server.URL)
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	if get(reader, repo, "versions", 200).Body.String() != versions || !strings.Contains(listed(reader, repo, "words"), "1.1.0") {
		t.Fatal("restarted proxy lost its admitted metadata")
	}
	lock, ran, err = bundled("offline", "gem \"greeter\", \"~> 1.0\"\n")
	if err != nil || !strings.Contains(lock, "words (1.1.0)") || ran != "Hello, bundle!" {
		t.Fatal("bundle install from a restarted offline proxy", err, lock, ran)
	}
	offlineHome := filepath.Join(private, "home", "gem-offline")
	if out := must(offlineHome, consumer, gemTool, nil, "install", "greeter", "--remote", "--clear-sources", "--source", source(repo, reader), "--no-document"); !strings.Contains(out, "greeter-1.0.0") {
		t.Fatal("gem install from a restarted offline proxy", out)
	}
	get(reader, repo, "gems/words-2.0.0.pre1.gem", 502)
	// Within its stale window the never-fresh proxy serves its admitted
	// metadata and cached archives too.
	unfreshInstall("unfresh-offline")
	if foreignAuth.Load() != 0 {
		t.Fatal("the origin saw another credential")
	}
}

// Stock Bundler resolves and installs mustermann 3.0.3 with the
// ruby2_keywords it depends on from https://rubygems.org through a cratectl
// proxy of the public source, and stock gem installs it too. The proxy reads
// rubygems.org's whole compact index versions file (about 25 MB, within the
// 64 MiB bound) and checks it line by line, and rebuilds each info file under
// current policy; the archives it caches carry rubygems.org's advertised
// SHA-256 and equal rubygems.org's own bytes. A local denial of mustermann
// stops a fresh install until it is lifted, and stock gem search, which in
// RubyGems 4 reads the proxy's versions index, omits the denied release
// meanwhile; earlier RubyGems search the Marshal specs index, which the
// proxy refuses for rubygems.org's size (ADR 0229). (ruby2_keywords ships
// with Ruby, which Bundler falls back to when the source withholds it.)
func TestRubyGemsProxyOfRubyGemsOrgWithStockBundler(t *testing.T) {
	if publicJourney(t) {
		return
	}
	gemTool, err := exec.LookPath("gem")
	if err != nil {
		t.Fatal("stock gem is required; integration never silently skips", err)
	}
	bundle, err := exec.LookPath("bundle")
	if err != nil {
		t.Fatal("stock bundler is required; integration never silently skips", err)
	}
	ruby, err := exec.LookPath("ruby")
	if err != nil {
		t.Fatal("stock ruby is required; integration never silently skips", err)
	}
	s, database, _, admin := schemaServer(t)
	ctx := context.Background()
	// The public versions index is about 25 MB; the shared fixture keeps at
	// most 1 MiB an object.
	if s.Blobs, err = blob.New(t.TempDir(), 96<<20); err != nil {
		t.Fatal(err)
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "gems-public-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	const proxy = "cratectl-gems-public"
	mavenRepositories(t, s, admin, store.Repository{Name: proxy, Format: store.RubyGemsFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: "https://rubygems.org/", Networks: []string{"0.0.0.0/0", "::/0"}},
			Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}})
	host := server.URL + "/rubygems/" + proxy + "/"

	private := t.TempDir()
	env := func(home string, extra ...string) []string {
		return append([]string{"PATH=" + filepath.Dir(ruby) + ":" + filepath.Dir(gemTool) + ":" + filepath.Dir(bundle) + ":/usr/bin:/bin",
			"HOME=" + home, "TMPDIR=" + filepath.Join(private, "tmp"), "LANG=C.UTF-8", "NO_PROXY=*", "no_proxy=*",
			"GEM_HOME=" + filepath.Join(home, "gems"), "GEM_PATH=" + filepath.Join(home, "gems")}, extra...)
	}
	run := func(home, dir, tool string, extra []string, args ...string) (string, error) {
		t.Helper()
		for _, path := range []string{home, dir, filepath.Join(private, "tmp")} {
			if err := os.MkdirAll(path, 0700); err != nil {
				t.Fatal(err)
			}
		}
		var out bytes.Buffer
		cmd := exec.Command(tool, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env(home, extra...), dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	t.Log("stock", strings.TrimSpace(func() string {
		out, _ := run(filepath.Join(private, "home", "v"), private, bundle, nil, "--version")
		return out
	}()))

	// The archives rubygems.org serves, fetched directly for comparison.
	advertised := map[string]string{"mustermann-3.0.3": "d1f8e9ba2ddaed47150ddf81f6a7ea046826b64c672fbc92d83bce6b70657e88",
		"ruby2_keywords-0.0.5": "ffd13740c573b7301cf7a2e61fc857b2a8e3d3aff32545d6f8300d8bae10e3ef"}
	public := map[string][]byte{}
	for name, checksum := range advertised {
		response, err := http.Get("https://rubygems.org/gems/" + name + ".gem")
		if err != nil {
			t.Fatal("rubygems.org", name, err)
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
		response.Body.Close()
		if err != nil || response.StatusCode != 200 || crypt.Digest(data) != checksum {
			t.Fatal("rubygems.org archive", name, response.StatusCode, err)
		}
		public[name] = data
	}

	// defaultGem reports whether this Ruby ships NAME-VERSION as a default
	// gem, which Bundler uses without fetching it.
	defaultGem := func(name string) bool {
		t.Helper()
		gem, version, _ := strings.Cut(name, "-")
		out, err := run(filepath.Join(private, "home", "default"), private, ruby, nil, "-e",
			`spec = Gem::Specification.find_all_by_name(ARGV[0], ARGV[1]).first; print(!spec.nil? && spec.default_gem?)`, gem, version)
		if err != nil {
			t.Fatal("default gem", name, err, out)
		}
		return out == "true"
	}
	// RubyGems 4 searches a source's compact index; earlier releases, such
	// as Ubuntu 24.04's 3.4, read the Marshal specs index, which a proxy
	// derives only from an upstream listing at most
	// rubygem.MaxSpecsReleases releases (ADR 0229). rubygems.org lists
	// many more, so their search is refused with that budget.
	gemVersion, err := run(filepath.Join(private, "home", "version"), private, gemTool, nil, "--version")
	major, convErr := strconv.Atoi(strings.SplitN(strings.TrimSpace(gemVersion), ".", 2)[0])
	if err != nil || convErr != nil {
		t.Fatal("gem --version", err, convErr, gemVersion)
	}
	compactSearch := major >= 4
	installs := 0
	bundled := func() (string, error) {
		t.Helper()
		installs++
		label := "app-" + strings.Repeat("x", installs)
		home, app := filepath.Join(private, "home", label), filepath.Join(private, label)
		if err := os.MkdirAll(app, 0700); err != nil || os.WriteFile(filepath.Join(app, "Gemfile"), []byte("source \""+host+"\"\ngem \"mustermann\", \"3.0.3\"\n"), 0600) != nil {
			t.Fatal("Gemfile", err)
		}
		extra := []string{"BUNDLE_PATH=" + filepath.Join(app, "vendor"), "BUNDLE_GEMFILE=" + filepath.Join(app, "Gemfile"), "BUNDLE_USER_HOME=" + filepath.Join(home, "bundle")}
		if out, err := run(home, app, bundle, extra, "config", host, "reader:"+reader); err != nil {
			t.Fatal("bundle config", err, out)
		}
		out, err := run(home, app, bundle, extra, "install")
		if err != nil {
			return out, err
		}
		lock, _ := os.ReadFile(filepath.Join(app, "Gemfile.lock"))
		if !strings.Contains(string(lock), "mustermann (3.0.3)") || !strings.Contains(string(lock), "ruby2_keywords (0.0.5)") || !strings.Contains(string(lock), "remote: "+host) {
			t.Fatal("Gemfile.lock", string(lock))
		}
		said, err := run(home, app, bundle, extra, "exec", "ruby", "-e", `require "mustermann"; print Mustermann.new("/:name").params("/words")["name"]`)
		if err != nil || strings.TrimSpace(said) != "words" {
			t.Fatal("bundle exec", err, said)
		}
		for name, data := range public {
			cached, err := filepath.Glob(filepath.Join(app, "vendor", "ruby", "*", "cache", name+".gem"))
			if err == nil && len(cached) == 0 && defaultGem(name) {
				// Bundler took the copy this Ruby ships, as Ubuntu 24.04's
				// does for ruby2_keywords 0.0.5; the proxy's own copy is
				// checked below.
				continue
			}
			if err != nil || len(cached) != 1 || !bytes.Equal(mustRead(t, cached[0]), data) {
				t.Fatal("Bundler's cached archive differs from rubygems.org's", name, cached, err)
			}
		}
		return out, nil
	}
	if out, err := bundled(); err != nil {
		t.Fatal("bundle install through a proxy of rubygems.org", err, out)
	}
	w := nugetHTTP(t, s, reader, http.MethodGet, "/rubygems/"+proxy+"/versions", nil, "")
	if w.Code != 200 || w.Body.Len() < 16<<20 || w.Body.Len() > rubygem.MaxVersionsBytes || !bytes.Contains(w.Body.Bytes(), []byte("\nmustermann ")) {
		t.Fatal("the proxy's versions index", w.Code, w.Body.Len())
	}
	t.Logf("rubygems.org versions index through the proxy: %d bytes", w.Body.Len())
	for name, data := range public {
		tuple := strings.SplitN(name, "-", 2)
		if got := nugetHTTP(t, s, reader, http.MethodGet, "/rubygems/"+proxy+"/gems/"+name+".gem", nil, ""); got.Code != 200 || !bytes.Equal(got.Body.Bytes(), data) {
			t.Fatal("cached archive", name, got.Code)
		}
		if _, err := s.DB.ArtifactState(ctx, admin, proxy, rubygem.PinnedPath(rubygem.NameTuple{Name: tuple[0], Version: tuple[1]}, advertised[name])); err != nil {
			t.Fatal("the proxy did not cache", name, "at its advertised digest", err)
		}
	}
	gemHome := filepath.Join(private, "home", "gem")
	source, err := url.Parse(host)
	if err != nil {
		t.Fatal(err)
	}
	source.User = url.UserPassword("reader", reader)
	if out, err := run(gemHome, private, gemTool, nil, "install", "mustermann", "-v", "3.0.3", "--clear-sources", "--source", source.String(), "--no-document"); err != nil {
		t.Fatal("gem install through a proxy of rubygems.org", err, out)
	}

	// Policy: a denial of mustermann stops a fresh install until lifted.
	decide := func(decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, proxy, rubygem.PinnedPath(rubygem.NameTuple{Name: "mustermann", Version: "3.0.3"}, advertised["mustermann-3.0.3"]),
				advertised["mustermann-3.0.3"], decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// gem search through the compact index reads the proxy's versions index,
	// which withholds the denied release (ADR 0217): the 25 MB index is
	// filtered on the way out.
	searched := func() string {
		t.Helper()
		out, err := run(filepath.Join(private, "home", "search"), private, gemTool, nil, "search", "-r", "-a", "--clear-sources", "--source", source.String(), "^mustermann$")
		if !compactSearch {
			// RubyGems reports a source it cannot read, or nothing; either
			// way it lists no release from the refused index.
			if strings.Contains(out, "mustermann (") {
				t.Fatal("gem search listed releases from a refused specs index", err, out)
			}
			if w := nugetHTTP(t, s, reader, http.MethodGet, "/rubygems/"+proxy+"/specs.4.8.gz", nil, ""); w.Code != 503 || !strings.Contains(w.Body.String(), "rubygems_specs_budget") {
				t.Fatal("the proxy's specs index", w.Code, w.Body.String())
			}
			return ""
		}
		if err != nil {
			t.Fatal("gem search through a proxy of rubygems.org", err, out)
		}
		return out
	}
	if out := searched(); compactSearch && (!strings.Contains(out, " 3.0.3,") || !strings.Contains(out, " 3.0.4,")) {
		t.Fatal("gem search before the denial", out)
	}
	decide("denied")
	if out, err := bundled(); err == nil {
		t.Fatal("Bundler installed a denied dependency through the proxy", out)
	}
	if out := searched(); compactSearch && (strings.Contains(out, " 3.0.3,") || !strings.Contains(out, " 3.0.4,")) {
		t.Fatal("gem search listed the denied release", out)
	}
	decide("allowed")
	if out, err := bundled(); err != nil {
		t.Fatal("bundle install after the denial was lifted", err, out)
	}
	if out := searched(); compactSearch && !strings.Contains(out, " 3.0.3,") {
		t.Fatal("gem search after the denial was lifted", out)
	}
}

// Stock gem's search reads a source's compact index versions file, so a
// RubyGems proxy's versions index leaves out the releases its info files
// withhold for what it holds (ADR 0217): a release denied in the proxy, and
// under review one stored but not yet allowed, leave stock gem search -r,
// while releases the proxy holds nothing for are listed as the upstream
// lists them. The filtered index carries its own representation digest and
// answers an appending range, a matching ETag and HEAD; lifting the denial
// restores the upstream index byte for byte.
func TestRubyGemsProxyVersionsWithholdWhatPolicyWithholdsWithStockGem(t *testing.T) {
	ruby, err := exec.LookPath("ruby")
	if err != nil {
		t.Fatal("stock ruby is required; integration never silently skips", err)
	}
	gemTool, err := exec.LookPath("gem")
	if err != nil {
		t.Fatal("stock gem is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "gems-withheld-other", false, false)
	defer done()
	const origin, mirror, review = "gems-withheld-origin", "gems-withheld-mirror", "gems-withheld-review"
	originURL := p.base + "/rubygems/" + origin + "/"
	p.s.UpstreamCredentials[p.source.Tenant+"/gems-withheld-origin"] = UpstreamCredential{Value: p.sourceOwner, AllowedURL: originURL}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: origin, Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant"})
	for _, proxy := range []struct {
		name   string
		review bool
	}{{mirror, false}, {review, true}} {
		mavenRepositories(t, p.s, p.source, store.Repository{Name: proxy.name, Format: store.RubyGemsFormat, Mode: "proxy", Access: "tenant", RequireReview: proxy.review,
			Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: originURL, Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "gems-withheld-origin"},
				Cache: store.CacheSettings{FreshSeconds: 600, StaleSeconds: 600, NegativeSeconds: 1, AllowNoStore: true}}})
	}
	reader := provisionReader(t, p, "gems-withheld-reader")
	private := t.TempDir()
	env := func(home string) []string {
		return []string{"PATH=" + filepath.Dir(ruby) + ":" + filepath.Dir(gemTool) + ":/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + filepath.Join(private, "tmp"),
			"LANG=C.UTF-8", "NO_PROXY=*", "no_proxy=*", "GEM_HOME=" + filepath.Join(home, "gems"), "GEM_PATH=" + filepath.Join(home, "gems")}
	}
	runs := 0
	run := func(dir string, args ...string) (string, error) {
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
		cmd := exec.Command(gemTool, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env(home), dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	gems := map[string][]byte{}
	for _, version := range []string{"1.0.0", "1.1.0"} {
		dir := filepath.Join(private, "source", version)
		if err := os.MkdirAll(filepath.Join(dir, "lib"), 0700); err != nil || os.WriteFile(filepath.Join(dir, "lib", "words.rb"), []byte("module Words\nend\n"), 0600) != nil ||
			os.WriteFile(filepath.Join(dir, "words.gemspec"), []byte("Gem::Specification.new do |s|\n  s.name = \"words\"; s.version = \""+version+
				"\"; s.summary = \"Withheld words\"; s.authors = [\"Owned platform\"]\n  s.files = [\"lib/words.rb\"]; s.license = \"MIT\"\nend\n"), 0600) != nil {
			t.Fatal("gem source")
		}
		if out, err := run(dir, "build", "words.gemspec"); err != nil {
			t.Fatal("gem build", err, out)
		}
		file := filepath.Join(dir, "words-"+version+".gem")
		if out, err := run(private, "push", file, "--host", p.base+"/rubygems/"+origin); err != nil {
			t.Fatal("gem push", err, out)
		}
		gems[version] = mustRead(t, file)
	}
	search := func(repo string) string {
		t.Helper()
		source, err := url.Parse(p.base + "/rubygems/" + repo + "/")
		if err != nil {
			t.Fatal(err)
		}
		source.User = url.UserPassword("reader", reader)
		out, err := run(private, "search", "-r", "-a", "--clear-sources", "--source", source.String(), "^words$")
		if err != nil {
			t.Fatal("gem search", repo, err, out)
		}
		out = strings.TrimSpace(out)
		return out[strings.LastIndex(out, "\n")+1:]
	}
	if got := search(mirror); got != "words (1.1.0, 1.0.0)" {
		t.Fatal("gem search through the proxy", got)
	}
	versions := func(repo string, headers ...string) *httptest.ResponseRecorder {
		t.Helper()
		return nugetHTTP(t, p.s, reader, http.MethodGet, "/rubygems/"+repo+"/versions", nil, "", headers...)
	}
	upstreamIndex := versions(mirror).Body.String()

	// A denial in the proxy withholds the release from its index.
	if w := nugetHTTP(t, p.s, reader, http.MethodGet, "/rubygems/"+mirror+"/gems/words-1.1.0.gem", nil, ""); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), gems["1.1.0"]) {
		t.Fatal("fetch through the proxy", w.Code)
	}
	words := rubygem.PinnedPath(rubygem.NameTuple{Name: "words", Version: "1.1.0"}, crypt.Digest(gems["1.1.0"]))
	ctx := context.Background()
	decide := func(decision string) {
		t.Helper()
		if err := p.s.DB.Tx(ctx, p.source, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, p.source, mirror, words, crypt.Digest(gems["1.1.0"]), decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	if got := search(mirror); got != "words (1.0.0)" {
		t.Fatal("gem search listed a release the proxy denies", got)
	}
	w := versions(mirror)
	filtered := w.Body.String()
	sum, _ := hex.DecodeString(crypt.Digest(w.Body.Bytes()))
	if w.Code != 200 || filtered != strings.Replace(upstreamIndex, "words 1.0.0,1.1.0 ", "words 1.0.0 ", 1) ||
		w.Header().Get("Repr-Digest") != "sha-256=:"+base64.StdEncoding.EncodeToString(sum)+":" || w.Header().Get("Content-Length") != strconv.Itoa(len(filtered)) {
		t.Fatalf("filtered index %d %q %v", w.Code, filtered, w.Header())
	}
	if ranged := versions(mirror, "Range", "bytes=5-"); ranged.Code != 206 || ranged.Body.String() != filtered[5:] ||
		ranged.Header().Get("Content-Range") != "bytes 5-"+strconv.Itoa(len(filtered)-1)+"/"+strconv.Itoa(len(filtered)) {
		t.Fatal("appending range", ranged.Code, ranged.Header())
	}
	if past := versions(mirror, "Range", "bytes="+strconv.Itoa(len(filtered))+"-"); past.Code != 416 {
		t.Fatal("a range past the end", past.Code)
	}
	if cached := versions(mirror, "If-None-Match", w.Header().Get("ETag")); cached.Code != 304 || cached.Body.Len() != 0 {
		t.Fatal("a current ETag", cached.Code)
	}
	if head := nugetHTTP(t, p.s, reader, http.MethodHead, "/rubygems/"+mirror+"/versions", nil, ""); head.Code != 200 || head.Body.Len() != 0 ||
		head.Header().Get("Content-Length") != strconv.Itoa(len(filtered)) {
		t.Fatal("HEAD", head.Code, head.Header())
	}
	decide("allowed")
	if got := search(mirror); got != "words (1.1.0, 1.0.0)" {
		t.Fatal("gem search after the denial was lifted", got)
	}
	if got := versions(mirror).Body.String(); got != upstreamIndex {
		t.Fatal("the index did not return to the upstream's", got)
	}

	// Under review, a release stored but not yet allowed is withheld; one
	// never stored is listed until its first request stores it.
	if w := nugetHTTP(t, p.s, reader, http.MethodGet, "/rubygems/"+review+"/gems/words-1.0.0.gem", nil, ""); w.Code != 403 {
		t.Fatal("the first request under review was not refused for review", w.Code)
	}
	if got := search(review); got != "words (1.1.0)" {
		t.Fatal("gem search listed a release under review", got)
	}
}

// gunzipped decompresses a gzip response body.
func gunzipped(t *testing.T, body []byte) []byte {
	t.Helper()
	r, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(io.LimitReader(r, 64<<20))
	if err != nil {
		t.Fatal(err)
	}
	return out
}
