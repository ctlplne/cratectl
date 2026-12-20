//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/rubygem"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"github.com/jackc/pgx/v5"
)

// Stock gem pushes to two hosted members, and stock gem and Bundler install
// through ordered RubyGems groups. The first member holding a gem name owns
// every release of it, explicit namespace owners override order, and the
// compact index, dependency API, gemspecs and downloads all come from the
// owner. A denied owner release is never replaced by a lower member's bytes.
// Review, a restricted member, another tenant and publication to the group
// fail closed.
func TestRubyGemsGroupWithStockGemAndBundlerOwnsNamesAcrossPolicyAndTenants(t *testing.T) {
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
	const team, shared, secret = "cratectl-gems-team", "cratectl-gems-shared", "cratectl-gems-secret"
	const all, sharedFirst, explicit, review, guarded = "cratectl-gems-all", "cratectl-gems-shared-first", "cratectl-gems-explicit", "cratectl-gems-review", "cratectl-gems-guarded"
	members := []string{team, shared}
	mavenRepositories(t, s, admin,
		store.Repository{Name: team, Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: shared, Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: secret, Format: store.RubyGemsFormat, Mode: "hosted", Access: "restricted"},
		store.Repository{Name: all, Format: store.RubyGemsFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: sharedFirst, Format: store.RubyGemsFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{shared, team}}},
		store.Repository{Name: explicit, Format: store.RubyGemsFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{"words/": shared}}},
		store.Repository{Name: review, Format: store.RubyGemsFormat, Mode: "group", Access: "tenant", RequireReview: true, Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: guarded, Format: store.RubyGemsFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{secret}}})
	// Proxies may be members (the proxy journey); groups and other formats
	// may not.
	mavenRepositories(t, s, admin, store.Repository{Name: "cratectl-gems-conan", Format: store.ConanFormat, Mode: "hosted", Access: "tenant"})
	for label, refused := range map[string]string{"a group of groups": all, "a member of another format": "cratectl-gems-conan"} {
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			return store.CreateRepository(ctx, tx, admin, store.Repository{Name: "cratectl-gems-invalid", Format: store.RubyGemsFormat, Mode: "group",
				Access: "tenant", Settings: store.RepositorySettings{Members: []string{team, refused}}})
		}); err == nil {
			t.Fatal("accepted", label)
		}
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "gems-group-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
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
	host := func(name string) string { return server.URL + "/rubygems/" + name }
	source := func(name, token string) string {
		u, err := url.Parse(host(name) + "/")
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword("reader", token)
		return u.String()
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
	publisher := filepath.Join(private, "home", "publisher")
	if err := os.MkdirAll(filepath.Join(publisher, ".gem"), 0700); err != nil ||
		os.WriteFile(filepath.Join(publisher, ".gem", "credentials"), []byte("---\n:rubygems_api_key: "+owner+"\n"), 0600) != nil {
		t.Fatal("publisher credentials", err)
	}
	t.Logf("stock gem %s, bundler %s, %s", strings.TrimSpace(must(publisher, private, gemTool, nil, "--version")),
		strings.TrimSpace(must(publisher, private, bundle, nil, "--version")), strings.TrimSpace(must(publisher, private, ruby, nil, "--version")))

	// publish builds an owned gem with stock gem build and pushes it to one
	// hosted member, returning its bytes.
	publish := func(repo, name, version, word string) []byte {
		t.Helper()
		dir := filepath.Join(private, "source", repo, name+"-"+version)
		files := map[string]string{}
		switch name {
		case "greeter":
			files["lib/greeter.rb"] = "require \"words\"\nmodule Greeter\n  def self.greet(name)\n    \"#{Words.hello}, #{name}!\"\n  end\nend\n"
			files["greeter.gemspec"] = `Gem::Specification.new do |s|
  s.name = "greeter"; s.version = "` + version + `"; s.summary = "Owned greeter"; s.authors = ["Owned platform"]
  s.files = ["lib/greeter.rb"]; s.license = "MIT"
  s.add_runtime_dependency "words", "~> 1.0"
end
`
		default:
			module := strings.ToUpper(name[:1]) + name[1:]
			files["lib/"+name+".rb"] = "module " + module + "\n  def self.hello\n    \"" + word + "\"\n  end\nend\n"
			files[name+".gemspec"] = `Gem::Specification.new do |s|
  s.name = "` + name + `"; s.version = "` + version + `"; s.summary = "Owned ` + name + ` in ` + repo + `"; s.authors = ["Owned platform"]
  s.files = ["lib/` + name + `.rb"]; s.license = "MIT"
end
`
		}
		for file, body := range files {
			path := filepath.Join(dir, file)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
				t.Fatal("gem source", path, err)
			}
		}
		must(publisher, dir, gemTool, nil, "build", name+".gemspec")
		archive := filepath.Join(dir, name+"-"+version+".gem")
		if out := must(publisher, dir, gemTool, nil, "push", archive, "--host", host(repo)); !strings.Contains(out, "Successfully registered gem") {
			t.Fatal("gem push", repo, name, version, out)
		}
		raw, err := os.ReadFile(archive)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	// team holds words 1.0.0; shared holds words 1.0.0 and 1.1.0 with other
	// bytes, and greeter, which depends on words ~> 1.0.
	teamWords := crypt.Digest(publish(team, "words", "1.0.0", "Hello"))
	sharedWords := crypt.Digest(publish(shared, "words", "1.0.0", "Howdy"))
	sharedWords11 := crypt.Digest(publish(shared, "words", "1.1.0", "Howdy"))
	greeterDigest := crypt.Digest(publish(shared, "greeter", "1.0.0", ""))
	hiddenDigest := crypt.Digest(publish(secret, "hidden", "1.0.0", "Secret"))

	call := func(token, method, path string) *httptest.ResponseRecorder {
		t.Helper()
		return nugetHTTP(t, s, token, method, "/rubygems/"+path, nil, "")
	}
	// listed returns VERSION@SHA256 for each release in a group info file;
	// none for a 404.
	listed := func(token, group, name string) string {
		t.Helper()
		w := call(token, http.MethodGet, group+"/info/"+name)
		if w.Code == 404 {
			return ""
		}
		entries, err := rubygem.ParseInfo(w.Body.Bytes(), 100)
		if w.Code != 200 || err != nil {
			t.Fatal("group info", group, name, w.Code, err, w.Body.String())
		}
		out := []string{}
		for _, entry := range entries {
			out = append(out, entry.Version+"@"+entry.Checksum)
		}
		return strings.Join(out, ",")
	}
	if got := listed(reader, all, "words"); got != "1.0.0@"+teamWords {
		t.Fatal("first member does not own words", got)
	}
	if got := listed(reader, all, "greeter"); got != "1.0.0@"+greeterDigest {
		t.Fatal("unclaimed name not served from the lower member", got)
	}
	for _, group := range []string{sharedFirst, explicit} {
		if got := listed(reader, group, "words"); got != "1.0.0@"+sharedWords+",1.1.0@"+sharedWords11 {
			t.Fatal("reordered or explicit ownership", group, got)
		}
	}
	if got := listed(reader, all, "absent"); got != "" {
		t.Fatal("absent gem listed", got)
	}
	// The versions index names each gem once with its owner's releases and
	// the MD5 of the group's info file, so Bundler fetches the right file.
	index := call(reader, http.MethodGet, all+"/versions")
	words := call(reader, http.MethodGet, all+"/info/words")
	sum := crypt.CompatibilityHash("md5")
	sum.Write(words.Body.Bytes())
	if index.Code != 200 || !strings.Contains(index.Body.String(), "\nwords 1.0.0 "+hex.EncodeToString(sum.Sum(nil))+"\n") ||
		!strings.Contains(index.Body.String(), "\ngreeter 1.0.0 ") || strings.Contains(index.Body.String(), "hidden") {
		t.Fatal("group versions index", index.Code, index.Body.String())
	}
	if names := call(reader, http.MethodGet, all+"/names"); names.Code != 200 || names.Body.String() != "---\ngreeter\nwords\n" {
		t.Fatal("group names", names.Code, names.Body.String())
	}

	// Stock gem and Bundler resolve greeter from the shared member and words
	// from the team member that owns the name.
	consumer := filepath.Join(private, "consumer")
	gemHome := filepath.Join(private, "home", "gem")
	installed := must(gemHome, consumer, gemTool, nil, "install", "greeter", "--remote", "--clear-sources", "--source", source(all, reader), "--no-document")
	if !strings.Contains(installed, "greeter-1.0.0") || !strings.Contains(installed, "words-1.0.0") || strings.Contains(installed, "words-1.1.0") {
		t.Fatal("gem install through the group", installed)
	}
	if out := must(gemHome, private, ruby, nil, "-e", `require "greeter"; puts Greeter.greet("group")`); strings.TrimSpace(out) != "Hello, group!" {
		t.Fatal("installed gem did not use the owner's words", out)
	}
	// Stock gem search reads the group's specs index: each name once, at
	// its owner's versions, never the lower member's newer words.
	searched := func(label string) string {
		t.Helper()
		return must(filepath.Join(private, "home", "search-"+label), consumer, gemTool, nil, "search", "-r", "^(greeter|words)$", "--clear-sources", "--source", source(all, reader))
	}
	if out := searched("all"); !strings.Contains(out, "greeter (1.0.0)") || !strings.Contains(out, "words (1.0.0)") || strings.Contains(out, "1.1.0") {
		t.Fatal("gem search through the group", out)
	}
	bundled := func(label, group string) (string, string, error) {
		t.Helper()
		home := filepath.Join(private, "home", "bundle-"+label)
		app := filepath.Join(private, "app-"+label)
		if err := os.MkdirAll(app, 0700); err != nil ||
			os.WriteFile(filepath.Join(app, "Gemfile"), []byte("source \""+host(group)+"/\"\ngem \"greeter\", \"~> 1.0\"\n"), 0600) != nil {
			t.Fatal("Gemfile", err)
		}
		extra := []string{"BUNDLE_PATH=" + filepath.Join(app, "vendor"), "BUNDLE_GEMFILE=" + filepath.Join(app, "Gemfile"), "BUNDLE_USER_HOME=" + filepath.Join(home, "bundle")}
		must(home, app, bundle, extra, "config", host(group)+"/", "reader:"+reader)
		out, err := run(home, app, bundle, extra, "install")
		if err != nil {
			return out, "", err
		}
		lock, err := os.ReadFile(filepath.Join(app, "Gemfile.lock"))
		if err != nil {
			t.Fatal(err)
		}
		ran := must(home, app, bundle, extra, "exec", "ruby", "-e", `require "greeter"; puts Greeter.greet("bundle")`)
		return string(lock), strings.TrimSpace(ran), nil
	}
	lock, ran, err := bundled("all", all)
	if err != nil || !strings.Contains(lock, "words (1.0.0)") || !strings.Contains(lock, "greeter (1.0.0)") || ran != "Hello, bundle!" ||
		!strings.Contains(lock, "remote: "+host(all)+"/") || strings.Contains(lock, reader) {
		t.Fatal("bundle install through the group", err, lock, ran)
	}
	lock, ran, err = bundled("shared-first", sharedFirst)
	if err != nil || !strings.Contains(lock, "words (1.1.0)") || ran != "Howdy, bundle!" {
		t.Fatal("bundle install through the reordered group", err, lock, ran)
	}

	// Downloads and gemspecs come only from the owner; the group is read-only.
	if w := call(reader, http.MethodGet, all+"/gems/words-1.0.0.gem"); w.Code != 200 || crypt.Digest(w.Body.Bytes()) != teamWords {
		t.Fatal("owner archive through the group", w.Code)
	}
	for path, want := range map[string]int{
		"gems/words-1.1.0.gem":                     404,
		"quick/Marshal.4.8/words-1.1.0.gemspec.rz": 404,
		"quick/Marshal.4.8/words-1.0.0.gemspec.rz": 200,
		"gems/hidden-1.0.0.gem":                    404,
		"gems/absent-1.0.0.gem":                    404,
		"gems/greeter-1.0.0.gem":                   200,
		"api/v1/dependencies.json?gems=words":      200,
	} {
		if w := call(reader, http.MethodGet, all+"/"+path); w.Code != want {
			t.Fatal("group path", path, w.Code, want)
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodDelete, http.MethodPut} {
		if w := call(owner, method, all+"/api/v1/gems"); w.Code != 405 {
			t.Fatal("group accepted publication", method, w.Code)
		}
	}

	// A denied owner release withdraws the name rather than falling through
	// to the lower member's different bytes, and stock gem fails closed.
	decide := func(repo, path, digest, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, repo, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide(team, "gems/words-1.0.0.gem", teamWords, "denied")
	if got := listed(reader, all, "words"); got != "" {
		t.Fatal("denied owner release fell through to a lower member", got)
	}
	if w := call(reader, http.MethodGet, all+"/gems/words-1.0.0.gem"); w.Code != 403 {
		t.Fatal("denied owner archive through the group", w.Code)
	}
	if out, err := run(filepath.Join(private, "home", "gem-denied"), consumer, gemTool, nil, "install", "greeter", "--remote", "--clear-sources",
		"--source", source(all, reader), "--no-document"); err == nil {
		t.Fatal("stock gem installed without the denied owner release", out)
	}
	if out := searched("denied"); strings.Contains(out, "words") || !strings.Contains(out, "greeter (1.0.0)") {
		t.Fatal("gem search through the group found a denied owner release or the lower member's copy", out)
	}
	decide(team, "gems/words-1.0.0.gem", teamWords, "allowed")
	if got := listed(reader, all, "words"); got != "1.0.0@"+teamWords {
		t.Fatal("allowed owner release", got)
	}

	// A group under review lists only allowed owner releases.
	if got := listed(reader, review, "greeter"); got != "" {
		t.Fatal("review group listed unassessed bytes", got)
	}
	// words 1.0.0 was explicitly allowed above; greeter is unassessed.
	for _, path := range []string{"versions", "names"} {
		if w := call(reader, http.MethodGet, review+"/"+path); w.Code != 200 || strings.Contains(w.Body.String(), "greeter") || !strings.Contains(w.Body.String(), "words") {
			t.Fatal("review group index listed unassessed gems", path, w.Code, w.Body.String())
		}
	}
	if w := call(reader, http.MethodGet, review+"/gems/greeter-1.0.0.gem"); w.Code == 200 {
		t.Fatal("review group served unassessed bytes")
	}
	decide(shared, "gems/greeter-1.0.0.gem", greeterDigest, "allowed")
	if got := listed(reader, review, "greeter"); got != "1.0.0@"+greeterDigest {
		t.Fatal("review group after approval", got)
	}
	if w := call(reader, http.MethodGet, review+"/gems/greeter-1.0.0.gem"); w.Code != 200 || crypt.Digest(w.Body.Bytes()) != greeterDigest {
		t.Fatal("approved review group download", w.Code)
	}

	// A file name can name two gems: a 1 on platform b-2 and a-1-b 2 are both
	// a-1-b-2.gem. shared owns a and holds a-1-b-2.gem as a-1-b, but team owns
	// a-1-b, so the group serves team's bytes. These archives are recorded
	// directly; stock gem build does not produce such a platform.
	craft := func(repo, name, version, platform, body string) string {
		t.Helper()
		raw := []byte(strings.Repeat(body+"\n", 64))
		object, err := s.Blobs.Put(ctx, admin.Tenant, bytes.NewReader(raw), "", int64(len(raw)))
		if err != nil {
			t.Fatal(err)
		}
		spec := rubygem.Spec{Name: name, Version: version, Platform: platform, Summary: "Owned " + name, Authors: []string{"Owned platform"},
			Licenses: []string{"MIT"}, Date: time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC), Dependencies: []rubygem.Dependency{},
			RubyGemsVersion: "3.4.20", SpecificationVersion: 4}
		encoded, err := json.Marshal(store.RubyGem{Spec: spec, Validated: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.DB.PublishRubyGem(ctx, admin, repo, store.Artifact{Path: spec.GemPath(), Digest: object.Digest, Size: object.Size,
			MediaType: store.RubyGemsMedia, Metadata: encoded}); err != nil {
			t.Fatal("record", repo, name, version, platform, err)
		}
		return object.Digest
	}
	craft(shared, "a", "1", "b-3", "shared a on b-3")
	craft(shared, "a-1-b", "2", "", "shared a-1-b")
	teamAmbiguous := craft(team, "a-1-b", "2", "", "team a-1-b")
	if w := call(reader, http.MethodGet, all+"/gems/a-1-b-2.gem"); w.Code != 200 || crypt.Digest(w.Body.Bytes()) != teamAmbiguous {
		t.Fatal("ambiguous file name served from a member that does not own its gem", w.Code)
	}

	// A group never widens access to a restricted member, and another tenant
	// sees nothing.
	if w := call(reader, http.MethodGet, guarded+"/info/hidden"); w.Code == 200 {
		t.Fatal("group widened access to a restricted member")
	}
	if got := listed(owner, guarded, "hidden"); got != "1.0.0@"+hiddenDigest {
		t.Fatal("administrator could not read the restricted member through the group", got)
	}
	otherToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "cratectl-gems-group-other", "operator", "admin", otherToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"gems/words-1.0.0.gem", "info/words", "versions"} {
		if w := call(otherToken, http.MethodGet, all+"/"+path); w.Code == 200 {
			t.Fatal("another tenant read the group", path)
		}
	}
}
