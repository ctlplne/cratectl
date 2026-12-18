//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"github.com/jackc/pgx/v5"
)

// Stock gem builds and pushes two versions of a library and of a gem that
// depends on it. Stock gem installs and runs the dependent gem, gem search
// finds it, and stock Bundler resolves, installs and runs it through the
// compact index. Reader publication, changed bytes, unsafe archives, denial,
// gem yank and restore, review and another tenant's equal name fail closed.
func TestRubyGemsWithStockGemAndBundlerAcrossPolicyLifecycleAndTenants(t *testing.T) {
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
	const repo, reviewRepo = "gems", "gems-review"
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "gems-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: reviewRepo, Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant", RequireReview: true})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.ServeHTTP(w, r)
	})}}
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
	tokens := map[string]string{"admin": owner, "reader": reader}
	env := func(user string, extra ...string) []string {
		home := filepath.Join(private, "home", user)
		return append([]string{"PATH=" + filepath.Dir(ruby) + ":" + filepath.Dir(gemTool) + ":" + filepath.Dir(bundle) + ":/usr/bin:/bin", "HOME=" + home,
			"TMPDIR=" + filepath.Join(private, "tmp"), "LANG=C.UTF-8", "NO_PROXY=*", "no_proxy=*", "GEM_HOME=" + filepath.Join(home, "gems"),
			"GEM_PATH=" + filepath.Join(home, "gems"), "BUNDLE_USER_HOME=" + filepath.Join(home, "bundle")}, extra...)
	}
	run := func(user, dir, tool string, extra []string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(tool, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env(user, extra...), dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	must := func(user, dir, tool string, extra []string, args ...string) string {
		t.Helper()
		out, err := run(user, dir, tool, extra, args...)
		if err != nil {
			t.Fatal(filepath.Base(tool), args, err, out)
		}
		return out
	}
	for _, user := range []string{"admin", "reader"} {
		home := filepath.Join(private, "home", user)
		for _, dir := range []string{filepath.Join(home, ".gem"), filepath.Join(private, "tmp")} {
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(home, ".gem", "credentials"), []byte("---\n:rubygems_api_key: "+tokens[user]+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("stock gem %s, %s, %s", strings.TrimSpace(must("admin", private, gemTool, nil, "--version")),
		strings.TrimSpace(must("admin", private, bundle, nil, "--version")), strings.TrimSpace(must("admin", private, ruby, nil, "--version")))

	build := func(name, version, suffix string) []byte {
		t.Helper()
		dir := filepath.Join(private, "source", name+"-"+version+"-"+crypt.Digest([]byte(suffix))[:8])
		files := map[string]string{}
		switch name {
		case "words":
			files["lib/words.rb"] = "module Words\n  def self.hello\n    \"Hello" + suffix + "\"\n  end\nend\n"
			files["words.gemspec"] = `Gem::Specification.new do |s|
  s.name = "words"; s.version = "` + version + `"; s.summary = "Owned words"; s.authors = ["Owned platform"]
  s.files = ["lib/words.rb"]; s.license = "MIT"; s.required_ruby_version = ">= 2.3"
  s.metadata = {"source_code_uri" => "https://git.example.test/owned/words"}
end
`
		case "greeter":
			files["lib/greeter.rb"] = "require \"words\"\nmodule Greeter\n  def self.greet(name)\n    \"#{Words.hello}, #{name}" + suffix + "\"\n  end\nend\n"
			files["greeter.gemspec"] = `Gem::Specification.new do |s|
  s.name = "greeter"; s.version = "` + version + `"; s.summary = "Owned greeter"; s.authors = ["Owned platform"]
  s.files = ["lib/greeter.rb"]; s.license = "MIT"; s.email = ["platform@example.test"]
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
		must("admin", dir, gemTool, nil, "build", name+".gemspec")
		raw, err := os.ReadFile(filepath.Join(dir, name+"-"+version+".gem"))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	push := func(user, name string, archive []byte) (string, error) {
		t.Helper()
		file := filepath.Join(private, "push-"+crypt.Digest(archive)[:16]+".gem")
		if err := os.WriteFile(file, archive, 0600); err != nil {
			t.Fatal(err)
		}
		return run(user, private, gemTool, nil, "push", file, "--host", host(name))
	}
	get := func(token, name, path string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := nugetHTTP(t, s, token, http.MethodGet, "/rubygems/"+name+"/"+path, nil, "")
		if w.Code != want {
			t.Fatalf("RubyGems %s %s: got %d, want %d: %.300s", name, path, w.Code, want, w.Body.String())
		}
		return w
	}
	info := func(token, name, gem string) string {
		t.Helper()
		w := nugetHTTP(t, s, token, http.MethodGet, "/rubygems/"+name+"/info/"+gem, nil, "")
		if w.Code == 404 {
			return ""
		}
		if w.Code != 200 {
			t.Fatalf("info %s %d %s", gem, w.Code, w.Body.String())
		}
		return w.Body.String()
	}

	// Publication with stock gem.
	words10, words11 := build("words", "1.0.0", ""), build("words", "1.1.0", "")
	greeter10, greeter11 := build("greeter", "1.0.0", "!"), build("greeter", "1.1.0", "!!")
	for _, archive := range [][]byte{words10, words11, greeter10, greeter11} {
		if out, err := push("admin", repo, archive); err != nil || !strings.Contains(out, "Successfully registered gem") {
			t.Fatal("gem push", err, out)
		}
	}
	if out, err := push("admin", repo, greeter11); err != nil {
		t.Fatal("identical bytes were not accepted again", err, out)
	}
	sha := crypt.Digest(greeter11)
	if got := info(reader, repo, "greeter"); !strings.HasPrefix(got, "---\n1.0.0 words:~> 1.0|checksum:"+crypt.Digest(greeter10)+"\n") ||
		!strings.Contains(got, "1.1.0 words:~> 1.0|checksum:"+sha+"\n") || strings.Contains(got, "rake") {
		t.Fatalf("compact info %q", got)
	}
	versions := get(reader, repo, "versions", 200)
	if body := versions.Body.String(); !strings.HasPrefix(body, "created_at: ") || !strings.Contains(body, "\n---\ngreeter 1.0.0,1.1.0 ") ||
		!strings.Contains(body, "\nwords 1.0.0,1.1.0 ") || !strings.HasPrefix(versions.Header().Get("ETag"), `"`) {
		t.Fatalf("versions %q", body)
	}
	if body := get(reader, repo, "names", 200).Body.String(); body != "---\ngreeter\nwords\n" {
		t.Fatalf("names %q", body)
	}
	if !bytes.Equal(get(reader, repo, "gems/greeter-1.1.0.gem", 200).Body.Bytes(), greeter11) {
		t.Fatal("archive download changed bytes")
	}
	get(reader, repo, "gems/greeter-9.9.9.gem", 404)

	// Stock gem: install, run, search.
	// Installs run remote-only from an empty directory: stock gem also
	// considers .gem files in its working directory.
	consumer := filepath.Join(private, "consumer")
	if err := os.MkdirAll(consumer, 0700); err != nil {
		t.Fatal(err)
	}
	installed := must("reader", consumer, gemTool, nil, "install", "greeter", "--remote", "--clear-sources", "--source", source(repo, reader), "--no-document")
	if !strings.Contains(installed, "greeter-1.1.0") || !strings.Contains(installed, "words-1.1.0") || strings.Contains(installed, "rake") {
		t.Fatal("gem install", installed)
	}
	if out := must("reader", private, ruby, nil, "-e", `require "greeter"; puts Greeter.greet("registry")`); strings.TrimSpace(out) != "Hello, registry!!" {
		t.Fatal("installed gem output", out)
	}
	// A reader credential revoked through credential administration stops
	// stock gem's next remote install at once; each attempt has its own gem
	// home, so nothing is served from a local cache.
	revocable, revoke := issuedReader(t, s, owner, "gem-revoked")
	installAs := func(user string) (string, error) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(private, "home", user, ".gem"), 0700); err != nil {
			t.Fatal(err)
		}
		return run(user, consumer, gemTool, nil, "install", "greeter", "--remote", "--clear-sources", "--source", source(repo, revocable), "--no-document")
	}
	if out, err := installAs("revoked-before"); err != nil {
		t.Fatal("gem install with an issued reader credential", err, out)
	}
	revoke()
	if out, err := installAs("revoked-after"); err == nil {
		t.Fatal("stock gem installed with a revoked credential", out)
	}
	if out := must("reader", consumer, gemTool, nil, "search", "-r", "greet", "--clear-sources", "--source", source(repo, reader)); !strings.Contains(out, "greeter (1.1.0)") ||
		strings.Contains(out, "words") {
		t.Fatal("gem search", out)
	}

	// Stock Bundler through the compact index.
	app := filepath.Join(private, "app")
	if err := os.MkdirAll(app, 0700); err != nil || os.WriteFile(filepath.Join(app, "Gemfile"), []byte("source \""+host(repo)+"/\"\ngem \"greeter\", \"~> 1.0\"\n"), 0600) != nil {
		t.Fatal("Gemfile", err)
	}
	bundleEnv := []string{"BUNDLE_PATH=" + filepath.Join(app, "vendor"), "BUNDLE_GEMFILE=" + filepath.Join(app, "Gemfile")}
	must("reader", app, bundle, bundleEnv, "config", host(repo)+"/", "reader:"+reader)
	if out := must("reader", app, bundle, bundleEnv, "install"); !strings.Contains(out, "greeter 1.1.0") {
		t.Fatal("bundle install", out)
	}
	lock, err := os.ReadFile(filepath.Join(app, "Gemfile.lock"))
	if err != nil || !bytes.Contains(lock, []byte("remote: "+host(repo)+"/")) || !bytes.Contains(lock, []byte("greeter (1.1.0)")) ||
		!bytes.Contains(lock, []byte("words (1.1.0)")) || bytes.Contains(lock, []byte(reader)) {
		t.Fatal("Gemfile.lock", err, string(lock))
	}
	if out := must("reader", app, bundle, bundleEnv, "exec", "ruby", "-e", `require "greeter"; puts Greeter.greet("bundle")`); strings.TrimSpace(out) != "Hello, bundle!!" {
		t.Fatal("bundle exec output", out)
	}

	// Publication failures.
	if out, err := push("reader", repo, build("greeter", "1.2.0", "?")); err == nil {
		t.Fatal("reader publication accepted", out)
	}
	if out, err := push("admin", repo, build("greeter", "1.1.0", "?!")); err == nil {
		t.Fatal("changed bytes accepted for a published version", out)
	}
	if !bytes.Equal(get(reader, repo, "gems/greeter-1.1.0.gem", 200).Body.Bytes(), greeter11) {
		t.Fatal("published bytes changed")
	}
	unsafe := func(version, dataMember, metadataEdit string) []byte {
		t.Helper()
		var outer bytes.Buffer
		writer := tar.NewWriter(&outer)
		reader := tar.NewReader(bytes.NewReader(words10))
		for {
			header, err := reader.Next()
			if err != nil {
				break
			}
			body := new(bytes.Buffer)
			_, _ = body.ReadFrom(reader)
			switch header.Name {
			case "checksums.yaml.gz":
				continue
			case "metadata.gz":
				z, _ := gzip.NewReader(bytes.NewReader(body.Bytes()))
				plain := new(bytes.Buffer)
				_, _ = plain.ReadFrom(z)
				edited := strings.Replace(plain.String(), "  version: 1.0.0", "  version: "+version, 1)
				if metadataEdit != "" {
					edited = strings.Replace(edited, "name: words", metadataEdit, 1)
				}
				body.Reset()
				zw := gzip.NewWriter(body)
				_, _ = zw.Write([]byte(edited))
				_ = zw.Close()
			case "data.tar.gz":
				if dataMember != "" {
					body.Reset()
					zw := gzip.NewWriter(body)
					inner := tar.NewWriter(zw)
					_ = inner.WriteHeader(&tar.Header{Name: dataMember, Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0o777})
					_ = inner.Close()
					_ = zw.Close()
				}
			}
			header.Size = int64(body.Len())
			_ = writer.WriteHeader(header)
			_, _ = writer.Write(body.Bytes())
		}
		_ = writer.Close()
		return outer.Bytes()
	}
	for label, archive := range map[string][]byte{
		// Each unsafe archive names an unpublished version, so only its own
		// defect can refuse it.
		"linked data":         unsafe("9.1.0", "lib/passwd", ""),
		"object tag":          unsafe("9.2.0", "", "name: words\nextra: !ruby/object:OpenStruct\n  table: {}"),
		"unsafe name":         unsafe("9.3.0", "", "name: ../words"),
		"unchecked unchanged": unsafe("1.0.0", "", ""),
	} {
		w := nugetHTTP(t, s, owner, http.MethodPost, "/rubygems/"+repo+"/api/v1/gems", archive, "application/octet-stream")
		if label == "unchecked unchanged" {
			// Same specification as the published 1.0.0 without checksums:
			// different bytes for a published version conflict.
			if w.Code != 409 {
				t.Fatal("changed archive for a published version", w.Code, w.Body.String())
			}
			continue
		}
		if w.Code != 422 {
			t.Fatal(label, "accepted", w.Code, w.Body.String())
		}
	}

	// Policy: denial, yank and restore, review.
	path := "gems/greeter-1.1.0.gem"
	decide := func(name, path, digest, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, name, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide(repo, path, sha, "denied")
	if got := info(reader, repo, "greeter"); strings.Contains(got, "1.1.0") || !strings.Contains(got, "1.0.0") {
		t.Fatal("denied version listed", got)
	}
	if body := get(reader, repo, "versions", 200).Body.String(); !strings.Contains(body, "\ngreeter 1.0.0 ") {
		t.Fatal("denied version in versions", body)
	}
	get(reader, repo, path, 403)
	get(reader, repo, "quick/Marshal.4.8/greeter-1.1.0.gemspec.rz", 403)
	fresh := []string{"GEM_HOME=" + filepath.Join(private, "denied"), "GEM_PATH=" + filepath.Join(private, "denied")}
	if out := must("reader", consumer, gemTool, fresh, "install", "greeter", "--remote", "--clear-sources", "--source", source(repo, reader), "--no-document"); !strings.Contains(out, "greeter-1.0.0") ||
		strings.Contains(out, "greeter-1.1.0") {
		t.Fatal("install while the newest version is denied", out)
	}
	decide(repo, path, sha, "allowed")
	// Stock gem yank prints the response body and exits 0 on refusal.
	if out, _ := run("reader", private, gemTool, nil, "yank", "greeter", "-v", "1.1.0", "--host", host(repo)); strings.Contains(out, "Successfully") || !strings.Contains(out, `"forbidden"`) {
		t.Fatal("reader yank accepted", out)
	}
	if out := must("admin", private, gemTool, nil, "yank", "greeter", "-v", "1.1.0", "--host", host(repo)); !strings.Contains(out, "Successfully deleted gem") {
		t.Fatal("gem yank", out)
	}
	if got := info(reader, repo, "greeter"); strings.Contains(got, "1.1.0") {
		t.Fatal("yanked version listed", got)
	}
	get(reader, repo, path, 404)
	if out, err := push("admin", repo, greeter11); err == nil {
		t.Fatal("yanked version republished", out)
	}
	state, err := s.DB.ArtifactState(ctx, admin, repo, path)
	if err != nil || !state.Deleted {
		t.Fatal("yank state", err, state)
	}
	api := lifecycleHTTP(t, s, owner)
	if w := api("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: path, Digest: sha, Action: "restore",
		ExpectedRevision: state.Revision, Reason: "Owned RubyGems lifecycle proof"}, "rubygems-restore"); w.Code != 200 {
		t.Fatalf("restore: %d %.250s", w.Code, w.Body.String())
	}
	if !bytes.Equal(get(reader, repo, path, 200).Body.Bytes(), greeter11) || !strings.Contains(info(reader, repo, "greeter"), "1.1.0 ") {
		t.Fatal("restored version")
	}
	if out, err := push("admin", reviewRepo, words10); err != nil {
		t.Fatal("push under review", err, out)
	}
	if got := info(reader, reviewRepo, "words"); got != "" {
		t.Fatal("unreviewed gem listed", got)
	}
	get(reader, reviewRepo, "gems/words-1.0.0.gem", 403)
	decide(reviewRepo, "gems/words-1.0.0.gem", crypt.Digest(words10), "allowed")
	if got := info(reader, reviewRepo, "words"); !strings.Contains(got, "1.0.0 |checksum:"+crypt.Digest(words10)+",ruby:>= 2.3\n") {
		t.Fatal("approved gem", got)
	}

	// Retention keeps each gem's newest version (ADR 0155): stock gem cannot
	// install a retired version until it is restored.
	const retainedRepo = "gems-retained"
	mavenRepositories(t, s, admin, store.Repository{Name: retainedRepo, Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant"})
	for _, version := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		if out, err := push("admin", retainedRepo, build("words", version, " "+version)); err != nil || !strings.Contains(out, "Successfully registered gem") {
			t.Fatal("gem push", version, err, out)
		}
	}
	items, progress := retainNewest(t, s, database.OwnerDSN, owner, admin, retainedRepo, 1)
	if progress["retired"] != int64(2) || items["gems/words-2.0.0.gem"].Status != "newest" {
		t.Fatal("gem retention", progress, items)
	}
	retainedInstalls := 0
	installVersion := func(version string) (string, error) {
		t.Helper()
		retainedInstalls++
		user := "retained-" + strconv.Itoa(retainedInstalls)
		if err := os.MkdirAll(filepath.Join(private, "home", user, ".gem"), 0700); err != nil {
			t.Fatal(err)
		}
		return run(user, consumer, gemTool, nil, "install", "words", "-v", version, "--remote", "--clear-sources", "--source", source(retainedRepo, reader), "--no-document")
	}
	if out, err := installVersion("2.0.0"); err != nil {
		t.Fatal("the newest gem after retention", err, out)
	}
	if out, err := installVersion("1.1.0"); err == nil {
		t.Fatal("stock gem installed a retired version", out)
	}
	restoreRetired(t, s, owner, retainedRepo, items["gems/words-1.1.0.gem"])
	if out, err := installVersion("1.1.0"); err != nil {
		t.Fatal("a restored gem", err, out)
	}

	// Another tenant's equal name is its own gem.
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "gems-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	otherIdentity, err := s.DB.Authenticate(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, otherIdentity, store.Repository{Name: repo, Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant"})
	if got := info(other, repo, "greeter"); got != "" {
		t.Fatal("another tenant saw this tenant's gems", got)
	}
	get(other, repo, path, 404)
}
