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
)

// Package search: stock npm, twine and gem publish a package named
// acme-words to hosted npm, PyPI and RubyGems repositories, and a further npm
// version to a restricted repository. Stock curl then searches by package
// name across formats. A reader finds the npm, PyPI and RubyGems
// distributions but nothing in the restricted repository, and an
// administrator finds that too. A version, a format and PyPI's normalized
// name narrow the search, pages carry a cursor, and a malformed search is
// refused.
func TestPackageSearchAcrossFormatsWithStockClients(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	gemTool, err := exec.LookPath("gem")
	if err != nil {
		t.Fatal("stock gem is required; integration never silently skips", err)
	}
	ruby, err := exec.LookPath("ruby")
	if err != nil {
		t.Fatal("stock ruby is required; integration never silently skips", err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	twine := filepath.Join(root, ".cache/cratectl-clients-venv/bin/twine")
	if found, err := exec.LookPath("twine"); err == nil {
		twine = found
	}
	if _, err := os.Stat(twine); err != nil {
		t.Fatal("stock twine is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "package-search-other")
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "npm-libs", Format: "npm", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "npm-private", Format: "npm", Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "py-libs", Format: "pypi", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "gems", Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "search-reader")
	private := t.TempDir()
	runs := 0
	run := func(dir, program string, env []string, args ...string) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, dir, &out, &out
		if err := cmd.Run(); err != nil {
			t.Fatal(filepath.Base(program), args, err, out.String())
		}
	}
	write := func(path, body string) {
		t.Helper()
		if os.MkdirAll(filepath.Dir(path), 0700) != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path)
		}
	}
	// npm: two versions in one repository and one in the restricted one.
	for _, published := range []struct{ repo, version string }{{"npm-libs", "1.0.0"}, {"npm-libs", "1.1.0"}, {"npm-private", "2.0.0"}} {
		runs++
		dir, home := filepath.Join(private, "npm", strconv.Itoa(runs)), filepath.Join(private, "npm-home", strconv.Itoa(runs))
		registry := p.base + "/npm/" + published.repo + "/"
		write(filepath.Join(home, ".npmrc"), "registry="+registry+"\n"+strings.TrimPrefix(registry, "http:")+":_authToken="+p.sourceOwner+"\nupdate-notifier=false\n")
		write(filepath.Join(dir, "package.json"), `{"name":"acme-words","version":"`+published.version+`","main":"index.js","license":"MIT"}`)
		write(filepath.Join(dir, "index.js"), "module.exports = 'words';\n")
		run(dir, npm, []string{"PATH=" + filepath.Dir(npm) + ":/usr/bin:/bin", "HOME=" + home, "NO_PROXY=*", "no_proxy=*"}, "publish", "--userconfig", filepath.Join(home, ".npmrc"), "--cache", filepath.Join(home, "cache"))
	}
	// PyPI: a wheel whose project name normalizes to acme-words.
	name, raw := pythonWheel(t, "Acme_Words", "1.0.0", "", "words = 'words'\n")
	wheel := filepath.Join(private, name)
	if err := os.WriteFile(wheel, raw, 0600); err != nil {
		t.Fatal(err)
	}
	run(private, twine, []string{"PATH=" + filepath.Dir(twine) + ":/usr/bin:/bin", "HOME=" + private, "NO_PROXY=*", "no_proxy=*", "TWINE_NON_INTERACTIVE=1"},
		"upload", "--repository-url", p.base+"/pypi/py-libs/", "-u", "token", "-p", p.sourceOwner, wheel)
	// RubyGems.
	gemDir, gemHome := filepath.Join(private, "gem"), filepath.Join(private, "gem-home")
	write(filepath.Join(gemHome, ".gem", "credentials"), "---\n:rubygems_api_key: "+p.sourceOwner+"\n")
	if err := os.Chmod(filepath.Join(gemHome, ".gem", "credentials"), 0600); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(gemDir, "lib", "acme_words.rb"), "module AcmeWords\nend\n")
	write(filepath.Join(gemDir, "acme-words.gemspec"), `Gem::Specification.new do |s|
  s.name = "acme-words"; s.version = "1.0.0"; s.summary = "Searched words"; s.authors = ["cratectl"]
  s.files = ["lib/acme_words.rb"]; s.license = "MIT"
end
`)
	gemEnv := []string{"PATH=" + filepath.Dir(ruby) + ":" + filepath.Dir(gemTool) + ":/usr/bin:/bin", "HOME=" + gemHome, "LANG=C.UTF-8", "NO_PROXY=*", "no_proxy=*",
		"GEM_HOME=" + filepath.Join(gemHome, "gems"), "GEM_PATH=" + filepath.Join(gemHome, "gems")}
	run(gemDir, gemTool, gemEnv, "build", "acme-words.gemspec")
	run(gemDir, gemTool, gemEnv, "push", "acme-words-1.0.0.gem", "--host", p.base+"/rubygems/gems")

	calls := 0
	search := func(token string, query url.Values) (int, []string, string) {
		t.Helper()
		calls++
		header := filepath.Join(private, "h"+strconv.Itoa(calls))
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--header", "@"+header, "--output", "-", "--write-out", "\n%{http_code}", p.base+"/api/v1/search?"+query.Encode())
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		text := out.String()
		n := strings.LastIndexByte(text, '\n')
		code, _ := strconv.Atoi(text[n+1:])
		var page struct {
			Items []store.Artifact `json:"items"`
			Next  string           `json:"next"`
		}
		found := []string{}
		if code == 200 {
			if err := json.Unmarshal([]byte(text[:n]), &page); err != nil {
				t.Fatal("search response", err, text)
			}
			for _, a := range page.Items {
				found = append(found, a.Repository+"/"+a.Path)
			}
		}
		return code, found, page.Next
	}
	everything := []string{"gems/gems/acme-words-1.0.0.gem", "npm-libs/acme-words/-/acme-words-1.0.0.tgz", "npm-libs/acme-words/-/acme-words-1.1.0.tgz", "py-libs/" + name}
	if code, found, _ := search(reader, url.Values{"package": {"acme-words"}}); code != 200 || strings.Join(found, ",") != strings.Join(everything, ",") {
		t.Fatal("a reader's package search", code, found)
	}
	if code, found, _ := search(p.sourceOwner, url.Values{"package": {"acme-words"}}); code != 200 || len(found) != 5 || !strings.Contains(strings.Join(found, ","), "npm-private/acme-words/-/acme-words-2.0.0.tgz") {
		t.Fatal("an administrator's package search", code, found)
	}
	for query, want := range map[string]string{
		"package=acme-words&version=1.1.0":      "npm-libs/acme-words/-/acme-words-1.1.0.tgz",
		"package=acme-words&format=rubygems":    "gems/gems/acme-words-1.0.0.gem",
		"package=Acme.Words&format=pypi":        "py-libs/" + name,
		"package=acme-words&format=npm&limit=1": "npm-libs/acme-words/-/acme-words-1.0.0.tgz",
	} {
		values, _ := url.ParseQuery(query)
		if code, found, _ := search(reader, values); code != 200 || strings.Join(found, ",") != want {
			t.Fatal("narrowed package search", query, code, found)
		}
	}
	// Pages of one carry a cursor through every result.
	paged, cursor := []string{}, ""
	for page := 0; page < 6; page++ {
		values := url.Values{"package": {"acme-words"}, "limit": {"1"}}
		if cursor != "" {
			values.Set("cursor", cursor)
		}
		code, found, next := search(reader, values)
		if code != 200 {
			t.Fatal("page", page, code)
		}
		paged = append(paged, found...)
		if cursor = next; cursor == "" {
			break
		}
	}
	if strings.Join(paged, ",") != strings.Join(everything, ",") {
		t.Fatal("paged package search", paged)
	}
	for _, bad := range []string{"package=acme-words&q=words", "version=1.0.0", "package=acme-words&format=unknown", "package=a&package=b"} {
		values, _ := url.ParseQuery(bad)
		if code, _, _ := search(reader, values); code != 400 {
			t.Fatal("a malformed package search was accepted", bad, code)
		}
	}
	if code, found, _ := search(reader, url.Values{"package": {"no-such-package"}}); code != 200 || len(found) != 0 {
		t.Fatal("search for an absent package", code, found)
	}
}
