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
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// berksClient finds stock Berkshelf: the project's gems, or berks on PATH.
func berksClient(t *testing.T) (string, []string) {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	gems := filepath.Join(root, ".cache/cratectl-berkshelf-gems")
	if _, err := os.Stat(filepath.Join(gems, "bin/berks")); err == nil {
		ruby, err := exec.LookPath("ruby")
		if err != nil {
			t.Fatal("ruby for the project's Berkshelf gems is required; integration never silently skips", err)
		}
		return filepath.Join(gems, "bin/berks"), []string{"GEM_HOME=" + gems, "GEM_PATH=" + gems, "PATH=" + filepath.Dir(ruby) + ":/usr/bin:/bin"}
	}
	berks, err := exec.LookPath("berks")
	if err != nil {
		t.Fatal("stock berks is required; integration never silently skips", err)
	}
	return berks, []string{"PATH=" + filepath.Dir(berks) + ":/usr/bin:/bin"}
}

// Stock curl publishes a cookbook and its dependency to a hosted Chef
// repository; stock Berkshelf resolves the dependency from universe and
// vendors both with exact files. Republication, mismatched cookbooks, reader
// uploads and anonymous reads are refused, and a denial of the dependency
// makes a fresh install fail.
func TestChefCookbookRepositoryWithStockBerkshelf(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	berks, env := berksClient(t)
	p, done := newReplicationPair(t, "chef-other")
	defer done()
	const repo = "supermarket"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.ChefFormat, Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "chef-reader")
	private := t.TempDir()
	market := p.base + "/chef/" + repo
	request := func(token, method, path string, body []byte) string {
		t.Helper()
		args := []string{"--silent", "--noproxy", "*", "--output", "/dev/null", "--write-out", "%{http_code}", "--request", method}
		if token != "" {
			header := filepath.Join(private, token[:8]+".header")
			if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--header", "@"+header)
		}
		if body != nil {
			file := filepath.Join(private, "upload.tar.gz")
			if err := os.WriteFile(file, body, 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--upload-file", file)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, market+"/"+path)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		return out.String()
	}
	base := puppetRelease(t, "base", map[string]string{"metadata.json": `{"name": "base", "version": "1.0.0", "dependencies": {}}`, "recipes/default.rb": "log 'base'\n"})
	app := puppetRelease(t, "app", map[string]string{
		"metadata.json":      `{"name": "app", "version": "1.2.0", "dependencies": {"base": ">= 1.0"}}`,
		"recipes/default.rb": "log 'app'\n",
		"files/motd.txt":     "Hello from a cratectl Chef repository\n",
	})
	for path, body := range map[string][]byte{"cookbooks/base/1.0.0/base-1.0.0.tar.gz": base, "cookbooks/app/1.2.0/app-1.2.0.tar.gz": app} {
		if code := request(p.sourceOwner, "PUT", path, body); code != "201" {
			t.Fatal("publish", path, code)
		}
	}
	if code := request(p.sourceOwner, "PUT", "cookbooks/base/1.0.0/base-1.0.0.tar.gz", base); code != "409" {
		t.Fatal("republish", code)
	}
	if code := request(p.sourceOwner, "PUT", "cookbooks/base/2.0.0/base-2.0.0.tar.gz", base); code != "400" {
		t.Fatal("mismatched cookbook accepted", code)
	}
	if code := request(reader, "PUT", "cookbooks/base/3.0.0/base-3.0.0.tar.gz", base); code != "403" {
		t.Fatal("reader publish", code)
	}
	if code := request("", "GET", "universe", nil); code != "401" {
		t.Fatal("anonymous universe", code)
	}
	runs := 0
	install := func(token string) (string, error) {
		runs++
		dir := filepath.Join(private, "consumer-"+strconv.Itoa(runs))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		source := strings.Replace(market, "http://", "http://token:#{ENV.fetch('CRATECTL_TOKEN')}@", 1)
		if err := os.WriteFile(filepath.Join(dir, "Berksfile"), []byte("source \""+source+"\"\ncookbook \"app\", \"1.2.0\"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		run := func(args ...string) error {
			cmd := exec.Command(berks, args...)
			cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
			cmd.Env = append([]string{"HOME=" + dir, "TMPDIR=" + private, "BERKSHELF_PATH=" + filepath.Join(dir, "berkshelf"), "CRATECTL_TOKEN=" + token,
				"NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8"}, env...)
			return cmd.Run()
		}
		if err := run("install"); err != nil {
			return out.String(), err
		}
		vendor := filepath.Join(dir, "vendor")
		if err := run("vendor", vendor); err != nil {
			return out.String(), err
		}
		if _, err := os.Stat(filepath.Join(vendor, "base", "recipes", "default.rb")); err != nil {
			return out.String(), err
		}
		got, err := os.ReadFile(filepath.Join(vendor, "app", "files", "motd.txt"))
		return string(got), err
	}
	if got, err := install(reader); err != nil || got != "Hello from a cratectl Chef repository\n" {
		t.Fatal("berks install", err, got)
	}
	p.deny(repo, "cookbooks/base/1.0.0/base-1.0.0.tar.gz", crypt.Digest(base))
	if out, err := install(reader); err == nil || !strings.Contains(out, "base") {
		t.Fatal("installed a cookbook whose dependency is denied, or failed for another reason", err, out)
	}
}

// The Chef template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: over HTTPS, the template's curl
// publishes a cookbook with a writer's header file, and stock Berkshelf,
// given the template's Berksfile with a reader's token in the environment
// variable it names, installs and vendors the cookbook, trusting the
// operator's CA from Ruby's standard environment. Without that CA the same
// install is refused before any request reaches the server. No Chef
// license is accepted: Berkshelf needs none.
func TestClientConfigurationChefTemplateWorksWithStockBerkshelf(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	berks, berksEnv := berksClient(t)
	p, done := newReplicationPairWith(t, "chef-template-other", true)
	defer done()
	p.s.PublicURL = p.base
	const repo = "chef-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.ChefFormat, Mode: "hosted", Access: "tenant"})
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
	berksfile, publish, ok := strings.Cut(template, "\n\n# Publish a cookbook")
	if !ok {
		t.Fatal("the Chef template lost its publication", template)
	}
	publish = "# Publish a cookbook" + publish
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
	private := t.TempDir()
	write := func(name string, body []byte) string {
		t.Helper()
		path := filepath.Join(private, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil || os.WriteFile(path, body, 0o600) != nil {
			t.Fatal("write", name, err)
		}
		return path
	}
	write("publish/app-1.2.0.tar.gz", puppetRelease(t, "app", map[string]string{
		"metadata.json":      `{"name": "app", "version": "1.2.0", "dependencies": {}}`,
		"recipes/default.rb": "log 'app'\n",
		"files/motd.txt":     "Hello from the Chef template\n",
	}))
	header := write("writer.header", []byte("Authorization: Bearer "+p.sourceOwner+"\n"))
	var out bytes.Buffer
	cmd := exec.Command("/bin/sh", "-eu", "-c", fill(publish, "NAME-VERSION", "app-1.2.0", "NAME/VERSION", "app/1.2.0", "/private/path/writer.header", header))
	cmd.Dir, cmd.Stdout, cmd.Stderr = filepath.Join(private, "publish"), &out, &out
	cmd.Env = []string{"PATH=" + filepath.Dir(curl) + ":/usr/bin:/bin", "HOME=" + private, "CURL_CA_BUNDLE=" + p.caFile}
	if err := cmd.Run(); err != nil {
		t.Fatal("publish with the template's curl", err, out.String())
	}
	berksfile = fill(berksfile, `cookbook "NAME", "VERSION"`, `cookbook "app", "1.2.0"`)
	run := func(label string, trusted bool) (string, string, error) {
		t.Helper()
		dir := filepath.Join(private, label)
		if err := os.MkdirAll(dir, 0o700); err != nil || os.WriteFile(filepath.Join(dir, "Berksfile"), []byte(berksfile+"\n"), 0o600) != nil {
			t.Fatal("Berksfile", err)
		}
		var out bytes.Buffer
		step := func(args ...string) error {
			cmd := exec.Command(berks, args...)
			cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
			cmd.Env = append([]string{"HOME=" + dir, "TMPDIR=" + private, "CRATECTL_TOKEN=" + reader, "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8"}, berksEnv...)
			if trusted {
				cmd.Env = append(cmd.Env, "SSL_CERT_FILE="+p.caFile)
			}
			return cmd.Run()
		}
		if err := step("install"); err != nil {
			return dir, out.String(), err
		}
		err := step("vendor", filepath.Join(dir, "vendor"))
		return dir, out.String(), err
	}
	var reached atomic.Int64
	count := func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/chef/") {
			reached.Add(1)
		}
		return false
	}
	p.intercept.Store(&count)
	_, _, err = run("untrusted", false)
	p.intercept.Store(nil)
	if err == nil || reached.Load() != 0 {
		t.Fatal("berks sent a request to a server it could not verify", err, reached.Load())
	}
	dir, log, err := run("trusted", true)
	if err != nil {
		t.Fatal("berks through the template", err, strings.ReplaceAll(log, reader, "READER_TOKEN"))
	}
	if got, err := os.ReadFile(filepath.Join(dir, "vendor", "app", "files", "motd.txt")); err != nil || string(got) != "Hello from the Chef template\n" {
		t.Fatal("the vendored cookbook", err, string(got))
	}
}
