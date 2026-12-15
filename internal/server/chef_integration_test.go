//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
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
				"NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8", "CHEF_LICENSE=accept-silent"}, env...)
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
