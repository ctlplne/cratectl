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

	"ctlplne.dev/cratectl/internal/store"
)

// A reader credential issued through credential administration lets the
// pinned stock micromamba search and solve a hosted conda channel, and is
// refused at once when revoked: the next search fails without a cached
// answer standing in.
func TestCondaCredentialRevocationWithStockMicromamba(t *testing.T) {
	client := os.Getenv("CRATECTL_CONDA_MICROMAMBA")
	if client == "" {
		t.Fatal("CRATECTL_CONDA_MICROMAMBA must name the pinned stock micromamba; integration never silently skips")
	}
	p, done := newReplicationPair(t, "conda-revocation-unused")
	defer done()
	const repo = "conda-revocation"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "conda", Mode: "hosted", Access: "tenant"})
	path, data := condaModernFixture(t, "noarch", "cratectl-revoked", "1.0.0", "h0_0", 0, "revocation\n")
	if w := nugetHTTP(t, p.s, p.sourceOwner, "PUT", "/conda/"+repo+"/"+path, data, ""); w.Code != 201 {
		t.Fatal("publish", w.Code, w.Body.String())
	}
	reader, revoke := issuedReader(t, p.s, p.sourceOwner, "conda-revocable")
	channel := p.base + "/conda/" + repo
	searches := 0
	search := func() (string, error) {
		t.Helper()
		searches++
		// Each search has its own root and cache, so nothing cached answers.
		root := filepath.Join(t.TempDir(), strconv.Itoa(searches))
		env := []string{"PATH=/usr/bin:/bin", "HOME=" + root, "MAMBA_ROOT_PREFIX=" + root + "/root", "XDG_CONFIG_HOME=" + root + "/config", "XDG_CACHE_HOME=" + root + "/cache", "LC_ALL=C"}
		if err := os.MkdirAll(root, 0700); err != nil {
			t.Fatal(err)
		}
		micromamba := func(stdin string, args ...string) (string, error) {
			var out bytes.Buffer
			cmd := exec.Command(client, append([]string{"--no-rc"}, args...)...)
			cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.Stdin = env, root, &out, &out, strings.NewReader(stdin)
			err := cmd.Run()
			return out.String(), err
		}
		if out, err := micromamba(reader+"\n", "auth", "login", channel, "--username", "token", "--password-stdin"); err != nil {
			t.Fatal("micromamba auth login", err, out)
		}
		return micromamba("", "search", "--override-channels", "--channel", channel, "--platform", "linux-64", "--repodata-ttl", "0", "--json", "cratectl-revoked")
	}
	if out, err := search(); err != nil || !strings.Contains(out, `"version": "1.0.0"`) && !strings.Contains(out, `"version":"1.0.0"`) {
		t.Fatal("micromamba search with an issued reader", err, out)
	}
	revoke()
	if out, err := search(); err == nil && strings.Contains(out, "1.0.0") {
		t.Fatal("stock micromamba found a package with a revoked credential", out)
	}
}

// cranRevocationClient lists the repository with stock R using the reader
// credential in CRATECTL_CRAN_READER.
const cranRevocationClient = `
repo <- Sys.getenv("CRATECTL_CRAN_REPOSITORY")
token <- readLines(Sys.getenv("CRATECTL_CRAN_READER"), n = 1L)
index <- utils::available.packages(repos = repo, type = "source", method = "libcurl",
                                   headers = c(Authorization = paste("Bearer", token)))
stopifnot("CratectlRevoked" %in% rownames(index))
cat("cratectl-listed\n")
`

// A reader credential issued through credential administration lets stock R
// list a hosted CRAN repository, and is refused at once when revoked.
func TestCRANCredentialRevocationWithStockR(t *testing.T) {
	rHome := stockRHome(t)
	p, done := newReplicationPairWith(t, "cran-revocation-unused", true)
	defer done()
	const repo = "cran-revocation"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "cran", Mode: "hosted", Access: "tenant"})
	archive := cranSource(t, "CratectlRevoked", "1.0.0", "", "Revocation.\n")
	if w := nugetHTTP(t, p.s, p.sourceOwner, "PUT", "/cran/"+repo+"/src/contrib/CratectlRevoked_1.0.0.tar.gz", archive, ""); w.Code != 201 {
		t.Fatal("publish", w.Code, w.Body.String())
	}
	reader, revoke := issuedReader(t, p.s, p.sourceOwner, "cran-revocable")
	private := t.TempDir()
	token, driver := filepath.Join(private, "reader.token"), filepath.Join(private, "client.R")
	if err := os.WriteFile(token, []byte(reader+"\n"), 0600); err != nil || os.WriteFile(driver, []byte(cranRevocationClient), 0600) != nil {
		t.Fatal("client files", err)
	}
	runs := 0
	list := func() (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home-"+strconv.Itoa(runs))
		if err := os.MkdirAll(home, 0700); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(filepath.Join(rHome, "bin/exec/R"), "--vanilla", "--slave", "--file="+driver)
		cmd.Dir, cmd.Stdout, cmd.Stderr = home, &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + home, "LC_ALL=C", "R_HOME=" + rHome, "R_SHARE_DIR=" + filepath.Join(rHome, "share"),
			"R_INCLUDE_DIR=" + filepath.Join(rHome, "include"), "R_DOC_DIR=" + filepath.Join(rHome, "doc"), "LD_LIBRARY_PATH=" + filepath.Join(rHome, "lib"),
			"DYLD_LIBRARY_PATH=" + filepath.Join(rHome, "lib"), "CURL_CA_BUNDLE=" + p.caFile, "SSL_CERT_FILE=" + p.caFile, "R_DEFAULT_PACKAGES=utils,tools",
			"CRATECTL_CRAN_REPOSITORY=" + p.base + "/cran/" + repo, "CRATECTL_CRAN_READER=" + token}
		err := cmd.Run()
		return out.String(), err
	}
	if out, err := list(); err != nil || !strings.Contains(out, "cratectl-listed") {
		t.Fatal("stock R with an issued reader", err, out)
	}
	revoke()
	if out, err := list(); err == nil && strings.Contains(out, "cratectl-listed") {
		t.Fatal("stock R listed a repository with a revoked credential", out)
	}
}
