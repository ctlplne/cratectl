//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

// cranSource builds an inert source archive with a DESCRIPTION.
func cranSource(t *testing.T, name, version, imports, payload string) []byte {
	t.Helper()
	description := "Package: " + name + "\nVersion: " + version + "\nTitle: Owned CRAN Replication Fixture\nDescription: Inert material for replication.\n" +
		"Author: cratectl fixture\nMaintainer: cratectl fixture <fixture@example.invalid>\nLicense: MIT\nNeedsCompilation: no\n"
	if imports != "" {
		description += "Imports: " + imports + "\n"
	}
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	archive := tar.NewWriter(compressed)
	for _, file := range [][2]string{{"DESCRIPTION", description}, {"NAMESPACE", "# Inert source fixture.\n"}, {"inst/extdata/owned.txt", payload}} {
		if err := archive.WriteHeader(&tar.Header{Name: name + "/" + file[0], Mode: 0o644, Size: int64(len(file[1])), Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(file[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil || compressed.Close() != nil {
		t.Fatal("archive", err)
	}
	return buffer.Bytes()
}

// stockRHome finds a stock R installation: CRATECTL_CRAN_R_HOME, else the
// project's expanded pinned R framework, else R on PATH (Linux CI).
func stockRHome(t *testing.T) string {
	t.Helper()
	candidates := []string{os.Getenv("CRATECTL_CRAN_R_HOME")}
	if root, err := filepath.Abs("../.."); err == nil {
		matches, _ := filepath.Glob(filepath.Join(root, ".cache/cratectl-r-4.6.2.*/expanded/R-fw.pkg/Payload/R.framework/Versions/4.6/Resources"))
		candidates = append(candidates, matches...)
	}
	if r, err := exec.LookPath("R"); err == nil {
		if out, err := exec.Command(r, "RHOME").Output(); err == nil {
			candidates = append(candidates, strings.TrimSpace(string(out)))
		}
	}
	for _, home := range candidates {
		if info, err := os.Stat(filepath.Join(home, "bin/exec/R")); home != "" && err == nil && info.Mode().IsRegular() {
			return home
		}
	}
	t.Fatal("stock R is required; integration never silently skips")
	return ""
}

// cranReplicationClient lists the replica with stock R and downloads the
// application's recursive dependency graph without installing anything.
const cranReplicationClient = `
repo <- Sys.getenv("CRATECTL_CRAN_REPOSITORY")
token <- readLines(Sys.getenv("CRATECTL_CRAN_READER"), n = 1L)
hdr <- c(Authorization = paste("Bearer", token))
stopifnot(capabilities("libcurl"))
index <- utils::available.packages(repos = repo, type = "source", method = "libcurl", headers = hdr, fields = c("MD5sum", "Imports"))
app <- "CratectlReplica"
deps <- tools::package_dependencies(app, db = index, which = "Imports", recursive = TRUE)[[app]]
stopifnot(identical(deps, "Cratectl.ReplicaData"))
out <- utils::download.packages(c(app, deps), destdir = Sys.getenv("CRATECTL_CRAN_DOWNLOADS"), available = index, repos = repo,
                                type = "source", method = "libcurl", headers = hdr, quiet = TRUE)
stopifnot(nrow(out) == 2L)
cat("cratectl-downloaded\n")
`

// A source archive and its dependency uploaded with stock curl to a source
// tenant are replicated over HTTPS, the replica inspecting each archive and
// recomputing its metadata, and stock R lists and downloads the graph from
// the replica with exact bytes. The replica refuses uploads and an archive
// whose DESCRIPTION names another package, and a source denial of the
// dependency makes a fresh download fail.
func TestReplicationPullsCRANPackagesWithStockR(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	rHome := stockRHome(t)
	rBinary := filepath.Join(rHome, "bin/exec/R")
	p, done := newReplicationPairWith(t, "cran-replica", true)
	defer done()
	const repo = "rpkgs"
	p.repositories(repo, "cran")
	private := t.TempDir()
	header := func(token string) string {
		path := filepath.Join(private, token[:8]+".header")
		if err := os.WriteFile(path, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	upload := func(token, file string, data []byte) string {
		t.Helper()
		path := filepath.Join(private, file)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--cacert", p.caFile, "--output", "/dev/null", "--write-out", "%{http_code}",
			"--header", "@"+header(token), "--upload-file", path, p.base+"/cran/"+repo+"/src/contrib/"+file)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		return out.String()
	}
	archives := map[string][]byte{
		"Cratectl.ReplicaData_2.2-0.tar.gz": cranSource(t, "Cratectl.ReplicaData", "2.2-0", "", "Owned replicated data.\n"),
		"CratectlReplica_1.0.0.tar.gz":      cranSource(t, "CratectlReplica", "1.0.0", "Cratectl.ReplicaData (>= 2.2-0)", "Owned replicated application.\n"),
	}
	for file, data := range archives {
		if code := upload(p.sourceOwner, file, data); code != "201" {
			t.Fatal("source upload", file, code)
		}
	}
	if got := p.replicate(repo); got["copied"] != 2 {
		t.Fatal("first pass", got)
	}

	// Stock R lists and downloads the graph from the replica.
	reader := filepath.Join(private, "reader.token")
	driver := filepath.Join(private, "client.R")
	if err := os.WriteFile(reader, []byte(p.replicaReader+"\n"), 0600); err != nil || os.WriteFile(driver, []byte(cranReplicationClient), 0600) != nil {
		t.Fatal("client files", err)
	}
	downloads := 0
	download := func() (string, error) {
		downloads++
		dir := filepath.Join(private, "downloads-"+string(rune('a'+downloads)))
		home := filepath.Join(private, "home-"+string(rune('a'+downloads)))
		for _, d := range []string{dir, home} {
			if err := os.MkdirAll(d, 0700); err != nil {
				t.Fatal(err)
			}
		}
		var out bytes.Buffer
		cmd := exec.Command(rBinary, "--vanilla", "--slave", "--file="+driver)
		cmd.Dir, cmd.Stdout, cmd.Stderr = home, &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + home, "LC_ALL=C", "R_HOME=" + rHome, "R_SHARE_DIR=" + filepath.Join(rHome, "share"),
			"R_INCLUDE_DIR=" + filepath.Join(rHome, "include"), "R_DOC_DIR=" + filepath.Join(rHome, "doc"), "LD_LIBRARY_PATH=" + filepath.Join(rHome, "lib"),
			"DYLD_LIBRARY_PATH=" + filepath.Join(rHome, "lib"), "CURL_CA_BUNDLE=" + p.caFile, "SSL_CERT_FILE=" + p.caFile, "R_DEFAULT_PACKAGES=utils,tools",
			"R_LIBS_USER=" + filepath.Join(home, "library"), "CRATECTL_CRAN_REPOSITORY=" + p.base + "/cran/" + repo, "CRATECTL_CRAN_READER=" + reader, "CRATECTL_CRAN_DOWNLOADS=" + dir}
		err := cmd.Run()
		if err == nil {
			for file, data := range archives {
				got, readErr := os.ReadFile(filepath.Join(dir, file))
				if readErr != nil || !bytes.Equal(got, data) {
					t.Fatal("downloaded archive bytes", file, readErr)
				}
			}
		}
		return out.String(), err
	}
	if out, err := download(); err != nil || !strings.Contains(out, "cratectl-downloaded") {
		t.Fatal("stock R download from the replica", err, out)
	}
	if code := upload(p.replicaAdmin, "CratectlReplica_1.1.0.tar.gz", cranSource(t, "CratectlReplica", "1.1.0", "", "Rejected.\n")); code != "405" {
		t.Fatal("replica accepted an upload", code)
	}

	// The replica inspects archives itself.
	ctx := context.Background()
	other := cranSource(t, "CratectlOther", "1.0.0", "", "Mismatched.\n")
	object, err := p.s.Blobs.Put(ctx, p.replica.Tenant, bytes.NewReader(other), "", int64(len(other)))
	if err != nil {
		t.Fatal(err)
	}
	entry := store.ReplicationEntry{Path: "src/contrib/CratectlReplica_1.0.0.tar.gz", Digest: object.Digest, Size: object.Size, MediaType: store.CRANMedia, Metadata: []byte(`{}`)}
	if failure := p.s.replicationDerive(ctx, p.replica, store.Repository{Name: repo, Format: "cran"}, &entry, object); failure != "upstream_archive_invalid" {
		t.Fatal("an archive naming another package was accepted", failure)
	}

	// A source denial of the dependency withdraws it from the replica.
	for path, digest := range p.artifacts(repo) {
		if strings.Contains(path, "Cratectl.ReplicaData") {
			p.deny(repo, path, digest)
		}
	}
	if got := p.replicate(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, err := download(); err == nil {
		t.Fatal("downloaded a dependency withdrawn at the source", out)
	}
}
