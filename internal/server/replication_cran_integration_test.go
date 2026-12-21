//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

// stockRSeries reports the stock R's major.minor series, which names its
// binary channels' contrib directories.
func stockRSeries(t *testing.T, rHome string) string {
	t.Helper()
	cmd := exec.Command(filepath.Join(rHome, "bin/exec/R"), "--vanilla", "--slave", "-e", `cat(R.version$major, strsplit(R.version$minor, ".", fixed = TRUE)[[1L]][1L], sep = ".")`)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "LC_ALL=C", "R_HOME=" + rHome, "R_SHARE_DIR=" + filepath.Join(rHome, "share"),
		"R_INCLUDE_DIR=" + filepath.Join(rHome, "include"), "R_DOC_DIR=" + filepath.Join(rHome, "doc"), "LD_LIBRARY_PATH=" + filepath.Join(rHome, "lib"),
		"DYLD_LIBRARY_PATH=" + filepath.Join(rHome, "lib"), "R_DEFAULT_PACKAGES=utils"}
	out, err := cmd.Output()
	if err != nil || !regexp.MustCompile(`^[1-9][0-9]?\.(0|[1-9][0-9]?)$`).Match(out) {
		t.Fatal("stock R series", err, string(out))
	}
	return string(out)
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
for (kind in c("mac.binary.sonoma-arm64", "win.binary")) {
  binaries <- utils::available.packages(repos = repo, type = kind, method = "libcurl", headers = hdr)
  stopifnot(app %in% rownames(binaries))
  destination <- file.path(Sys.getenv("CRATECTL_CRAN_DOWNLOADS"), kind)
  dir.create(destination)
  got <- utils::download.packages(app, destdir = destination, available = binaries, repos = repo, type = kind, method = "libcurl", headers = hdr, quiet = TRUE)
  stopifnot(nrow(got) == 1L)
}
cat("cratectl-downloaded\n")
`

// Run only the test-owned R driver, with a fresh package cache and the
// loopback fixture's trust root. The driver never installs the archives.
func runCRANDownload(t *testing.T, rHome, home, dir, driver, caFile, repository, reader string, extra ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, filepath.Join(rHome, "bin/exec/R"), "--vanilla", "--slave", "--file="+driver)
	cmd.Dir, cmd.Stdout, cmd.Stderr = home, &out, &out
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + home, "LC_ALL=C", "R_HOME=" + rHome, "R_SHARE_DIR=" + filepath.Join(rHome, "share"),
		"R_INCLUDE_DIR=" + filepath.Join(rHome, "include"), "R_DOC_DIR=" + filepath.Join(rHome, "doc"), "LD_LIBRARY_PATH=" + filepath.Join(rHome, "lib"),
		"DYLD_LIBRARY_PATH=" + filepath.Join(rHome, "lib"), "CURL_CA_BUNDLE=" + caFile, "SSL_CERT_FILE=" + caFile, "R_DEFAULT_PACKAGES=utils,tools",
		"R_LIBS_USER=" + filepath.Join(home, "library"), "CRATECTL_CRAN_REPOSITORY=" + repository, "CRATECTL_CRAN_READER=" + reader, "CRATECTL_CRAN_DOWNLOADS=" + dir}
	cmd.Env = append(cmd.Env, extra...)
	err := cmd.Run()
	return out.String(), err
}

// A source archive and its dependency uploaded with stock curl to a source
// tenant are replicated over HTTPS, the replica inspecting each archive and
// recomputing its metadata, and stock R lists and downloads the graph from
// the replica with exact bytes. The replica refuses uploads and an archive
// whose DESCRIPTION names another package, and a source denial of the
// dependency makes a fresh download fail.
func TestReplicationPullsCRANPackagesWithStockR(t *testing.T) { replicationCRANJourney(t, false) }

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsCRANPackagesWithStockR(t *testing.T) {
	replicationCRANJourney(t, true)
}

func replicationCRANJourney(t *testing.T, installations bool) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	rHome := stockRHome(t)
	p, done := newReplicationPairOn(t, "cran-replica", true, installations)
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
	// target is a path in the repository: src/contrib/FILE or a binary
	// channel's bin/.../FILE. The replica's administrator addresses the
	// replica's installation.
	upload := func(token, target string, data []byte) string {
		t.Helper()
		path := filepath.Join(private, filepath.Base(target))
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		base := p.base
		if token == p.replicaAdmin {
			base = p.rbase
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--cacert", p.caFile, "--output", "/dev/null", "--write-out", "%{http_code}",
			"--header", "@"+header(token), "--upload-file", path, base+"/cran/"+repo+"/"+target)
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
		if code := upload(p.sourceOwner, "src/contrib/"+file, data); code != "201" {
			t.Fatal("source upload", file, code)
		}
	}
	// Binary channels for the R series the stock client runs: a macOS
	// (sonoma-arm64) and a Windows build of the application.
	series := stockRSeries(t, rHome)
	binaries := map[string][]byte{
		"bin/macosx/sonoma-arm64/contrib/" + series + "/CratectlReplica_1.0.0.tgz": cranBinaryPackageFixture(t, "CratectlReplica", "1.0.0",
			"R "+series+".0; aarch64-apple-darwin23; 2026-11-19; unix", "Owned macOS binary.\n", false),
		"bin/windows/contrib/" + series + "/CratectlReplica_1.0.0.zip": cranBinaryPackageFixture(t, "CratectlReplica", "1.0.0",
			"R "+series+".0; ; 2026-11-19; windows", "Owned Windows binary.\n", true),
	}
	for target, data := range binaries {
		if code := upload(p.sourceOwner, target, data); code != "201" {
			t.Fatal("source binary upload", target, code)
		}
	}
	if got := p.replicate(repo); got["copied"] != 4 {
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
		out, err := runCRANDownload(t, rHome, home, dir, driver, p.caFile, p.rbase+"/cran/"+repo, reader)
		if err == nil {
			for file, data := range archives {
				got, readErr := os.ReadFile(filepath.Join(dir, file))
				if readErr != nil || !bytes.Equal(got, data) {
					t.Fatal("downloaded archive bytes", file, readErr)
				}
			}
			for target, data := range binaries {
				kind := "mac.binary.sonoma-arm64"
				if strings.HasPrefix(target, "bin/windows/") {
					kind = "win.binary"
				}
				got, readErr := os.ReadFile(filepath.Join(dir, kind, filepath.Base(target)))
				if readErr != nil || !bytes.Equal(got, data) {
					t.Fatal("downloaded binary bytes", target, readErr)
				}
			}
		}
		return out, err
	}
	if out, err := download(); err != nil || !strings.Contains(out, "cratectl-downloaded") {
		t.Fatal("stock R download from the replica", err, out)
	}
	if code := upload(p.replicaAdmin, "src/contrib/CratectlReplica_1.1.0.tar.gz", cranSource(t, "CratectlReplica", "1.1.0", "", "Rejected.\n")); code != "405" {
		t.Fatal("replica accepted an upload", code)
	}

	// The replica inspects archives itself.
	ctx := context.Background()
	other := cranSource(t, "CratectlOther", "1.0.0", "", "Mismatched.\n")
	object, err := p.rs.Blobs.Put(ctx, p.replica.Tenant, bytes.NewReader(other), "", int64(len(other)))
	if err != nil {
		t.Fatal(err)
	}
	entry := store.ReplicationEntry{Path: "src/contrib/CratectlReplica_1.0.0.tar.gz", Digest: object.Digest, Size: object.Size, MediaType: store.CRANMedia, Metadata: []byte(`{}`)}
	if failure := p.rs.replicationDerive(ctx, p.replica, store.Repository{Name: repo, Format: "cran"}, &entry, object); failure != "upstream_archive_invalid" {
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

// The CRAN template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: over HTTPS, stock R runs the
// template's lines with a reader's token file, trusting the operator's CA
// through the CURL_CA_BUNDLE the template sets, and downloads a published
// source package with exactly its bytes. Without the template's CA line
// the same download is refused before any request reaches the server, and
// nothing is downloaded.
func TestClientConfigurationCRANTemplateWorksWithStockR(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	rHome := stockRHome(t)
	p, done := newReplicationPairWith(t, "cran-template-other", true)
	defer done()
	p.s.PublicURL = p.base
	const repo = "cran-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "cran", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "template-reader")
	private := t.TempDir()
	archive := cranSource(t, "CratectlTemplate", "1.0.0", "", "Owned template package.\n")
	upload := filepath.Join(private, "CratectlTemplate_1.0.0.tar.gz")
	header := filepath.Join(private, "writer.header")
	if os.WriteFile(upload, archive, 0o600) != nil || os.WriteFile(header, []byte("Authorization: Bearer "+p.sourceOwner+"\n"), 0o600) != nil {
		t.Fatal("upload fixture")
	}
	var code bytes.Buffer
	publish := exec.Command(curl, "--silent", "--noproxy", "*", "--cacert", p.caFile, "--output", "/dev/null", "--write-out", "%{http_code}",
		"--header", "@"+header, "--upload-file", upload, p.base+"/cran/"+repo+"/src/contrib/CratectlTemplate_1.0.0.tar.gz")
	publish.Env, publish.Stdout = []string{"PATH=/usr/bin:/bin"}, &code
	if err := publish.Run(); err != nil || code.String() != "201" {
		t.Fatal("publish the source package", err, code.String())
	}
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
	const caLine = "Sys.setenv(CURL_CA_BUNDLE = \"/private/path/ca.crt\")\n"
	tokenFile := filepath.Join(private, "reader.token")
	if !strings.Contains(template, caLine) || os.WriteFile(tokenFile, []byte(reader+"\n"), 0o600) != nil {
		t.Fatal("the CRAN template changed shape", template)
	}
	fill := func(text string) string {
		t.Helper()
		for _, pair := range [][2]string{{"/private/path/ca.crt", p.caFile}, {"/private/path/reader.token", tokenFile}, {`"PACKAGE"`, `"CratectlTemplate"`}} {
			if !strings.Contains(text, pair[0]) {
				t.Fatal("the template has no placeholder", pair[0], text)
			}
			text = strings.ReplaceAll(text, pair[0], pair[1])
		}
		return text
	}
	script := fill(template)
	untrusted := strings.Replace(template, caLine, "", 1)
	untrusted = strings.ReplaceAll(strings.ReplaceAll(untrusted, "/private/path/reader.token", tokenFile), `"PACKAGE"`, `"CratectlTemplate"`)
	run := func(label, script string) (string, string, error) {
		t.Helper()
		dir := filepath.Join(private, label)
		if err := os.MkdirAll(filepath.Join(dir, "library"), 0o700); err != nil || os.WriteFile(filepath.Join(dir, "template.R"), []byte(script), 0o600) != nil {
			t.Fatal("R script", err)
		}
		var out bytes.Buffer
		cmd := exec.Command(filepath.Join(rHome, "bin/exec/R"), "--vanilla", "--slave", "--file=template.R")
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "TMPDIR=" + dir, "LC_ALL=C", "R_HOME=" + rHome, "R_SHARE_DIR=" + filepath.Join(rHome, "share"),
			"R_INCLUDE_DIR=" + filepath.Join(rHome, "include"), "R_DOC_DIR=" + filepath.Join(rHome, "doc"), "LD_LIBRARY_PATH=" + filepath.Join(rHome, "lib"),
			"DYLD_LIBRARY_PATH=" + filepath.Join(rHome, "lib"), "R_DEFAULT_PACKAGES=utils,tools", "R_LIBS_USER=" + filepath.Join(dir, "library")}
		err := cmd.Run()
		return dir, out.String(), err
	}
	var reached atomic.Int64
	count := func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/cran/") {
			reached.Add(1)
		}
		return false
	}
	p.intercept.Store(&count)
	// R reports an unreadable index as a warning, not an error.
	refused, out, _ := run("untrusted", untrusted)
	p.intercept.Store(nil)
	if _, err := os.Stat(filepath.Join(refused, "CratectlTemplate_1.0.0.tar.gz")); err == nil || reached.Load() != 0 || !strings.Contains(out, "unable to access index") {
		t.Fatal("R sent a request to a server it could not verify", reached.Load(), out)
	}
	dir, out, err := run("trusted", script)
	if err != nil {
		t.Fatal("R through the template", err, out)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "CratectlTemplate_1.0.0.tar.gz")); err != nil || !bytes.Equal(got, archive) {
		t.Fatal("the downloaded package", err, out)
	}
}
