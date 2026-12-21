//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/klauspost/compress/zstd"
)

// Retention keeps each npm package's newest version and, under a policy
// that protects tagged versions, every version a dist-tag names (ADR 0155):
// stock npm can no longer install the one untagged older version, still
// resolves latest and the other tags, and installs the version again once
// it is restored.
func TestRetentionWithStockNPMKeepsDistTaggedVersions(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock node is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "npm-retention-unused")
	defer done()
	const repo = "npm-retained"
	const name = "retained-words"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "npm", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "npm-retention-consumer")
	registry := p.base + "/npm/" + repo + "/"
	private := t.TempDir()
	runs := 0
	run := func(token, dir string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		if err := os.MkdirAll(home, 0700); err != nil {
			t.Fatal(err)
		}
		rc := filepath.Join(home, ".npmrc")
		if err := os.WriteFile(rc, []byte("registry="+registry+"\n"+strings.TrimPrefix(registry, "http:")+":_authToken="+token+"\nfund=false\naudit=false\nupdate-notifier=false\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(npm, append(args, "--userconfig", rc, "--cache", filepath.Join(home, "cache"))...)
		cmd.Env = []string{"PATH=" + filepath.Dir(npm) + ":" + filepath.Dir(node) + ":/usr/bin:/bin", "HOME=" + home, "NO_PROXY=*", "no_proxy=*", "NPM_CONFIG_UPDATE_NOTIFIER=false"}
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	version, _ := run(reader, private, "--version")
	t.Logf("stock npm %s", strings.TrimSpace(version))
	for _, release := range [][2]string{{"1.0.0", ""}, {"1.1.0", ""}, {"2.0.0", ""}, {"3.0.0-beta.1", "next"}} {
		dir := filepath.Join(private, "src", release[0])
		manifest, _ := json.Marshal(map[string]any{"name": name, "version": release[0], "main": "index.js", "license": "MIT", "description": "cratectl retention fixture"})
		if err := os.MkdirAll(dir, 0700); err != nil || os.WriteFile(filepath.Join(dir, "package.json"), manifest, 0600) != nil ||
			os.WriteFile(filepath.Join(dir, "index.js"), []byte("module.exports = '"+release[0]+"';\n"), 0600) != nil {
			t.Fatal("package source", release[0], err)
		}
		args := []string{"publish"}
		if release[1] != "" {
			args = append(args, "--tag", release[1])
		}
		if out, err := run(p.sourceOwner, dir, args...); err != nil {
			t.Fatal("npm publish", release[0], err, out)
		}
	}
	if out, err := run(p.sourceOwner, private, "dist-tag", "add", name+"@1.0.0", "lts"); err != nil {
		t.Fatal("npm dist-tag add", err, out)
	}

	path := func(version string) string { return store.NPMPath(name, version) }
	items, progress := retainWith(t, p.s, p.ownerDSN, p.sourceOwner, p.source, repo,
		store.RetentionSettings{MinAgeSeconds: 60, KeepLast: 1, ProtectTagged: true, Enabled: true, Reason: "Keep the newest and every tagged version"})
	// Tag protection is reported before rank: the prerelease is both the
	// newest and tagged next.
	for version, status := range map[string]string{"3.0.0-beta.1": "tagged", "2.0.0": "tagged", "1.1.0": "eligible", "1.0.0": "tagged"} {
		if items[path(version)].Status != status {
			t.Fatal("npm retention plan", version, items)
		}
	}
	if !slices.Equal(items[path("3.0.0-beta.1")].Tags, []string{"next"}) || !slices.Equal(items[path("2.0.0")].Tags, []string{"latest"}) || !slices.Equal(items[path("1.0.0")].Tags, []string{"lts"}) {
		t.Fatal("dist-tags in the plan", items)
	}
	if progress["retired"] != int64(1) {
		t.Fatal("npm retention", progress)
	}

	var listed []string
	if out, err := run(reader, private, "view", name, "versions", "--json"); err != nil || json.Unmarshal([]byte(out), &listed) != nil ||
		!slices.Equal(listed, []string{"1.0.0", "2.0.0", "3.0.0-beta.1"}) {
		t.Fatal("npm view after retention", err, out)
	}
	installs := 0
	install := func(spec string) (string, error) {
		t.Helper()
		installs++
		app := filepath.Join(private, "app", strconv.Itoa(installs))
		if err := os.MkdirAll(app, 0700); err != nil || os.WriteFile(filepath.Join(app, "package.json"), []byte(`{"name":"app","version":"1.0.0","private":true}`), 0600) != nil {
			t.Fatal("app", err)
		}
		if out, err := run(reader, app, "install", name+"@"+spec); err != nil {
			return out, err
		}
		cmd := exec.Command(node, "-e", "process.stdout.write(require('"+name+"'))")
		cmd.Dir = app
		said, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatal("installed package", err, string(said))
		}
		return string(said), nil
	}
	for spec, want := range map[string]string{"latest": "2.0.0", "lts": "1.0.0", "next": "3.0.0-beta.1"} {
		if got, err := install(spec); err != nil || got != want {
			t.Fatal("npm install", spec, err, got)
		}
	}
	if out, err := install("1.1.0"); err == nil || !strings.Contains(out, "ETARGET") {
		t.Fatal("stock npm installed a retired version", out)
	}
	restoreRetired(t, p.s, p.sourceOwner, repo, items[path("1.1.0")])
	if got, err := install("1.1.0"); err != nil || got != "1.1.0" {
		t.Fatal("npm install after restore", err, got)
	}
}

// Retention retires every distribution of an older Python version together
// (ADR 0155): stock pip no longer finds either wheel of a retired version,
// still resolves the newest, and finds the version again once its
// distributions are restored.
func TestRetentionWithStockPipRetiresWholeVersions(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	venv := filepath.Join(root, ".cache/cratectl-clients-venv/bin")
	tool := func(name string) string {
		if found, err := exec.LookPath(name); err == nil {
			return found
		}
		local := filepath.Join(venv, name)
		if _, err := os.Stat(local); err != nil {
			t.Fatal("stock "+name+" is required; integration never silently skips", err)
		}
		return local
	}
	twine := tool("twine")
	venv = filepath.Dir(twine)
	pip := filepath.Join(venv, "pip")
	if _, err := os.Stat(pip); err != nil {
		t.Fatal("stock pip beside twine is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "pypi-retention-unused")
	defer done()
	const repo = "pypi-retained"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "pypi", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "pypi-retention-consumer")
	private := t.TempDir()
	env := []string{"PATH=" + venv + ":/usr/bin:/bin", "HOME=" + private, "NO_PROXY=*", "no_proxy=*", "PIP_DISABLE_PIP_VERSION_CHECK=1", "TWINE_NON_INTERACTIVE=1"}
	run := func(program string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, private, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	version, _ := run(pip, "--version")
	t.Logf("stock %s", strings.SplitN(version, "\n", 2)[0])
	// Each version has two distributions: a wheel stock pip installs and
	// one for another Python tag.
	files := map[string][]byte{}
	for _, v := range []string{"1.0", "1.1", "2.0"} {
		for _, python := range []string{"py3", "py2"} {
			filename, raw := pythonWheelTagged(t, "retained_words", v, "", "salutation = 'Hello "+v+"'\n", python)
			file := filepath.Join(private, filename)
			if err := os.WriteFile(file, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if out, err := run(twine, "upload", "--repository-url", p.base+"/pypi/"+repo+"/", "-u", "token", "-p", p.sourceOwner, file); err != nil {
				t.Fatal("twine upload", filename, err, out)
			}
			files[filename] = raw
		}
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, repo, 1)
	for filename := range files {
		want := "eligible"
		if strings.Contains(filename, "-2.0-") {
			want = "newest"
		}
		if items[filename].Status != want {
			t.Fatal("python retention plan", filename, items)
		}
	}
	if progress["retired"] != int64(4) {
		t.Fatal("python retention", progress)
	}
	index := func() string {
		u, _ := url.Parse(p.base + "/pypi/" + repo + "/simple/")
		u.User = url.UserPassword("token", reader)
		return u.String()
	}
	downloads := 0
	download := func(spec string) (string, error) {
		t.Helper()
		downloads++
		dest := filepath.Join(private, "download", strconv.Itoa(downloads))
		out, err := run(pip, "download", "--no-cache-dir", "--no-deps", "--only-binary", ":all:", "--dest", dest, "--index-url", index(), spec)
		if err != nil {
			return out, err
		}
		entries, err := os.ReadDir(dest)
		if err != nil || len(entries) != 1 {
			t.Fatal("downloaded distributions", entries, err)
		}
		return entries[0].Name(), nil
	}
	versions := func() string {
		t.Helper()
		out, err := run(pip, "index", "versions", "--no-cache-dir", "--index-url", index(), "retained-words")
		if err != nil {
			t.Fatal("pip index versions", err, out)
		}
		for _, line := range strings.Split(out, "\n") {
			if after, ok := strings.CutPrefix(line, "Available versions: "); ok {
				return after
			}
		}
		t.Fatal("pip index versions output", out)
		return ""
	}
	if got := versions(); got != "2.0" {
		t.Fatal("versions after retention", got)
	}
	if got, err := download("retained-words"); err != nil || got != "retained_words-2.0-py3-none-any.whl" {
		t.Fatal("pip download of the newest version", err, got)
	}
	if out, err := download("retained-words==1.1"); err == nil || !strings.Contains(out, "No matching distribution") {
		t.Fatal("stock pip downloaded a retired version", out)
	}
	for _, python := range []string{"py3", "py2"} {
		restoreRetired(t, p.s, p.sourceOwner, repo, items["retained_words-1.1-"+python+"-none-any.whl"])
	}
	if got := versions(); got != "2.0, 1.1" {
		t.Fatal("versions after restore", got)
	}
	if got, err := download("retained-words==1.1"); err != nil || got != "retained_words-1.1-py3-none-any.whl" {
		t.Fatal("pip download after restore", err, got)
	}
}

// Retention keeps each Composer package's newest version (ADR 0155): stock
// composer cannot install a retired version until it is restored.
func TestRetentionWithStockComposerRetiresOlderVersions(t *testing.T) {
	composerCLI, err := exec.LookPath("composer")
	if err != nil {
		t.Fatal("stock composer is required; integration never silently skips", err)
	}
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal("stock php is required; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "composer-retention-unused", true)
	defer done()
	const repo = "php-retained"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "composer", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "composer-retention-consumer")
	for _, version := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		archive := composerArchive(t, "cratectl/kept", version, "", "Kept "+version+".\n")
		if w := nugetHTTP(t, p.s, p.sourceOwner, "PUT", "/composer/"+repo+"/dist/cratectl/kept/"+version+".zip", archive, "application/zip"); w.Code != 201 {
			t.Fatal("upload", version, w.Code, w.Body.String())
		}
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, repo, 1)
	for version, status := range map[string]string{"1.0.0": "eligible", "1.1.0": "eligible", "2.0.0": "newest"} {
		if items["dist/cratectl/kept/"+version+".zip"].Status != status {
			t.Fatal("composer retention plan", version, items)
		}
	}
	if progress["retired"] != int64(2) {
		t.Fatal("composer retention", progress)
	}
	private := t.TempDir()
	home := filepath.Join(private, "composer-home")
	if err := os.MkdirAll(home, 0700); err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(p.base, "https://")
	auth, err := json.Marshal(map[string]any{"http-basic": map[string]any{host: map[string]string{"username": "token", "password": reader}}})
	if err != nil {
		t.Fatal(err)
	}
	installs := 0
	install := func(constraint string) (string, error) {
		t.Helper()
		installs++
		dir := filepath.Join(private, "consumer-"+strconv.Itoa(installs))
		project, err := json.Marshal(map[string]any{"name": "cratectl/retention-consumer", "require": map[string]string{"cratectl/kept": constraint},
			"repositories": []any{map[string]string{"type": "composer", "url": p.base + "/composer/" + repo + "/"}, map[string]bool{"packagist.org": false}},
			"config":       map[string]any{"preferred-install": "dist", "allow-plugins": false}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dir, 0700); err != nil || os.WriteFile(filepath.Join(dir, "composer.json"), project, 0600) != nil {
			t.Fatal("consumer", err)
		}
		var out bytes.Buffer
		cmd := exec.Command(php, composerCLI, "--no-interaction", "--no-ansi", "--no-scripts", "--no-plugins", "update", "--prefer-dist", "--no-progress", "--no-autoloader")
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(php) + ":/usr/bin:/bin", "HOME=" + private, "COMPOSER_HOME=" + home, "COMPOSER_CACHE_DIR=" + filepath.Join(dir, "cache"),
			"COMPOSER_CAFILE=" + p.caFile, "COMPOSER_AUTH=" + string(auth), "COMPOSER_NO_INTERACTION=1", "NO_PROXY=*", "no_proxy=*"}
		if err := cmd.Run(); err != nil {
			return out.String(), err
		}
		got, err := os.ReadFile(filepath.Join(dir, "vendor", "cratectl", "kept", "src", "owned.txt"))
		if err != nil {
			t.Fatal("installed package", err)
		}
		return string(got), nil
	}
	if got, err := install("^2.0"); err != nil || got != "Kept 2.0.0.\n" {
		t.Fatal("the newest version after retention", err, got)
	}
	if out, err := install("1.1.0"); err == nil {
		t.Fatal("stock composer installed a retired version", out)
	}
	restoreRetired(t, p.s, p.sourceOwner, repo, items["dist/cratectl/kept/1.1.0.zip"])
	if got, err := install("1.1.0"); err != nil || got != "Kept 1.1.0.\n" {
		t.Fatal("a restored version", err, got)
	}

	// An approved schedule retires superseded versions without a reviewed
	// run: once 3.0.0 is published, its run retires 2.0.0 and the restored
	// 1.1.0.
	if w := nugetHTTP(t, p.s, p.sourceOwner, "PUT", "/composer/"+repo+"/dist/cratectl/kept/3.0.0.zip", composerArchive(t, "cratectl/kept", "3.0.0", "", "Kept 3.0.0.\n"), "application/zip"); w.Code != 201 {
		t.Fatal("upload 3.0.0", w.Code, w.Body.String())
	}
	if detail := retainOnSchedule(t, p.s, p.ownerDSN, p.sourceOwner, p.source, repo, 1); detail["retired"] != int64(2) {
		t.Fatal("scheduled composer retention", detail)
	}
	if got, err := install("^3.0"); err != nil || got != "Kept 3.0.0.\n" {
		t.Fatal("the newest version after scheduled retention", err, got)
	}
	for _, constraint := range []string{"^2.0", "1.1.0"} {
		if out, err := install(constraint); err == nil {
			t.Fatal("stock composer installed a version the schedule retired", constraint, out)
		}
	}
}

// Retention keeps the newest files of each directory of a generic
// repository (ADR 0155): stock curl can no longer download a retired file,
// a directory's only file stays, and restore serves the exact bytes again.
func TestRetentionWithStockCurlKeepsNewestFilesPerDirectory(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "generic-retention-unused")
	defer done()
	const repo = "files-retained"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "generic", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "generic-retention-consumer")
	private := t.TempDir()
	transfer := func(token, method, path string, body []byte) (string, []byte) {
		t.Helper()
		header := filepath.Join(private, "auth.header")
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(private, "response")
		args := []string{"--silent", "--noproxy", "*", "--output", output, "--write-out", "%{http_code}", "--header", "@" + header, "--request", method}
		if body != nil {
			file := filepath.Join(private, "upload")
			if err := os.WriteFile(file, body, 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--upload-file", file)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, p.base+"/r/"+repo+"/"+path)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", method, path, err)
		}
		got, _ := os.ReadFile(output)
		return out.String(), got
	}
	files := map[string][]byte{}
	for _, path := range []string{"releases/app/app-1.0.tgz", "releases/app/app-1.1.tgz", "releases/app/app-2.0.tgz", "docs/readme.txt"} {
		files[path] = []byte("retained " + path + "\n")
		if code, _ := transfer(p.sourceOwner, "PUT", path, files[path]); code != "201" {
			t.Fatal("upload", path, code)
		}
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, repo, 1)
	for path, status := range map[string]string{"releases/app/app-1.0.tgz": "eligible", "releases/app/app-1.1.tgz": "eligible", "releases/app/app-2.0.tgz": "newest", "docs/readme.txt": "newest"} {
		if items[path].Status != status {
			t.Fatal("generic retention plan", path, items)
		}
	}
	if progress["retired"] != int64(2) {
		t.Fatal("generic retention", progress)
	}
	for path, data := range files {
		code, got := transfer(reader, "GET", path, nil)
		if kept := items[path].Status == "newest"; kept != (code == "200") || kept && !bytes.Equal(got, data) {
			t.Fatal("curl after retention", path, code)
		}
	}
	restoreRetired(t, p.s, p.sourceOwner, repo, items["releases/app/app-1.1.tgz"])
	if code, got := transfer(reader, "GET", "releases/app/app-1.1.tgz", nil); code != "200" || !bytes.Equal(got, files["releases/app/app-1.1.tgz"]) {
		t.Fatal("curl after restore", code)
	}
}

// condaModernFixture builds a modern .conda package: stored ZIP members
// holding its metadata, a Zstandard info tar with index.json and
// paths.json, and a Zstandard payload tar with one file.
func condaModernFixture(t *testing.T, subdir, name, version, build string, number int64, payload string, dependencies ...string) (string, []byte) {
	t.Helper()
	stem := name + "-" + version + "-" + build
	index := map[string]any{"name": name, "version": version, "build": build, "build_number": number, "subdir": subdir, "depends": append([]string{}, dependencies...), "license": "MIT"}
	if subdir == "noarch" {
		index["noarch"] = "generic"
	}
	file := "share/" + name + "/version.txt"
	paths := map[string]any{"paths_version": 1, "paths": []map[string]any{{"_path": file, "path_type": "hardlink", "sha256": crypt.Digest([]byte(payload)), "size_in_bytes": len(payload)}}}
	compressed := func(files [][2]string) []byte {
		t.Helper()
		var raw bytes.Buffer
		archive := tar.NewWriter(&raw)
		for _, f := range files {
			if err := archive.WriteHeader(&tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1])), Typeflag: tar.TypeReg, ModTime: time.Unix(1700000000, 0)}); err != nil {
				t.Fatal(err)
			}
			if _, err := archive.Write([]byte(f[1])); err != nil {
				t.Fatal(err)
			}
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		encoder, err := zstd.NewWriter(nil)
		if err != nil {
			t.Fatal(err)
		}
		defer encoder.Close()
		return encoder.EncodeAll(raw.Bytes(), nil)
	}
	indexJSON, _ := json.Marshal(index)
	pathsJSON, _ := json.Marshal(paths)
	var out bytes.Buffer
	archive := zip.NewWriter(&out)
	for _, member := range []struct {
		name string
		data []byte
	}{{"metadata.json", []byte(`{"conda_pkg_format_version": 2}`)},
		{"info-" + stem + ".tar.zst", compressed([][2]string{{"info/index.json", string(indexJSON)}, {"info/paths.json", string(pathsJSON)}})},
		{"pkg-" + stem + ".tar.zst", compressed([][2]string{{file, payload}})}} {
		w, err := archive.CreateHeader(&zip.FileHeader{Name: member.name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(member.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return subdir + "/" + stem + ".conda", out.Bytes()
}

// Retention retires every build of an older conda version together (ADR
// 0155), by an approved run and then by an approved schedule: the pinned
// stock micromamba no longer finds or solves for a retired version until
// its builds are restored.
func TestRetentionWithStockMicromambaRetiresWholeVersions(t *testing.T) {
	client := os.Getenv("CRATECTL_CONDA_MICROMAMBA")
	if client == "" {
		t.Fatal("CRATECTL_CONDA_MICROMAMBA must name the pinned stock micromamba; integration never silently skips")
	}
	p, done := newReplicationPair(t, "conda-retention-unused")
	defer done()
	const repo = "conda-retained"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "conda", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "conda-retention-consumer")
	publish := func(version string) []string {
		t.Helper()
		var paths []string
		for n, build := range []string{"h0_0", "h1_1"} {
			path, data := condaModernFixture(t, "noarch", "cratectl-kept", version, build, int64(n), "kept "+version+" "+build+"\n")
			if w := nugetHTTP(t, p.s, p.sourceOwner, "PUT", "/conda/"+repo+"/"+path, data, ""); w.Code != 201 {
				t.Fatal("publish", path, w.Code, w.Body.String())
			}
			paths = append(paths, path)
		}
		return paths
	}
	builds := map[string][]string{}
	for _, version := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		builds[version] = publish(version)
	}
	channel := p.base + "/conda/" + repo
	root := t.TempDir()
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + root, "MAMBA_ROOT_PREFIX=" + root + "/root", "XDG_CONFIG_HOME=" + root + "/config", "XDG_CACHE_HOME=" + root + "/cache", "LC_ALL=C"}
	micromamba := func(stdin string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(client, append([]string{"--no-rc"}, args...)...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.Stdin = env, root, &out, &out, strings.NewReader(stdin)
		err := cmd.Run()
		return out.String(), err
	}
	if out, err := micromamba(reader+"\n", "auth", "login", channel, "--username", "token", "--password-stdin"); err != nil {
		t.Fatal("micromamba auth login", err, out)
	}
	found := func() string {
		t.Helper()
		out, err := micromamba("", "search", "--override-channels", "--channel", channel, "--platform", "linux-64", "--repodata-ttl", "0", "--json", "cratectl-kept")
		var result struct {
			Result struct {
				Pkgs []struct {
					Version string `json:"version"`
					Build   string `json:"build"`
				} `json:"pkgs"`
			} `json:"result"`
		}
		if err != nil || json.Unmarshal([]byte(out), &result) != nil {
			t.Fatal("micromamba search", err, out)
		}
		var got []string
		for _, pkg := range result.Result.Pkgs {
			got = append(got, pkg.Version+"-"+pkg.Build)
		}
		slices.Sort(got)
		return strings.Join(got, ",")
	}
	solves := 0
	solve := func(spec string) (string, error) {
		t.Helper()
		solves++
		return micromamba("", "create", "--dry-run", "--json", "--yes", "--prefix", root+"/env-"+strconv.Itoa(solves), "--override-channels", "--channel", channel,
			"--platform", "linux-64", "--repodata-ttl", "0", spec)
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, repo, 1)
	for version, paths := range builds {
		want := "eligible"
		if version == "2.0.0" {
			want = "newest"
		}
		for _, path := range paths {
			if items[path].Status != want {
				t.Fatal("conda retention plan", path, items)
			}
		}
	}
	if progress["retired"] != int64(4) {
		t.Fatal("conda retention", progress)
	}
	if got := found(); got != "2.0.0-h0_0,2.0.0-h1_1" {
		t.Fatal("micromamba search after retention", got)
	}
	if out, err := solve("cratectl-kept==1.1.0"); err == nil {
		t.Fatal("stock micromamba solved for a retired version", out)
	}
	if out, err := solve("cratectl-kept"); err != nil || !strings.Contains(out, `"version": "2.0.0"`) && !strings.Contains(out, `"version":"2.0.0"`) {
		t.Fatal("stock micromamba did not solve for the newest version", err, out)
	}
	for _, path := range builds["1.1.0"] {
		restoreRetired(t, p.s, p.sourceOwner, repo, items[path])
	}
	if got := found(); got != "1.1.0-h0_0,1.1.0-h1_1,2.0.0-h0_0,2.0.0-h1_1" {
		t.Fatal("micromamba search after restore", got)
	}
	if out, err := solve("cratectl-kept==1.1.0"); err != nil {
		t.Fatal("stock micromamba did not solve for a restored version", err, out)
	}

	// An approved schedule retires the superseded versions whole once 3.0.0
	// is published: both builds of 2.0.0 and of the restored 1.1.0.
	builds["3.0.0"] = publish("3.0.0")
	if detail := retainOnSchedule(t, p.s, p.ownerDSN, p.sourceOwner, p.source, repo, 1); detail["retired"] != int64(4) {
		t.Fatal("scheduled conda retention", detail)
	}
	if got := found(); got != "3.0.0-h0_0,3.0.0-h1_1" {
		t.Fatal("micromamba search after scheduled retention", got)
	}
	if out, err := solve("cratectl-kept==2.0.0"); err == nil {
		t.Fatal("stock micromamba solved for a version the schedule retired", out)
	}
}
