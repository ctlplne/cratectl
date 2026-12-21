//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Stock uv 0.14.0 and Poetry 2.5.3, beside stock pip 26.2.2, use hosted,
// group and proxy PyPI repositories. uv builds and publishes words 1.0.0
// and greeter 1.0.0, which depends on words, and Poetry builds and
// publishes words 1.1.0 and greeter 1.1.0. uv and Poetry lock greeter with
// its dependency, record the index's hashes, reinstall from their
// lockfiles with empty caches, and install the same graph through a group
// and through a proxy in another tenant. With the 1.0.0 files two days old,
// uv's exclude-newer and pip's uploaded-prior-to take 1.0.0 of both from
// the JSON index's upload times (ADR 0206), hosted, through the group and
// through the proxy. A reader cannot publish, a wrong token installs
// nothing, another tenant's repository of the same name serves only its
// own words, and a denied version leaves fresh resolutions and fails a
// frozen install that names it.
func TestPyPIRepositoriesWithStockUVAndPoetry(t *testing.T) {
	root, _ := filepath.Abs("../..")
	venv := filepath.Join(root, ".cache/cratectl-uv-0.14.0/bin")
	uv, python := filepath.Join(venv, "uv"), filepath.Join(venv, "python")
	poetry := filepath.Join(root, ".cache/cratectl-poetry-2.5.3/bin/poetry")
	for _, tool := range []string{uv, python, poetry} {
		if _, err := os.Stat(tool); err != nil {
			t.Fatal("pinned stock uv 0.14.0 with pip 26.2.2 and Poetry 2.5.3 are required; integration never silently skips", tool, err)
		}
	}
	p, done := newReplicationPair(t, "pypi-clients-other")
	defer done()
	const repo = "py-hosted"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "pypi", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "py-group", Format: "pypi", Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{repo}}})
	// Another tenant holds a repository of the same name with its own words
	// 1.0.0, and a proxy that reads this tenant's repository with a feed
	// reader.
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: repo, Format: "pypi", Mode: "hosted", Access: "tenant"})
	feed := provisionReader(t, p, "py-feed")
	p.s.UpstreamCredentials[p.replica.Tenant+"/source-pypi"] = UpstreamCredential{Value: feed, AllowedURL: p.base + "/pypi/"}
	source := upstream.Config{URL: p.base + "/pypi/" + repo + "/simple/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-pypi"}
	files := upstream.Config{URL: p.base + "/pypi/" + repo + "/files/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-pypi"}
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "py-proxy", Format: "pypi", Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
		Upstream: &source, DownloadSources: []upstream.Config{files},
		Cache: store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	reader := provisionReader(t, p, "py-reader")
	private := t.TempDir()
	// Poetry's virtualenv seeding leaves read-only directories behind, which
	// removal needs writable. Only real directories change: links are never
	// followed, since a link's mode is its target's, outside this tree.
	t.Cleanup(func() {
		_ = filepath.WalkDir(private, func(path string, entry fs.DirEntry, err error) error {
			if err == nil && entry.Type().IsDir() {
				_ = os.Chmod(path, 0o700)
			}
			return nil
		})
	})
	runs := 0
	execute := func(dir, program string, env []string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = append([]string{"PATH=" + venv + ":/usr/bin:/bin", "HOME=" + home, "NO_PROXY=*", "no_proxy=*",
			"UV_CACHE_DIR=" + filepath.Join(home, "uv-cache"), "UV_PYTHON=" + python, "UV_PYTHON_DOWNLOADS=never", "XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
			"POETRY_CACHE_DIR=" + filepath.Join(home, "poetry-cache"), "POETRY_CONFIG_DIR=" + filepath.Join(home, "poetry-config"),
			"POETRY_DATA_DIR=" + filepath.Join(home, "poetry-data"), "POETRY_KEYRING_ENABLED=false", "POETRY_VIRTUALENVS_IN_PROJECT=true",
			"PIP_DISABLE_PIP_VERSION_CHECK=1", "PIP_NO_INPUT=1"}, env...)
		err := cmd.Run()
		return out.String(), err
	}
	must := func(out string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err, out)
		}
		return out
	}
	write := func(dir string, files map[string]string) string {
		t.Helper()
		for name, body := range files {
			if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o700); err != nil || os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600) != nil {
				t.Fatal("write", name, err)
			}
		}
		return dir
	}
	index := func(name string) string { return p.base + "/pypi/" + name + "/simple/" }
	// project is a distribution's source: uv's own build backend for uv,
	// poetry-core for Poetry.
	project := func(owner, name, version, body string, requires ...string) string {
		dependencies := ""
		if len(requires) > 0 {
			dependencies = "dependencies = [\"" + strings.Join(requires, "\", \"") + "\"]\n"
		}
		header := "[project]\nname = \"" + name + "\"\nversion = \"" + version + "\"\ndescription = \"cratectl Python client fixture\"\nrequires-python = \">=3.9\"\n" + dependencies
		dir := filepath.Join(private, "src", owner, name+"-"+version)
		if owner == "poetry" {
			return write(dir, map[string]string{"pyproject.toml": header + "\n[build-system]\nrequires = [\"poetry-core>=2.0\"]\nbuild-backend = \"poetry.core.masonry.api\"\n",
				name + "/__init__.py": body})
		}
		return write(dir, map[string]string{"pyproject.toml": header + "\n[build-system]\nrequires = [\"uv_build>=0.14,<0.15\"]\nbuild-backend = \"uv_build\"\n",
			"src/" + name + "/__init__.py": body})
	}
	greeterBody := func(version string) string {
		return "from words import GREETING\n\n\ndef greet():\n    return GREETING + \" from greeter " + version + "\"\n"
	}
	uvPublish := func(dir, endpoint, token string) (string, error) {
		if out, err := execute(dir, uv, nil, "build", "--offline"); err != nil {
			return out, err
		}
		return execute(dir, uv, nil, "publish", "--trusted-publishing", "never", "--publish-url", p.base+"/pypi/"+endpoint+"/", "--username", "token", "--password", token,
			filepath.Join(dir, "dist", "*"))
	}
	poetryPublish := func(dir, token string) (string, error) {
		return execute(dir, poetry, []string{"POETRY_REPOSITORIES_CRATECTL_URL=" + p.base + "/pypi/" + repo + "/",
			"POETRY_HTTP_BASIC_CRATECTL_USERNAME=token", "POETRY_HTTP_BASIC_CRATECTL_PASSWORD=" + token}, "publish", "--build", "--no-interaction", "-r", "cratectl")
	}
	t.Logf("stock %s, %s, %s", strings.TrimSpace(must(execute(private, uv, nil, "--version"))), strings.TrimSpace(must(execute(private, poetry, nil, "--version"))),
		strings.TrimSpace(must(execute(private, python, nil, "-m", "pip", "--version"))))

	// uv publishes words 1.0.0 and greeter 1.0.0, Poetry words 1.1.0 and
	// greeter 1.1.0; a reader's publication is refused. The other tenant
	// publishes its own words.
	if out, err := uvPublish(project("uv", "words", "1.0.0", "GREETING = \"Hello 1.0\"\n"), repo, reader); err == nil {
		t.Fatal("a reader published with uv", out)
	}
	must(uvPublish(project("uv", "words", "1.0.0", "GREETING = \"Hello 1.0\"\n"), repo, p.sourceOwner))
	must(uvPublish(project("uv", "greeter", "1.0.0", greeterBody("1.0.0"), "words>=1.0"), repo, p.sourceOwner))
	must(poetryPublish(project("poetry", "words", "1.1.0", "GREETING = \"Hello 1.1\"\n"), p.sourceOwner))
	must(poetryPublish(project("poetry", "greeter", "1.1.0", greeterBody("1.1.0"), "words>=1.0"), p.sourceOwner))
	must(uvPublish(project("other", "words", "1.0.0", "GREETING = \"Hello from the other tenant\"\n"), repo, p.replicaAdmin))
	stored := p.artifacts(repo)
	if len(stored) != 8 {
		t.Fatal("published distributions", stored)
	}
	// The JSON project page follows PEP 700's API version 1.1: it names
	// every version its files carry and dates each file.
	page := mavenHTTP(t, p.s, reader, "GET", "/pypi/"+repo+"/simple/greeter/", "", "Accept", "application/vnd.pypi.simple.v1+json")
	var document struct {
		Meta struct {
			Version string `json:"api-version"`
		} `json:"meta"`
		Versions []string `json:"versions"`
		Files    []struct {
			Filename string `json:"filename"`
			Uploaded string `json:"upload-time"`
		} `json:"files"`
	}
	if page.Code != 200 || json.Unmarshal(page.Body.Bytes(), &document) != nil || document.Meta.Version != "1.1" || strings.Join(document.Versions, " ") != "1.0.0 1.1.0" || len(document.Files) != 4 {
		t.Fatal("PEP 700 project page", page.Code, page.Body.String())
	}
	for _, file := range document.Files {
		if _, err := time.Parse("2006-01-02T15:04:05.000000Z", file.Uploaded); err != nil {
			t.Fatal("PEP 700 upload time", file.Filename, file.Uploaded, err)
		}
	}

	// app is a project that needs one requirement and prints what it got;
	// uvApp and poetryApp lock and install it from one index.
	app := func(name, endpoint, requirement, tool string) string {
		module := "greeter; print(greeter.greet())"
		if requirement == "words>=1.0" {
			module = "words; print(words.GREETING)"
		}
		body := "[project]\nname = \"app-" + name + "\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\ndependencies = [\"" + requirement + "\"]\n\n"
		if tool == "poetry" {
			body += "[tool.poetry]\npackage-mode = false\n\n[[tool.poetry.source]]\nname = \"cratectl\"\nurl = \"" + index(endpoint) + "\"\npriority = \"primary\"\n"
		} else {
			body += "[tool.uv]\npackage = false\n\n[[tool.uv.index]]\nname = \"cratectl\"\nurl = \"" + index(endpoint) + "\"\ndefault = true\n"
		}
		return write(filepath.Join(private, "app-"+name), map[string]string{"pyproject.toml": body, "main.py": "import " + module + "\n"})
	}
	uvEnv := func(token string) []string {
		return []string{"UV_INDEX_CRATECTL_USERNAME=token", "UV_INDEX_CRATECTL_PASSWORD=" + token}
	}
	uvApp := func(dir, token string, args ...string) (string, error) {
		return execute(dir, uv, uvEnv(token), args...)
	}
	poetryApp := func(dir, token string, args ...string) (string, error) {
		return execute(dir, poetry, []string{"POETRY_HTTP_BASIC_CRATECTL_USERNAME=token", "POETRY_HTTP_BASIC_CRATECTL_PASSWORD=" + token}, append(args, "--no-interaction")...)
	}
	run := func(dir string) string {
		return strings.TrimSpace(must(execute(dir, filepath.Join(dir, ".venv", "bin", "python"), nil, "main.py")))
	}
	installed := func(name, endpoint, token, requirement string, args ...string) string {
		t.Helper()
		dir := app(name, endpoint, requirement, "uv")
		must(uvApp(dir, token, append([]string{"lock"}, args...)...))
		must(uvApp(dir, token, "sync", "--frozen"))
		return run(dir)
	}

	// Two days later for the 1.0.0 files, a cutoff a day back takes 1.0.0 of
	// both from the JSON index's upload times, hosted, through the group and
	// through the proxy, whose first catalog read happens here.
	var older []string
	for path := range stored {
		if strings.Contains(path, "-1.0.0") {
			older = append(older, path)
		}
	}
	if len(older) != 4 {
		t.Fatal("the 1.0.0 files", stored)
	}
	ctx := context.Background()
	owner, err := pgx.Connect(ctx, p.ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, `UPDATE cratectl.artifacts SET created_at=created_at-interval '2 days' WHERE tenant=$1 AND repository=$2 AND path=ANY($3::text[])`, p.source.Tenant, repo, older); err != nil {
		t.Fatal(err)
	}
	_ = owner.Close(ctx)
	cutoff := time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339)
	for _, endpoint := range []struct{ name, endpoint, token string }{{"hosted", repo, reader}, {"group", "py-group", reader}, {"proxy", "py-proxy", p.replicaReader}} {
		if got := installed("cutoff-"+endpoint.name, endpoint.endpoint, endpoint.token, "greeter>=1.0", "--exclude-newer", cutoff); got != "Hello 1.0 from greeter 1.0.0" {
			t.Fatal("uv exclude-newer took a file uploaded after the cutoff", endpoint.name, got)
		}
	}
	target := filepath.Join(private, "pip-cutoff")
	authenticated := strings.Replace(index(repo), "://", "://token:"+reader+"@", 1)
	must(execute(private, python, nil, "-m", "pip", "install", "--no-cache-dir", "--target", target, "--index-url", authenticated, "--uploaded-prior-to", cutoff, "greeter>=1.0"))
	if got := strings.TrimSpace(must(execute(private, python, []string{"PYTHONPATH=" + target}, "-c", "import greeter; print(greeter.greet())"))); got != "Hello 1.0 from greeter 1.0.0" {
		t.Fatal("pip uploaded-prior-to took a file uploaded after the cutoff", got)
	}

	// uv and Poetry lock and install the newest graph, recording the index's
	// hashes, and reinstall from the lockfiles with empty caches.
	uvDir := app("uv", repo, "greeter>=1.0", "uv")
	must(uvApp(uvDir, reader, "lock"))
	must(uvApp(uvDir, reader, "sync", "--frozen"))
	if got := run(uvDir); got != "Hello 1.1 from greeter 1.1.0" {
		t.Fatal("uv install", got)
	}
	lock, err := os.ReadFile(filepath.Join(uvDir, "uv.lock"))
	if err != nil || !strings.Contains(string(lock), "words-1.1.0-py3-none-any.whl") || !strings.Contains(string(lock), "hash = \"sha256:") || !strings.Contains(string(lock), "upload-time = ") {
		t.Fatal("uv lockfile", err, string(lock))
	}
	poetryDir := app("poetry", repo, "greeter>=1.0", "poetry")
	must(poetryApp(poetryDir, reader, "lock"))
	must(poetryApp(poetryDir, reader, "install"))
	if got := run(poetryDir); got != "Hello 1.1 from greeter 1.1.0" {
		t.Fatal("poetry install", got)
	}
	poetryLock, err := os.ReadFile(filepath.Join(poetryDir, "poetry.lock"))
	if err != nil || !strings.Contains(string(poetryLock), "words-1.1.0-py3-none-any.whl") || !strings.Contains(string(poetryLock), "hash = \"sha256:") {
		t.Fatal("poetry lockfile", err, string(poetryLock))
	}
	clearInstalls := func() {
		t.Helper()
		for _, dir := range []string{uvDir, poetryDir} {
			if err := os.RemoveAll(filepath.Join(dir, ".venv")); err != nil {
				t.Fatal(err)
			}
		}
	}
	clearInstalls()
	must(uvApp(uvDir, reader, "sync", "--locked"))
	must(poetryApp(poetryDir, reader, "install"))
	for _, dir := range []string{uvDir, poetryDir} {
		if got := run(dir); got != "Hello 1.1 from greeter 1.1.0" {
			t.Fatal("reinstall from the lockfile", dir, got)
		}
	}
	// The same graph through the group and through the proxy in the other
	// tenant, with both clients.
	for _, endpoint := range []struct{ name, endpoint, token string }{{"group", "py-group", reader}, {"proxy", "py-proxy", p.replicaReader}} {
		if got := installed("uv-"+endpoint.name, endpoint.endpoint, endpoint.token, "greeter>=1.0"); got != "Hello 1.1 from greeter 1.1.0" {
			t.Fatal("uv through", endpoint.name, got)
		}
		dir := app("poetry-"+endpoint.name, endpoint.endpoint, "greeter>=1.0", "poetry")
		must(poetryApp(dir, endpoint.token, "lock"))
		must(poetryApp(dir, endpoint.token, "install"))
		if got := run(dir); got != "Hello 1.1 from greeter 1.1.0" {
			t.Fatal("poetry through", endpoint.name, got)
		}
	}
	frozenGroupCheck(t, p, "pypi", repo, func(group, token string) func() error {
		dir := app("uv-locked", group, "greeter>=1.0", "uv")
		must(uvApp(dir, token, "lock"))
		return func() error {
			if err := os.RemoveAll(filepath.Join(dir, ".venv")); err != nil {
				t.Fatal(err)
			}
			_, err := uvApp(dir, token, "sync", "--frozen")
			if err == nil && run(dir) != "Hello 1.1 from greeter 1.1.0" {
				t.Fatal("wrong locked dependency graph")
			}
			return err
		}
	})
	staleWindowCheck(t, p, "py-proxy", func(name string) {
		if got := installed("uv-outage-"+strconv.Itoa(runs), name, p.replicaReader, "greeter>=1.0"); got != "Hello 1.1 from greeter 1.1.0" {
			t.Fatal("uv through a revalidating proxy", got)
		}
	})
	// Authorization and tenancy: a wrong token installs nothing, and the
	// other tenant's repository of the same name serves its own words and
	// none of this tenant's projects.
	if out, err := uvApp(app("uv-wrong", repo, "greeter>=1.0", "uv"), "not-a-valid-token-for-this-index-0000", "lock"); err == nil {
		t.Fatal("uv resolved with a wrong token", out)
	}
	if out, err := poetryApp(app("poetry-other", repo, "greeter>=1.0", "poetry"), p.replicaReader, "lock"); err == nil {
		t.Fatal("another tenant resolved this tenant's project with poetry", out)
	}
	if got := installed("uv-other-words", repo, p.replicaReader, "words>=1.0"); got != "Hello from the other tenant" {
		t.Fatal("same coordinates in two tenants", got)
	}
	if got := installed("uv-words", repo, reader, "words>=1.0"); got != "Hello 1.1" {
		t.Fatal("same coordinates in two tenants", got)
	}
	// Policy: denying words 1.1.0 leaves fresh resolutions on 1.0.0 and fails
	// a frozen install whose lockfile names it.
	var denied []string
	for path, digest := range stored {
		if strings.HasPrefix(path, "words") && strings.Contains(path, "1.1.0") {
			p.deny(repo, path, digest)
			denied = append(denied, path)
		}
	}
	if len(denied) != 2 {
		t.Fatal("words 1.1.0 files", stored)
	}
	if got := installed("uv-denied", repo, reader, "greeter>=1.0"); got != "Hello 1.0 from greeter 1.1.0" {
		t.Fatal("a denied version was resolved", got)
	}
	clearInstalls()
	if out, err := uvApp(uvDir, reader, "sync", "--frozen"); err == nil {
		t.Fatal("uv installed a denied version from its lockfile", out)
	}
	if out, err := poetryApp(poetryDir, reader, "install"); err == nil {
		t.Fatal("poetry installed a denied version from its lockfile", out)
	}
	for _, path := range denied {
		pairDecide(t, p, repo, path, "allowed")
	}
	clearInstalls()
	must(uvApp(uvDir, reader, "sync", "--frozen"))
	must(poetryApp(poetryDir, reader, "install"))
	for _, dir := range []string{uvDir, poetryDir} {
		if got := run(dir); got != "Hello 1.1 from greeter 1.1.0" {
			t.Fatal("locked install after allowing the dependency", got)
		}
	}
	for path, original := range map[string][]byte{
		filepath.Join(uvDir, "uv.lock"):         lock,
		filepath.Join(poetryDir, "poetry.lock"): poetryLock,
	} {
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, original) {
			t.Fatal("policy denial and recovery changed the lockfile", path, err)
		}
	}
}
