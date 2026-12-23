//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// recoveryOrigin serves fixed bodies on the project port's IPv6 loopback. In
// mode 1 it breaks off every archive halfway, and in mode 2 it is down.
func recoveryOrigin(t *testing.T, bodies map[string][]byte, archive string) (string, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp6", "[::1]:38443")
	if err != nil {
		t.Fatal(err)
	}
	mode := &atomic.Int32{}
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := bodies[r.URL.Path]
		switch {
		case mode.Load() == 2:
			w.WriteHeader(503)
			return
		case !ok:
			w.WriteHeader(404)
			return
		case strings.HasSuffix(r.URL.Path, archive):
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			if mode.Load() == 1 {
				w.Write(body[:len(body)/2])
				w.(http.Flusher).Flush()
				panic(http.ErrAbortHandler)
			}
		case strings.HasSuffix(r.URL.Path, "/"):
			w.Header().Set("Content-Type", "text/html")
		case strings.Contains(r.URL.Path, "/manifests/"), strings.Contains(r.URL.Path, "/referrers/"):
			var manifest struct{ MediaType string }
			_ = json.Unmarshal(body, &manifest)
			w.Header().Set("Content-Type", manifest.MediaType)
			w.Header().Set("Docker-Content-Digest", "sha256:"+crypt.Digest(body))
		default:
			w.Header().Set("Content-Type", "application/json")
		}
		w.Header().Set("Cache-Control", "max-age=1")
		w.Write(body)
	})}}
	origin.Start()
	t.Cleanup(origin.Close)
	return origin.URL, mode
}

// recoveryNegative outlasts the one second for which the proxies remember an
// origin's 404. Until then a group may still rely on that answer.
const recoveryNegative = 1200 * time.Millisecond

// recoveryRepositories creates a hosted repository, a proxy of the origin and
// two groups of both on a daemon: one reserves greeter for the hosted member.
func recoveryRepositories(t *testing.T, f *reclaimProcesses, format string, settings store.RepositorySettings) {
	t.Helper()
	settings.Cache = store.CacheSettings{FreshSeconds: 1, NegativeSeconds: 1, StaleSeconds: 3600}
	for _, repo := range []store.Repository{{Name: "pkgs", Format: format, Mode: "hosted", Access: "tenant"}, {Name: "remote", Format: format, Mode: "proxy", Access: "tenant", Settings: settings},
		{Name: "all", Format: format, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"pkgs", "remote"}, NamespaceOwners: map[string]string{"greeter/": "pkgs"}}},
		{Name: "merged", Format: format, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"pkgs", "remote"}}}} {
		if code, out := f.request("POST", "/api/v1/repositories", "create-"+repo.Name, repo); code != 0 {
			t.Fatal("create", repo.Name, string(out))
		}
	}
}

// interruptRequest sends a request and hangs up halfway through its body.
func interruptRequest(t *testing.T, f *reclaimProcesses, method, path, media string, body []byte) {
	t.Helper()
	host := strings.TrimPrefix(reclaimPublicURL, "http://")
	conn, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n", method, path, host, f.admin, media, len(body))
	conn.Write(body[:len(body)/2])
	conn.Close()
}

// Stock npm against a real cratectld process: a publication cut off midway
// leaves no version, and a tarball the origin breaks off is neither served
// nor kept. After the daemon is killed and restarted with the origin down,
// npm installs both packages through the group with their exact files. A group
// that does not reserve the hosted name stops instead, because the absent
// origin might hold it too (ADR 0003). A published version cannot be replaced,
// and publication continues.
func TestNPMSurviveDaemonRestartAndInterruptedTransfers(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	const tenant = "npm-process"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-npm")
	reader := processReader(t, f, tenant, "npm-reader")
	const module = "module.exports = 'remote words'\n"
	tarball := npmTarball(t, "words", "1.0.0", module)
	bodies := map[string][]byte{"/words/-/words-1.0.0.tgz": tarball}
	origin, mode := recoveryOrigin(t, bodies, ".tgz")
	bodies["/words"], _ = json.Marshal(map[string]any{"name": "words", "dist-tags": map[string]string{"latest": "1.0.0"}, "versions": map[string]any{"1.0.0": map[string]any{"name": "words", "version": "1.0.0", "main": "index.js",
		"dist": map[string]string{"tarball": origin + "/words/-/words-1.0.0.tgz", "integrity": crypt.Integrity(tarball)}}}})
	recoveryRepositories(t, f, "npm", store.RepositorySettings{Upstream: &upstream.Config{URL: origin + "/", Networks: []string{"::1/128"}}})

	run := func(token, repo, dir string, args ...string) (string, error) {
		t.Helper()
		config := filepath.Join(t.TempDir(), "npmrc")
		address := reclaimPublicURL + "/npm/" + repo + "/"
		if err := os.WriteFile(config, []byte("registry="+address+"\n"+strings.TrimPrefix(address, "http:")+":_authToken="+token+"\naudit=false\nfund=false\nupdate-notifier=false\nfetch-retries=0\n"), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, npm, append(args, "--userconfig", config, "--cache", filepath.Join(t.TempDir(), "cache"), "--ignore-scripts")...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + filepath.Dir(npm) + ":/usr/bin:/bin", "HOME=" + f.private, "NO_PROXY=*", "no_proxy=*"}
		out, err := cmd.CombinedOutput()
		return strings.ReplaceAll(string(out), token, "[redacted]"), err
	}
	source := func(version, body string) string {
		dir := t.TempDir()
		if os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"greeter","version":"`+version+`","main":"index.js"}`), 0600) != nil || os.WriteFile(filepath.Join(dir, "index.js"), []byte(body), 0600) != nil {
			t.Fatal("package source")
		}
		return dir
	}
	install := func(want bool, why, group string, packages map[string]string) {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"app","version":"1.0.0"}`), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"install"}
		for name := range packages {
			args = append(args, name+"@1.0.0")
		}
		out, err := run(reader, group, dir, args...)
		if (err == nil) != want {
			t.Fatal(why, err, out)
		}
		for name, body := range packages {
			if want && string(mustRead(t, filepath.Join(dir, "node_modules", name, "index.js"))) != body {
				t.Fatal(why, "wrong bytes for", name)
			}
		}
	}
	versions := func() string {
		t.Helper()
		out, err := run(reader, "pkgs", f.private, "view", "greeter", "versions", "--json")
		if err != nil {
			t.Fatal("npm view", err, out)
		}
		return strings.Join(strings.Fields(out), "")
	}

	const greeter = "module.exports = 'hosted greeter'\n"
	if out, err := run(f.admin, "pkgs", source("1.0.0", greeter), "publish"); err != nil {
		t.Fatal("publish", err, out)
	}
	second := npmTarball(t, "greeter", "2.0.0", strings.Repeat("// second\n", 400))
	document, _ := json.Marshal(map[string]any{"_id": "greeter", "name": "greeter", "dist-tags": map[string]string{"latest": "2.0.0"},
		"versions":     map[string]any{"2.0.0": map[string]any{"name": "greeter", "version": "2.0.0", "main": "index.js", "dist": map[string]string{"integrity": crypt.Integrity(second)}}},
		"_attachments": map[string]any{"greeter-2.0.0.tgz": map[string]any{"content_type": "application/octet-stream", "data": base64.StdEncoding.EncodeToString(second), "length": len(second)}}})
	interruptRequest(t, f, "PUT", "/npm/pkgs/greeter", "application/json", document)
	if got := versions(); got != `["1.0.0"]` && got != `"1.0.0"` {
		t.Fatal("an interrupted publication listed a version", got)
	}

	mode.Store(1)
	install(false, "a tarball the origin broke off", "all", map[string]string{"words": module})
	mode.Store(0)
	time.Sleep(2300 * time.Millisecond)
	both := map[string]string{"words": module, "greeter": greeter}
	install(true, "after the origin recovered", "all", both)
	install(true, "a merged name while the origin is up", "merged", both)
	remembered := time.Now().Add(recoveryNegative)

	_ = serve.Process.Kill()
	_ = serve.Wait()
	mode.Store(2)
	f.serve("cratectld-npm-restarted")
	install(true, "after the restart with the origin down", "all", both)
	time.Sleep(time.Until(remembered))
	install(false, "an unreserved name with the origin down", "merged", map[string]string{"greeter": greeter})
	if out, err := run(f.admin, "pkgs", source("1.0.0", "module.exports = 'replaced'\n"), "publish"); err == nil {
		t.Fatal("a published version was replaced after the restart", out)
	}
	if out, err := run(f.admin, "pkgs", source("2.0.0", greeter), "publish"); err != nil {
		t.Fatal("publish the version whose first upload was cut off", err, out)
	}
	if got := versions(); got != `["1.0.0","2.0.0"]` {
		t.Fatal("versions after the restart", got)
	}
}

// Stock twine and pip against a real cratectld process, as for npm above.
func TestPyPISurviveDaemonRestartAndInterruptedTransfers(t *testing.T) {
	root, _ := filepath.Abs("../..")
	client := func(name string) string {
		t.Helper()
		if found, err := exec.LookPath(name); err == nil {
			return found
		}
		path := filepath.Join(root, ".cache/cratectl-clients-venv/bin", name)
		if _, err := os.Stat(path); err != nil {
			t.Fatal("stock", name, "is required; integration never silently skips", err)
		}
		return path
	}
	pip, twine := client("pip"), client("twine")
	const tenant = "pypi-process"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-pypi")
	reader := processReader(t, f, tenant, "pypi-reader")
	wordsFile, words := pythonWheel(t, "words", "1.0.0", "", "value = 'remote words'\n")
	bodies := map[string][]byte{"/files/" + wordsFile: words}
	origin, mode := recoveryOrigin(t, bodies, ".whl")
	bodies["/simple/words/"] = []byte(`<!DOCTYPE html><html><body><a href="` + origin + `/files/` + wordsFile + `#sha256=` + crypt.Digest(words) + `">` + wordsFile + `</a></body></html>`)
	networks := []string{"::1/128"}
	recoveryRepositories(t, f, "pypi", store.RepositorySettings{PythonIndexFormat: "html", Upstream: &upstream.Config{URL: origin + "/simple/", Networks: networks},
		DownloadSources: []upstream.Config{{URL: origin + "/files/", Networks: networks}}})
	run := func(token, program string, args ...string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, program, args...)
		cmd.Dir = f.private
		cmd.Env = []string{"PATH=" + filepath.Dir(program) + ":/usr/bin:/bin", "HOME=" + f.private, "NO_PROXY=*", "no_proxy=*", "PIP_CONFIG_FILE=/dev/null", "PIP_DISABLE_PIP_VERSION_CHECK=1", "PIP_NO_INPUT=1", "PIP_RETRIES=0",
			"TWINE_USERNAME=token", "TWINE_PASSWORD=" + token, "TWINE_NON_INTERACTIVE=1"}
		out, err := cmd.CombinedOutput()
		return strings.ReplaceAll(string(out), token, "[redacted]"), err
	}
	upload := func(version, module string) (string, error) {
		t.Helper()
		name, data := pythonWheel(t, "greeter", version, "", module)
		file := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		return run(f.admin, twine, "upload", "--repository-url", reclaimPublicURL+"/pypi/pkgs/", file)
	}
	download := func(want bool, why, group string, wheels map[string][]byte) {
		t.Helper()
		dest := t.TempDir()
		args := []string{"download", "--no-cache-dir", "--no-deps", "--only-binary", ":all:", "--dest", dest, "--index-url", strings.Replace(reclaimPublicURL, "://", "://token:"+reader+"@", 1) + "/pypi/" + group + "/simple/"}
		for file := range wheels {
			args = append(args, strings.SplitN(file, "-", 2)[0]+"==1.0.0")
		}
		out, err := run(reader, pip, args...)
		if (err == nil) != want {
			t.Fatal(why, err, out)
		}
		for file, body := range wheels {
			if want && crypt.Digest(mustRead(t, filepath.Join(dest, file))) != crypt.Digest(body) {
				t.Fatal(why, "wrong bytes for", file)
			}
		}
	}
	listed := func() string {
		t.Helper()
		_, body := f.hosted("GET", "/pypi/pkgs/simple/greeter/", nil)
		found := []string{}
		for _, v := range []string{"1.0.0", "2.0.0"} {
			if strings.Contains(string(body), "greeter-"+v+"-") {
				found = append(found, v)
			}
		}
		return strings.Join(found, ",")
	}

	greeterFile, greeter := pythonWheel(t, "greeter", "1.0.0", "", "value = 'hosted greeter'\n")
	if out, err := upload("1.0.0", "value = 'hosted greeter'\n"); err != nil {
		t.Fatal("twine upload", err, out)
	}
	secondFile, second := pythonWheel(t, "greeter", "2.0.0", "", strings.Repeat("# second\n", 400))
	form := []byte("--cut\r\nContent-Disposition: form-data; name=\":action\"\r\n\r\nfile_upload\r\n--cut\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\ngreeter\r\n--cut\r\nContent-Disposition: form-data; name=\"version\"\r\n\r\n2.0.0\r\n" +
		"--cut\r\nContent-Disposition: form-data; name=\"content\"; filename=\"" + secondFile + "\"\r\nContent-Type: application/octet-stream\r\n\r\n" + string(second) + "\r\n--cut--\r\n")
	interruptRequest(t, f, "POST", "/pypi/pkgs/", "multipart/form-data; boundary=cut", form)
	if got := listed(); got != "1.0.0" {
		t.Fatal("an interrupted upload listed a version", got)
	}

	mode.Store(1)
	download(false, "a wheel the origin broke off", "all", map[string][]byte{wordsFile: words})
	mode.Store(0)
	time.Sleep(2300 * time.Millisecond)
	both := map[string][]byte{wordsFile: words, greeterFile: greeter}
	download(true, "after the origin recovered", "all", both)
	download(true, "a merged name while the origin is up", "merged", both)
	remembered := time.Now().Add(recoveryNegative)

	_ = serve.Process.Kill()
	_ = serve.Wait()
	mode.Store(2)
	f.serve("cratectld-pypi-restarted")
	download(true, "after the restart with the origin down", "all", both)
	time.Sleep(time.Until(remembered))
	download(false, "an unreserved name with the origin down", "merged", map[string][]byte{greeterFile: greeter})
	if out, err := upload("1.0.0", "value = 'replaced'\n"); err == nil {
		t.Fatal("a published version was replaced after the restart", out)
	}
	if out, err := upload("2.0.0", "value = 'second'\n"); err != nil {
		t.Fatal("upload the version whose first upload was cut off", err, out)
	}
	if got := listed(); got != "1.0.0,2.0.0" {
		t.Fatal("versions after the restart", got)
	}
}
