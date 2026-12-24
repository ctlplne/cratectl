//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// conformanceSuite runs integrations/conformance against an address, as an
// independent user would, and returns its exit status and report.
type conformanceSuite struct {
	Verdict string         `json:"verdict"`
	Totals  map[string]int `json:"totals"`
	Left    []string       `json:"left_behind"`
	Formats []struct {
		Format     string            `json:"format"`
		NotChecked string            `json:"not_checked"`
		Clients    map[string]string `json:"clients"`
		Checks     []struct{ Check, Result, Reason string }
	} `json:"formats"`
}

func runConformanceSuite(t *testing.T, f *reclaimProcesses, address string, args ...string) (int, conformanceSuite, string) {
	t.Helper()
	return runConformanceSuiteAt(t, f, "integrations/conformance", address, args...)
}

func runConformanceSuiteAt(t *testing.T, f *reclaimProcesses, suite, address string, args ...string) (int, conformanceSuite, string) {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal("python3 is required; integration never silently skips", err)
	}
	file := filepath.Join(t.TempDir(), "report.json")
	if !filepath.IsAbs(suite) {
		suite = filepath.Join(root, suite)
	}
	args = append([]string{filepath.Join(suite, "conformance.py"), "--url", address, "--admin-token-file", f.adminFile, "--report", file}, args...)
	if f.ca != "" {
		args = append(args, "--ca-file", f.ca)
	}
	cmd := exec.CommandContext(t.Context(), python, args...)
	cmd.Dir = t.TempDir()
	java := filepath.Join(root, ".cache/jdk-21.0.13+9/Contents/Home")
	path := []string{filepath.Join(root, ".cache/go/bin"), filepath.Join(root, ".cache/cratectl-clients-venv/bin"), filepath.Join(root, ".cache/clients/bin"), filepath.Join(root, ".cache/bin"), filepath.Join(root, ".cache/apache-maven-3.10.0/bin"),
		filepath.Join(root, ".cache/cratectl-dotnet-sdk-10.0.403/install"), filepath.Join(root, ".cache/cratectl-rust-1.100.0/stock/bin"), filepath.Join(java, "bin"), os.Getenv("PATH")}
	cmd.Env = append(os.Environ(), "PATH="+strings.Join(path, ":"), "JAVA_HOME="+java, "PYTHONDONTWRITEBYTECODE=1")
	if home, err := os.UserHomeDir(); err == nil && os.Getenv("RUSTUP_HOME") == "" {
		if _, err := os.Stat(filepath.Join(home, ".rustup")); err == nil {
			cmd.Env = append(cmd.Env, "RUSTUP_HOME="+filepath.Join(home, ".rustup"))
		}
	}
	out, err := cmd.CombinedOutput()
	if err != nil && cmd.ProcessState == nil {
		t.Fatal(err)
	}
	var report conformanceSuite
	raw, readErr := os.ReadFile(file)
	if readErr != nil || json.Unmarshal(raw, &report) != nil {
		t.Fatal("no report", readErr, string(out))
	}
	if strings.Contains(string(out)+string(raw), f.admin) {
		t.Fatal("the suite printed or reported the administrator's credential")
	}
	return cmd.ProcessState.ExitCode(), report, string(out)
}

// The suite that independent users run passes against a real cratectld with
// every format's stock client. It needs nothing but the address and an
// administrator's token, retires what it made and tells a missing client from
// a pass.
func TestConformanceSuiteAgainstARunningInstallation(t *testing.T) {
	const checks = 12
	f := newReclaimProcesses(t, "conformance-suite")
	stop := f.serve("cratectld-conformance")
	// A copy elsewhere checks a format that its reader described.
	copied := t.TempDir()
	if err := os.CopyFS(copied, os.DirFS("../../integrations/conformance")); err != nil {
		t.Fatal(err)
	}
	own := filepath.Join(copied, "my-files.py")
	described := bytes.Replace(mustRead(t, filepath.Join(copied, "formats/generic.py")), []byte("NAME = FORMAT = 'generic'"), []byte("NAME, FORMAT = 'my-files', 'generic'"), 1)
	if err := os.WriteFile(own, described, 0600); err != nil {
		t.Fatal(err)
	}
	if code, report, out := runConformanceSuiteAt(t, f, copied, f.url(), "--format-file", own); code != 0 || report.Totals["passed"] != checks || report.Formats[0].Format != "my-files" {
		t.Fatal("a described format", code, report.Totals, out)
	}
	code, report, out := runConformanceSuite(t, f, f.url(), "--format", "nuget", "--format", "generic", "--format", "go")
	// The go command sends no credential over plain HTTP.
	if code != 2 || report.Verdict != "incomplete" || report.Totals["passed"] != 2*checks || report.Totals["failed"]+report.Totals["error"]+report.Totals["not-run"] != 0 || report.Formats[2].NotChecked == "" {
		t.Fatal("over plain HTTP", code, report.Verdict, report.Totals, out)
	}
	stopProcess(t, stop)
	f.serveTLS("cratectld-conformance-tls")
	formats := []string{"cargo", "generic", "go", "maven", "npm", "oci", "pypi"}
	args := []string{}
	for _, format := range formats {
		args = append(args, "--format", format)
	}
	code, report, out = runConformanceSuite(t, f, f.url(), args...)
	// Every check passed, but an OCI tag may be moved.
	if code != 0 || report.Verdict != "passed" || report.Totals["passed"] != len(formats)*checks-1 || report.Totals["not-applicable"] != 1 || len(report.Left) != 0 {
		t.Fatal("over TLS", code, report.Verdict, report.Totals, report.Left, out)
	}
	for _, format := range report.Formats {
		for client, version := range format.Clients {
			if version == "" {
				t.Error(format.Format, "reported no version of", client)
			}
			t.Log(format.Format, client, version)
		}
	}
	var listed struct {
		Items []struct{ Name string } `json:"items"`
	}
	if code, raw := f.request("GET", "/api/v1/repositories?limit=1000", "", nil); code != 0 || json.Unmarshal(raw, &listed) != nil {
		t.Fatal("list repositories", string(raw))
	}
	made := 0
	for _, repo := range listed.Items {
		if strings.HasPrefix(repo.Name, "conf-") {
			made++
			// Administrators still see a removed repository.
			if code, raw := f.request("GET", "/api/v1/repositories/"+repo.Name+"/state", "", nil); code != 0 || !bytes.Contains(raw, []byte(`"state":"removed"`)) {
				t.Error("the suite left", repo.Name, string(raw))
			}
		}
	}
	if made != 2*(3+len(formats)) {
		t.Error("the suite's repositories", made)
	}
	if code, raw := f.request("GET", "/api/v1/credentials?limit=100", "", nil); code != 0 || strings.Count(string(raw), `"actor":"conf-`) == 0 || strings.Count(string(raw), `"actor":"conf-`) != strings.Count(string(raw), `"revoked":true`) {
		t.Error("the suite left a credential", string(raw))
	}
}

// A server that breaks one rule fails exactly the checks of that rule. The
// faults sit in a proxy before a real cratectld.
func TestConformanceSuiteFindsWhatAFaultyInstallationDoes(t *testing.T) {
	f := newReclaimProcesses(t, "conformance-faults")
	f.serve("cratectld-conformance-faults")
	target, err := url.Parse(f.url())
	if err != nil {
		t.Fatal(err)
	}
	var lock sync.Mutex
	fault := ""
	seen := map[string][]byte{}
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(target) },
		ModifyResponse: func(r *http.Response) error {
			lock.Lock()
			defer lock.Unlock()
			if r.Request.Method != "GET" || !strings.HasPrefix(r.Request.URL.Path, "/r/") {
				return nil
			}
			body, err := io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil {
				return err
			}
			key := r.Request.URL.Path
			if r.StatusCode == 200 {
				seen[key] = body
			}
			switch {
			case fault == "alters content" && r.StatusCode == 200:
				body = bytes.ToUpper(body)
			case fault == "answers from a cache" && r.StatusCode != 200 && seen[key] != nil:
				body, r.StatusCode, r.Status = seen[key], 200, "200 OK"
			}
			r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
			r.Header.Set("Content-Length", strconv.Itoa(len(body)))
			return nil
		}}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lock.Lock()
		accept := fault == "accepts any change" && r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/r/")
		lock.Unlock()
		if accept {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusCreated)
			return
		}
		proxy.ServeHTTP(w, r)
	})}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	address := "http://" + listener.Addr().String()
	for _, c := range []struct {
		fault  string
		failed []string
	}{
		{"", nil},
		{"alters content", []string{"exact-content"}},
		{"answers from a cache", []string{"stranger-refused", "invalid-credential-refused", "group-keeps-member-closed", "denied-version-withheld", "withdrawn-grant-refused", "revoked-credential-refused"}},
		{"accepts any change", []string{"exact-content"}},
	} {
		lock.Lock()
		fault, seen = c.fault, map[string][]byte{}
		lock.Unlock()
		code, report, out := runConformanceSuite(t, f, address, "--format", "generic")
		failed := []string{}
		for _, check := range report.Formats[0].Checks {
			if check.Result == "failed" {
				failed = append(failed, check.Check)
			} else if check.Result == "error" {
				t.Error(c.fault, check.Check, check.Reason)
			}
		}
		if !slices.Equal(failed, append([]string{}, c.failed...)) || (code == 0) != (len(c.failed) == 0) || code > 1 {
			t.Errorf("%q: exit %d, failed %q, want %q\n%s", c.fault, code, failed, c.failed, out)
		}
	}
}
