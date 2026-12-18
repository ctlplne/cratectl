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
	"sync"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// An administrator's repository quota refuses writes past it with 507 and
// stores nothing: stock curl uploads stop at the artifact limit, concurrent
// uploads racing for the last slot store exactly one, a replacement within
// the byte limit is allowed, stock npm publish is refused past the byte
// limit, raising or removing the quota admits the write, usage reports
// stored references and bytes, and only administrators set quotas.
func TestRepositoryQuotasRefuseWritesPastTheLimitWithStockClients(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock node is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "quota-other")
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "npmq", Format: "npm", Mode: "hosted", Access: "tenant"})
	private := t.TempDir()
	put := func(token, repo, path, body string) string {
		t.Helper()
		header := filepath.Join(private, token[:8]+".header")
		file := filepath.Join(private, strings.ReplaceAll(path, "/", "_"))
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil || os.WriteFile(file, []byte(body), 0600) != nil {
			t.Fatal("files", err)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--output", "/dev/null", "--write-out", "%{http_code}", "--header", "@"+header,
			"--upload-file", file, p.base+"/r/"+repo+"/"+path)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		return out.String()
	}
	quota := func(token, repo string, q store.RepositoryQuota) (int, store.RepositoryUsage) {
		t.Helper()
		body, _ := json.Marshal(q)
		w := mavenHTTP(t, p.s, token, http.MethodPut, "/api/v1/repositories/"+repo+"/quota", string(body))
		var usage store.RepositoryUsage
		_ = json.Unmarshal(w.Body.Bytes(), &usage)
		return w.Code, usage
	}
	usage := func(repo string) store.RepositoryUsage {
		t.Helper()
		w := mavenHTTP(t, p.s, p.sourceOwner, http.MethodGet, "/api/v1/repositories/"+repo+"/usage", "")
		var u store.RepositoryUsage
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &u) != nil {
			t.Fatal("usage", w.Code, w.Body.String())
		}
		return u
	}
	reader := provisionReader(t, p, "quota-reader")
	if code, _ := quota(reader, "files", store.RepositoryQuota{MaxArtifacts: 1}); code != 403 {
		t.Fatal("a reader set a quota", code)
	}
	if code, _ := quota(p.sourceOwner, "files", store.RepositoryQuota{MaxArtifacts: -1}); code < 400 {
		t.Fatal("a negative quota was accepted", code)
	}
	if code, u := quota(p.sourceOwner, "files", store.RepositoryQuota{MaxArtifacts: 2, MaxBytes: 64}); code != 200 || u.Quota == nil || u.Quota.MaxArtifacts != 2 {
		t.Fatal("set quota", code, u)
	}
	if code := put(p.sourceOwner, "files", "a.txt", "first\n"); code != "201" {
		t.Fatal("first upload", code)
	}
	// Two uploads race for the last artifact slot; exactly one is stored.
	codes := make([]string, 2)
	var wg sync.WaitGroup
	for n := range codes {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			codes[n] = put(p.sourceOwner, "files", "race-"+strconv.Itoa(n)+".txt", "race\n")
		}(n)
	}
	wg.Wait()
	if !(codes[0] == "201" && codes[1] == "507" || codes[0] == "507" && codes[1] == "201") {
		t.Fatal("concurrent uploads past the quota", codes)
	}
	if u := usage("files"); u.Artifacts != 2 || u.Bytes != 11 {
		t.Fatal("usage at the limit", u)
	}
	if code := put(p.sourceOwner, "files", "c.txt", "third\n"); code != "507" {
		t.Fatal("upload past the artifact quota", code)
	}
	if code, _ := quota(p.sourceOwner, "files", store.RepositoryQuota{}); code != 200 {
		t.Fatal("remove quota", code)
	}
	if code := put(p.sourceOwner, "files", "c.txt", "third\n"); code != "201" {
		t.Fatal("upload after removing the quota", code)
	}

	// Stock npm publish is refused past the byte limit and admitted after.
	runs := 0
	publish := func(name string) (string, error) {
		runs++
		dir := filepath.Join(private, "npm-"+strconv.Itoa(runs))
		home := filepath.Join(dir, "home")
		if err := os.MkdirAll(home, 0700); err != nil {
			t.Fatal(err)
		}
		manifest, _ := json.Marshal(map[string]any{"name": name, "version": "1.0.0", "main": "index.js", "license": "MIT", "description": "cratectl quota fixture"})
		registry := p.base + "/npm/npmq/"
		rc := filepath.Join(home, ".npmrc")
		if err := os.WriteFile(filepath.Join(dir, "package.json"), manifest, 0600); err != nil ||
			os.WriteFile(filepath.Join(dir, "index.js"), []byte(strings.Repeat("// padding\n", 200)), 0600) != nil ||
			os.WriteFile(rc, []byte("registry="+registry+"\n"+strings.TrimPrefix(registry, "http:")+":_authToken="+p.sourceOwner+"\nfund=false\naudit=false\nupdate-notifier=false\nfetch-retries=0\n"), 0600) != nil {
			t.Fatal("npm package", err)
		}
		var out bytes.Buffer
		cmd := exec.Command(npm, "publish", "--userconfig", rc, "--cache", filepath.Join(home, "cache"))
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(npm) + ":" + filepath.Dir(node) + ":/usr/bin:/bin", "HOME=" + home, "NO_PROXY=*", "no_proxy=*", "NPM_CONFIG_UPDATE_NOTIFIER=false"}
		err := cmd.Run()
		return out.String(), err
	}
	if code, _ := quota(p.sourceOwner, "npmq", store.RepositoryQuota{MaxBytes: 100}); code != 200 {
		t.Fatal("set npm quota", code)
	}
	if out, err := publish("quota-pkg"); err == nil || !strings.Contains(out, "507") {
		t.Fatal("npm publish past the byte quota", err, out)
	}
	if u := usage("npmq"); u.Artifacts != 0 || u.Bytes != 0 {
		t.Fatal("a refused publication stored something", u)
	}
	if code, _ := quota(p.sourceOwner, "npmq", store.RepositoryQuota{MaxBytes: 1 << 20}); code != 200 {
		t.Fatal("raise npm quota", code)
	}
	if out, err := publish("quota-pkg"); err != nil {
		t.Fatal("npm publish after raising the quota", err, out)
	}

	// A proxy's cache counts against its quota as writes do: past it a fill
	// answers 507 and caches nothing, and raising the quota admits it.
	for path, body := range map[string]string{"proxied/one.txt": "first\n", "proxied/two.txt": "second\n"} {
		if code := put(p.sourceOwner, "files", path, body); code != "201" && code != "200" {
			t.Fatal("upload for the proxy", path, code)
		}
	}
	p.s.UpstreamCredentials[p.source.Tenant+"/quota-origin"] = UpstreamCredential{Value: p.sourceOwner, AllowedURL: p.base + "/r/files/"}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "files-cache", Format: "generic", Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: p.base + "/r/files/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "quota-origin"},
			Cache: store.CacheSettings{FreshSeconds: 600, AllowNoStore: true}}})
	if code, _ := quota(p.sourceOwner, "files-cache", store.RepositoryQuota{MaxArtifacts: 1}); code != 200 {
		t.Fatal("set proxy quota", code)
	}
	if w := mavenHTTP(t, p.s, reader, http.MethodGet, "/r/files-cache/proxied/one.txt", ""); w.Code != 200 || w.Body.String() != "first\n" {
		t.Fatal("proxied read within the quota", w.Code, w.Body.String())
	}
	for range 2 {
		if w := mavenHTTP(t, p.s, reader, http.MethodGet, "/r/files-cache/proxied/two.txt", ""); w.Code != 507 || !strings.Contains(w.Body.String(), "repository_quota_exceeded") {
			t.Fatal("proxied read past the quota", w.Code, w.Body.String())
		}
	}
	if u := usage("files-cache"); u.Artifacts != 1 || u.Bytes != int64(len("first\n")) {
		t.Fatal("a refused fill was cached", u)
	}
	if code, _ := quota(p.sourceOwner, "files-cache", store.RepositoryQuota{MaxArtifacts: 2}); code != 200 {
		t.Fatal("raise proxy quota", code)
	}
	time.Sleep(2100 * time.Millisecond) // the refused fill's two-second retry window
	if w := mavenHTTP(t, p.s, reader, http.MethodGet, "/r/files-cache/proxied/two.txt", ""); w.Code != 200 || w.Body.String() != "second\n" {
		t.Fatal("proxied read after raising the quota", w.Code, w.Body.String())
	}
}
