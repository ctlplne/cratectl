//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

type helmIndexFile struct {
	APIVersion string `json:"apiVersion"`
	Entries    map[string][]struct {
		Version string   `json:"version"`
		Digest  string   `json:"digest"`
		URLs    []string `json:"urls"`
	} `json:"entries"`
}

var cliStatus = regexp.MustCompile(`returned HTTP ([0-9]{3})`)

// Stock Helm consumes a hosted HTTP chart repository served by a real
// cratectld process: it resolves a published dependency while packaging, finds
// two versions, pulls exact bytes and builds an umbrella chart. Review, digest
// denial, delete and restore, restart, revocation, an interrupted upload,
// concurrent publication and an equal coordinate in another tenant all keep
// the index bound to current, authorized, exact archives. Ordered groups give
// each chart name to its first holding member, pin downloads to advertised
// digests, keep a denied owner release from falling through and require
// access to every consulted member.
func TestHelmHTTPRepositoryAndGroupsWithStockHelmAcrossPolicyLifecycleAndTenants(t *testing.T) {
	const tenant, other = "helm-charts", "helm-charts-other"
	f := newReclaimProcesses(t, tenant)
	ctx := context.Background()
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Fatal("stock helm is required; integration never silently skips", err)
	}
	tokens := map[string]string{"admin": f.admin}
	provision := func(name, tenantName, role string) {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err = store.Provision(ctx, f.database.OwnerDSN, tenantName, name, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		tokens[name] = token
		if err = os.WriteFile(filepath.Join(f.private, name+".token"), []byte(token+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	provision("reader", tenant, "reader")
	provision("other-admin", other, "admin")
	provision("other-reader", other, "reader")
	if err = os.WriteFile(filepath.Join(f.private, "admin.token"), []byte(f.admin+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	serve := f.serve("cratectld-helm")
	cli := func(token string, args ...string) (int, []byte) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		cmd := exec.Command(f.cli, append([]string{"--url", reclaimPublicURL, "--token-file", filepath.Join(f.private, token+".token")}, args...)...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + f.private}, f.private, &stdout, &stderr
		if err := cmd.Run(); err != nil {
			match := cliStatus.FindStringSubmatch(stderr.String())
			if match == nil {
				t.Fatal("cratectl failed before a response", args, err, stderr.String())
			}
			var code int
			fmt.Sscan(match[1], &code)
			return code, stdout.Bytes()
		}
		return 200, stdout.Bytes()
	}
	for _, r := range []struct {
		token, name string
		review      bool
	}{{"admin", "charts", false}, {"admin", "reviewed", true}, {"other-admin", "charts", false}} {
		body := filepath.Join(f.private, "repository.json")
		raw, _ := json.Marshal(map[string]any{"name": r.name, "format": "helm-http", "mode": "hosted", "require_review": r.review})
		if err := os.WriteFile(body, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if code, out := cli(r.token, "--method", "POST", "--path", "/api/v1/repositories", "--body-file", body, "--idempotency-key", "helm-"+r.token+"-"+r.name); code != 200 {
			t.Fatal("create Helm repository", r, code, string(out))
		}
	}
	proxy := filepath.Join(f.private, "proxy.json")
	raw, _ := json.Marshal(map[string]any{"name": "mirror", "format": "helm-http", "mode": "proxy"})
	if err := os.WriteFile(proxy, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if code, out := cli("admin", "--method", "POST", "--path", "/api/v1/repositories", "--body-file", proxy, "--idempotency-key", "helm-proxy"); code != 400 {
		t.Fatal("Helm HTTP proxy without a source was not refused", code, string(out))
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	native := func(token, method, path, file string) int {
		t.Helper()
		header := filepath.Join(f.private, token+".header")
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+tokens[token]+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--show-error", "--noproxy", "*", "--max-time", "30", "--output", "/dev/null", "--write-out", "%{http_code}",
			"--header", "@" + header, "--request", method}
		if file != "" {
			args = append(args, "--upload-file", file)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, reclaimPublicURL+path)...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + f.private}, f.private, &out, os.Stderr
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", method, path, err)
		}
		var code int
		fmt.Sscan(out.String(), &code)
		return code
	}

	home := filepath.Join(f.private, "helm-home")
	helmEnv := func(user string) []string {
		base := filepath.Join(home, user)
		return []string{"PATH=/usr/bin:/bin:" + filepath.Dir(helm), "HOME=" + base, "HELM_CONFIG_HOME=" + filepath.Join(base, "config"),
			"HELM_CACHE_HOME=" + filepath.Join(base, "cache"), "HELM_DATA_HOME=" + filepath.Join(base, "data"), "NO_PROXY=*", "no_proxy=*"}
	}
	runHelm := func(user, stdin string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(helm, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = helmEnv(user), f.private, &out, &out
		cmd.Stdin = strings.NewReader(stdin)
		err := cmd.Run()
		return out.String(), err
	}
	mustHelm := func(user string, args ...string) string {
		t.Helper()
		out, err := runHelm(user, "", args...)
		if err != nil {
			t.Fatal("helm", args, err, out)
		}
		return out
	}
	repoURL := func(repo string) string { return reclaimPublicURL + "/helm/" + repo }
	addRepo := func(user, token, repo string) {
		t.Helper()
		if out, err := runHelm(user, tokens[token], "repo", "add", "cratectl", repoURL(repo), "--force-update", "--username", "token", "--password-stdin"); err != nil {
			t.Fatal("helm repo add", user, repo, err, out)
		}
	}
	index := func(user string) helmIndexFile {
		t.Helper()
		mustHelm(user, "repo", "update", "cratectl")
		raw, err := os.ReadFile(filepath.Join(home, user, "cache", "repository", "cratectl-index.yaml"))
		var out helmIndexFile
		if err != nil || json.Unmarshal(raw, &out) != nil || out.APIVersion != "v1" {
			t.Fatal("cached Helm index", err, string(raw))
		}
		return out
	}
	versions := func(user, name string) []string {
		t.Helper()
		var out []string
		for _, v := range index(user).Entries[name] {
			out = append(out, v.Version)
		}
		return out
	}
	t.Logf("stock helm %s", strings.TrimSpace(mustHelm("", "version", "--short")))
	charts := filepath.Join(f.private, "charts")
	writeChart := func(dir, name, version, description, dependencies string) {
		t.Helper()
		files := map[string]string{
			"Chart.yaml":               "apiVersion: v2\nname: " + name + "\nversion: " + version + "\nappVersion: \"" + version + "\"\ndescription: " + description + "\ntype: application\n" + dependencies,
			"values.yaml":              "replicas: 1\n",
			"templates/configmap.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}-{{ .Chart.Name }}\ndata:\n  chart: {{ .Chart.Name }}-{{ .Chart.Version }}\n",
		}
		for file, body := range files {
			path := filepath.Join(dir, file)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
				t.Fatal("chart source", path, err)
			}
		}
	}
	pack := func(user, name, version, description, dependencies string) string {
		t.Helper()
		dir := filepath.Join(charts, user+"-"+name+"-"+version+"-"+crypt.Digest([]byte(description))[:8], name)
		writeChart(dir, name, version, description, dependencies)
		if dependencies != "" {
			mustHelm(user, "dependency", "update", dir)
		}
		mustHelm(user, "package", dir, "--destination", filepath.Dir(dir))
		return filepath.Join(filepath.Dir(dir), name+"-"+version+".tgz")
	}
	publish := func(token, repo, file, path string) int {
		t.Helper()
		if path == "" {
			path = "charts/" + filepath.Base(file)
		}
		return native(token, "PUT", "/helm/"+repo+"/"+path, file)
	}
	digest := func(file string) string {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return crypt.Digest(raw)
	}

	// The dependency is published first; packaging the application with stock
	// Helm then resolves it from cratectl with the reader credential.
	cache := pack("reader", "cache", "0.1.0", "Shared cache library", "")
	if code := publish("admin", "charts", cache, ""); code != 201 {
		t.Fatal("publish cache", code)
	}
	addRepo("reader", "reader", "charts")
	dependency := "dependencies:\n  - name: cache\n    version: 0.1.0\n    repository: " + repoURL("charts") + "\n"
	web1 := pack("reader", "web", "1.0.0", "Web application first release", dependency)
	web2 := pack("reader", "web", "2.0.0", "Web application second release", dependency)
	for _, file := range []string{web1, web2} {
		if code := publish("admin", "charts", file, ""); code != 201 {
			t.Fatal("publish", file, code)
		}
	}
	if code := publish("reader", "charts", web1, "charts/web-1.0.1.tgz"); code != 403 {
		t.Fatal("reader publication was not denied", code)
	}
	if code := publish("admin", "charts", web1, "charts/other-1.0.0.tgz"); code != 400 {
		t.Fatal("mismatched chart coordinate accepted", code)
	}
	if code := publish("admin", "charts", web1, ""); code != 201 {
		t.Fatal("identical republication was not idempotent", code)
	}
	changed := pack("reader", "web", "1.0.0", "Different bytes for the same release", dependency)
	if code := publish("admin", "charts", changed, ""); code != 409 {
		t.Fatal("immutable chart coordinate accepted different bytes", code)
	}
	if got := versions("reader", "web"); !slices.Equal(got, []string{"2.0.0", "1.0.0"}) {
		t.Fatal("Helm index versions", got)
	}
	var found []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if out := mustHelm("reader", "search", "repo", "cratectl/", "--versions", "-o", "json"); json.Unmarshal([]byte(out), &found) != nil || len(found) != 3 {
		t.Fatal("helm search", out)
	}
	pull := func(user, chart, version string) (string, error) {
		t.Helper()
		destination, err := os.MkdirTemp(f.private, "pull-*")
		if err != nil {
			t.Fatal(err)
		}
		args := []string{"pull", "cratectl/" + chart, "--destination", destination}
		if version != "" {
			args = append(args, "--version", version)
		}
		if out, err := runHelm(user, "", args...); err != nil {
			return out, err
		}
		matches, _ := filepath.Glob(filepath.Join(destination, chart+"-*.tgz"))
		if len(matches) != 1 {
			t.Fatal("pulled archives", matches)
		}
		return matches[0], nil
	}
	for file, version := range map[string]string{web1: "1.0.0", web2: "2.0.0", cache: "0.1.0"} {
		name := strings.Split(filepath.Base(file), "-")[0]
		pulled, err := pull("reader", name, version)
		if err != nil || digest(pulled) != digest(file) {
			t.Fatal("pulled bytes differ", name, version, err)
		}
	}
	umbrella := filepath.Join(charts, "umbrella", "platform")
	writeChart(umbrella, "platform", "0.1.0", "Umbrella", "dependencies:\n  - name: web\n    version: \">=1.0.0\"\n    repository: "+repoURL("charts")+"\n")
	mustHelm("reader", "dependency", "update", umbrella)
	if rendered := mustHelm("reader", "template", "demo", umbrella); !strings.Contains(rendered, "chart: web-2.0.0") || !strings.Contains(rendered, "chart: cache-0.1.0") {
		t.Fatal("umbrella chart did not render the newest web release and its nested dependency", rendered)
	}

	// Review: unapproved bytes are absent until an exact digest is allowed.
	if code := publish("admin", "reviewed", cache, ""); code != 201 {
		t.Fatal("publish reviewed", code)
	}
	addRepo("review", "reader", "reviewed")
	if got := versions("review", "cache"); len(got) != 0 {
		t.Fatal("unreviewed chart listed", got)
	}
	decide := func(repo, path, file, decision string) {
		t.Helper()
		body := filepath.Join(f.private, "decision.json")
		raw, _ := json.Marshal(map[string]string{"path": path, "digest": digest(file), "decision": decision})
		if err := os.WriteFile(body, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if code, out := cli("admin", "--method", "PUT", "--path", "/api/v1/repositories/"+repo+"/decisions", "--body-file", body,
			"--idempotency-key", "helm-decision-"+repo+"-"+decision+"-"+filepath.Base(file)); code != 200 {
			t.Fatal("decision", code, string(out))
		}
	}
	decide("reviewed", "charts/cache-0.1.0.tgz", cache, "allowed")
	if got := versions("review", "cache"); !slices.Equal(got, []string{"0.1.0"}) {
		t.Fatal("approved chart missing", got)
	}

	// Denial withdraws exact bytes from the index and from direct download.
	decide("charts", "charts/web-2.0.0.tgz", web2, "denied")
	if got := versions("reader", "web"); !slices.Equal(got, []string{"1.0.0"}) {
		t.Fatal("denied chart still listed", got)
	}
	if _, err := pull("reader", "web", "2.0.0"); err == nil {
		t.Fatal("denied chart pulled")
	}
	if code := native("reader", "GET", "/helm/charts/charts/web-2.0.0.tgz", ""); code != 403 {
		t.Fatal("denied chart downloaded directly", code)
	}
	if pulled, err := pull("reader", "web", ""); err != nil || digest(pulled) != digest(web1) {
		t.Fatal("latest after denial", err)
	}
	decide("charts", "charts/web-2.0.0.tgz", web2, "allowed")

	// Delete and restore through the lifecycle API.
	lifecycle := func(action string, revision int64) int64 {
		t.Helper()
		body := filepath.Join(f.private, "lifecycle.json")
		raw, _ := json.Marshal(store.ArtifactStateRequest{Path: "charts/web-1.0.0.tgz", Digest: digest(web1), Action: action, ExpectedRevision: revision, Reason: "Helm chart " + action})
		if err := os.WriteFile(body, raw, 0600); err != nil {
			t.Fatal(err)
		}
		code, out := cli("admin", "--method", "PUT", "--path", "/api/v1/repositories/charts/artifacts/lifecycle", "--body-file", body, "--idempotency-key", "helm-"+action)
		if code != 200 {
			t.Fatal("lifecycle", action, code, string(out))
		}
		code, out = cli("admin", "--method", "GET", "--path", "/api/v1/repositories/charts/artifacts/lifecycle?path=charts/web-1.0.0.tgz")
		var state store.ArtifactState
		if code != 200 || json.Unmarshal(out, &state) != nil || state.Deleted != (action == "delete") {
			t.Fatal("lifecycle state", action, code, string(out))
		}
		return state.Revision
	}
	revision := lifecycle("delete", 0)
	if got := versions("reader", "web"); !slices.Equal(got, []string{"2.0.0"}) {
		t.Fatal("deleted chart still listed", got)
	}
	if _, err := pull("reader", "web", "1.0.0"); err == nil {
		t.Fatal("deleted chart pulled")
	}
	if code := native("reader", "GET", "/helm/charts/charts/web-1.0.0.tgz", ""); code != 404 {
		t.Fatal("deleted chart downloaded directly", code)
	}
	if code := publish("admin", "charts", web1, ""); code/100 == 2 {
		t.Fatal("deleted coordinate was republished")
	}
	lifecycle("restore", revision)
	if got := versions("reader", "web"); !slices.Equal(got, []string{"2.0.0", "1.0.0"}) {
		t.Fatal("restored chart missing", got)
	}

	// An interrupted upload leaves no reference.
	conn, err := net.Dial("tcp", strings.TrimPrefix(reclaimPublicURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "PUT /helm/charts/charts/partial-1.0.0.tgz HTTP/1.1\r\nHost: 127.0.0.1:38443\r\nAuthorization: Bearer %s\r\nContent-Length: 65536\r\n\r\n", f.admin)
	partial, _ := os.ReadFile(cache)
	conn.Write(partial[:len(partial)/2])
	conn.Close()
	if code, _ := f.hosted("GET", "/helm/charts/charts/partial-1.0.0.tgz", nil); code != 404 {
		t.Fatal("interrupted upload became visible", code)
	}

	// Concurrent publication of different bytes to one coordinate has one winner.
	race := make([]string, 6)
	for n := range race {
		race[n] = pack("reader", "race", "1.0.0", fmt.Sprintf("Contender %d", n), "")
	}
	results := make([]int, len(race))
	var group sync.WaitGroup
	for n, file := range race {
		group.Add(1)
		go func() {
			defer group.Done()
			raw, _ := os.ReadFile(file)
			request, _ := http.NewRequest("PUT", reclaimPublicURL+"/helm/charts/charts/race-1.0.0.tgz", bytes.NewReader(raw))
			request.Header.Set("Authorization", "Bearer "+f.admin)
			response, err := (&http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}).Do(request)
			if err == nil {
				results[n] = response.StatusCode
				response.Body.Close()
			}
		}()
	}
	group.Wait()
	winner := slices.Index(results, 201)
	if winner < 0 || slices.IndexFunc(results, func(code int) bool { return code != 201 && code != 409 }) >= 0 ||
		len(slices.DeleteFunc(slices.Clone(results), func(code int) bool { return code != 201 })) != 1 {
		t.Fatal("concurrent publication outcomes", results)
	}
	if got := versions("reader", "race"); !slices.Equal(got, []string{"1.0.0"}) {
		t.Fatal("concurrent winner listing", got)
	}
	if pulled, err := pull("reader", "race", "1.0.0"); err != nil || digest(pulled) != digest(race[winner]) {
		t.Fatal("concurrent winner bytes", err)
	}

	// Restart: a new daemon process serves the same index and exact bytes.
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-helm-restarted")
	if pulled, err := pull("reader", "web", "2.0.0"); err != nil || digest(pulled) != digest(web2) {
		t.Fatal("pull after restart", err)
	}

	// Another tenant's equal coordinate has its own bytes and cannot see ours.
	otherWeb := pack("other", "web", "1.0.0", "Other tenant release", "")
	if code := publish("other-admin", "charts", otherWeb, ""); code != 201 {
		t.Fatal("other tenant publication", code)
	}
	addRepo("other", "other-reader", "charts")
	otherIndex := index("other")
	if len(otherIndex.Entries) != 1 || len(otherIndex.Entries["web"]) != 1 || otherIndex.Entries["web"][0].Digest != digest(otherWeb) {
		t.Fatal("other tenant index", otherIndex)
	}
	if pulled, err := pull("other", "web", "1.0.0"); err != nil || digest(pulled) != digest(otherWeb) || digest(otherWeb) == digest(web1) {
		t.Fatal("other tenant bytes", err)
	}
	if code := native("other-reader", "GET", "/helm/reviewed/index.yaml", ""); code != 404 {
		t.Fatal("other tenant saw this tenant's repository", code)
	}

	// Groups: hosted members in order. The first member holding a chart name
	// owns all of its versions; downloads use digest-pinned group locators.
	create := func(key string, body map[string]any) {
		t.Helper()
		file := filepath.Join(f.private, "create-"+key+".json")
		raw, _ := json.Marshal(body)
		if err := os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if code, out := cli("admin", "--method", "POST", "--path", "/api/v1/repositories", "--body-file", file, "--idempotency-key", "helm-group-"+key); code != 200 {
			t.Fatal("create", key, code, string(out))
		}
	}
	createGroup := func(name string, members []string, owners map[string]string) {
		settings := map[string]any{"members": members}
		if owners != nil {
			settings["namespace_owners"] = owners
		}
		create(name, map[string]any{"name": name, "format": "helm-http", "mode": "group", "require_review": false, "settings": settings})
	}
	create("team", map[string]any{"name": "team", "format": "helm-http", "mode": "hosted", "require_review": false})
	teamWeb := pack("reader", "web", "1.0.0", "Team web release", "")
	if code := publish("admin", "team", teamWeb, ""); code != 201 {
		t.Fatal("publish team web", code)
	}
	createGroup("all", []string{"team", "charts"}, nil)
	createGroup("charts-first", []string{"charts", "team"}, nil)
	createGroup("explicit", []string{"team", "charts"}, map[string]string{"web/": "charts"})
	groupDigests := func(user, repo, chart string) []string {
		t.Helper()
		addRepo(user, "reader", repo)
		var out []string
		for _, v := range index(user).Entries[chart] {
			if len(v.URLs) != 1 || v.URLs[0] != "sha256/"+v.Digest+"/"+chart+"-"+v.Version+".tgz" {
				t.Fatal("group locator", repo, v.URLs)
			}
			out = append(out, v.Version+"@"+v.Digest)
		}
		return out
	}
	if got := groupDigests("group-all", "all", "web"); !slices.Equal(got, []string{"1.0.0@" + digest(teamWeb)}) {
		t.Fatal("first member did not own every web version", got)
	}
	if got := groupDigests("group-all", "all", "cache"); !slices.Equal(got, []string{"0.1.0@" + digest(cache)}) {
		t.Fatal("dependency from the second member", got)
	}
	for file, chart := range map[string]string{teamWeb: "web", cache: "cache"} {
		if pulled, err := pull("group-all", chart, ""); err != nil || digest(pulled) != digest(file) {
			t.Fatal("group pull", chart, err)
		}
	}
	consumer := filepath.Join(charts, "group-consumer", "consumer")
	writeChart(consumer, "consumer", "0.1.0", "Group consumer", "dependencies:\n  - name: web\n    version: \">=1.0.0\"\n    repository: "+repoURL("all")+"\n")
	mustHelm("group-all", "dependency", "update", consumer)
	if rendered := mustHelm("group-all", "template", "demo", consumer); !strings.Contains(rendered, "chart: web-1.0.0") || strings.Contains(rendered, "web-2.0.0") {
		t.Fatal("group dependency did not resolve the owning member's release", rendered)
	}
	if got := groupDigests("group-first", "charts-first", "web"); !slices.Equal(got, []string{"2.0.0@" + digest(web2), "1.0.0@" + digest(web1)}) {
		t.Fatal("reordered group ownership", got)
	}
	if got := groupDigests("group-explicit", "explicit", "web"); !slices.Equal(got, []string{"2.0.0@" + digest(web2), "1.0.0@" + digest(web1)}) {
		t.Fatal("explicit namespace owner", got)
	}
	if code := native("admin", "PUT", "/helm/all/charts/web-3.0.0.tgz", web2); code != 405 {
		t.Fatal("group accepted publication", code)
	}
	if code := native("reader", "GET", "/helm/all/sha256/"+digest(web1)+"/web-1.0.0.tgz", ""); code != 409 {
		t.Fatal("group served a lower member's bytes for an owned name", code)
	}
	decide("team", "charts/web-1.0.0.tgz", teamWeb, "denied")
	if got := groupDigests("group-all", "all", "web"); len(got) != 0 {
		t.Fatal("a denied owner release released the name to a lower member", got)
	}
	if code := native("reader", "GET", "/helm/all/sha256/"+digest(teamWeb)+"/web-1.0.0.tgz", ""); code != 403 {
		t.Fatal("denied owner release downloaded through the group", code)
	}
	create("restricted", map[string]any{"name": "restricted", "format": "helm-http", "mode": "hosted", "access": "restricted", "require_review": false})
	secret := pack("reader", "secret", "1.0.0", "Restricted chart", "")
	if code := publish("admin", "restricted", secret, ""); code != 201 {
		t.Fatal("publish restricted", code)
	}
	createGroup("guarded", []string{"charts", "restricted"}, nil)
	if code := native("reader", "GET", "/helm/guarded/index.yaml", ""); code != 403 {
		t.Fatal("group widened access to a restricted member", code)
	}
	grantFile := filepath.Join(f.private, "grant.json")
	if err := os.WriteFile(grantFile, []byte(`{"actor":"reader","read":true,"write":false}`), 0600); err != nil {
		t.Fatal(err)
	}
	if code, out := cli("admin", "--method", "PUT", "--path", "/api/v1/repositories/restricted/grants", "--body-file", grantFile, "--idempotency-key", "helm-grant"); code != 200 {
		t.Fatal("grant", code, string(out))
	}
	if got := groupDigests("group-guarded", "guarded", "secret"); !slices.Equal(got, []string{"1.0.0@" + digest(secret)}) {
		t.Fatal("granted restricted member", got)
	}

	// A restricted repository serves stock helm only once the reader holds a
	// grant on it, and stops when the grant is revoked.
	restrictedBody := filepath.Join(f.private, "restricted.json")
	restrictedRaw, _ := json.Marshal(map[string]any{"name": "charts-restricted", "format": "helm-http", "mode": "hosted", "access": "restricted"})
	if err := os.WriteFile(restrictedBody, restrictedRaw, 0600); err != nil {
		t.Fatal(err)
	}
	if code, out := cli("admin", "--method", "POST", "--path", "/api/v1/repositories", "--body-file", restrictedBody, "--idempotency-key", "helm-restricted"); code != 200 {
		t.Fatal("create restricted Helm repository", code, string(out))
	}
	private := pack("admin", "private", "1.0.0", "Restricted chart", "")
	if code := publish("admin", "charts-restricted", private, ""); code != 201 {
		t.Fatal("publish restricted chart", code)
	}
	grantReader := func(read bool, key string) {
		t.Helper()
		body := filepath.Join(f.private, "grant.json")
		raw, _ := json.Marshal(map[string]any{"actor": "reader", "read": read})
		if err := os.WriteFile(body, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if code, out := cli("admin", "--method", "PUT", "--path", "/api/v1/repositories/charts-restricted/grants", "--body-file", body, "--idempotency-key", key); code != 200 {
			t.Fatal("grant", read, code, string(out))
		}
	}
	if out, err := runHelm("reader", tokens["reader"], "repo", "add", "cratectl", repoURL("charts-restricted"), "--force-update", "--username", "token", "--password-stdin"); err == nil {
		t.Fatal("stock helm added a restricted repository without a grant", out)
	}
	grantReader(true, "helm-grant-read")
	addRepo("reader", "reader", "charts-restricted")
	if got := versions("reader", "private"); !slices.Equal(got, []string{"1.0.0"}) {
		t.Fatal("granted index", got)
	}
	if file, err := pull("reader", "private", "1.0.0"); err != nil || digest(file) != digest(private) {
		t.Fatal("granted pull", err)
	}
	grantReader(false, "helm-grant-revoke")
	if out, err := runHelm("reader", "", "repo", "update", "cratectl"); err == nil &&
		(!strings.Contains(out, "403") || strings.Contains(out, `Successfully got an update from the "cratectl"`)) {
		t.Fatal("a revoked grant refreshed the index", out)
	}
	if code := native("reader", "GET", "/helm/charts-restricted/charts/private-1.0.0.tgz", ""); code == 200 {
		t.Fatal("a revoked grant downloaded a chart", code)
	}
	addRepo("reader", "reader", "charts")

	// Retention keeps each chart's newest version (ADR 0155): a separate
	// worker process executes the approved run, and stock helm neither lists
	// nor pulls a retired version until it is restored.
	retainedBody := filepath.Join(f.private, "retained.json")
	retainedRaw, _ := json.Marshal(map[string]any{"name": "retained", "format": "helm-http", "mode": "hosted"})
	if err := os.WriteFile(retainedBody, retainedRaw, 0600); err != nil {
		t.Fatal(err)
	}
	if code, out := cli("admin", "--method", "POST", "--path", "/api/v1/repositories", "--body-file", retainedBody, "--idempotency-key", "helm-retained"); code != 200 {
		t.Fatal("create retained Helm repository", code, string(out))
	}
	keepers := map[string]string{}
	for _, version := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		keepers[version] = pack("admin", "keeper", version, "Retained chart "+version, "")
		if code := publish("admin", "retained", keepers[version], ""); code != 201 {
			t.Fatal("publish keeper", version, code)
		}
	}
	// A hold on 1.0.0 protects it from retention and from deletion until it
	// is released.
	keeperState := func(path string) store.ArtifactState {
		t.Helper()
		code, out := cli("admin", "--method", "GET", "--path", "/api/v1/repositories/retained/artifacts/lifecycle?path="+path)
		var state store.ArtifactState
		if code != 200 || json.Unmarshal(out, &state) != nil {
			t.Fatal("lifecycle state", path, code, string(out))
		}
		return state
	}
	keeperLifecycle := func(version, action string) int {
		t.Helper()
		path := "charts/keeper-" + version + ".tgz"
		body := filepath.Join(f.private, "keeper-lifecycle.json")
		raw, _ := json.Marshal(store.ArtifactStateRequest{Path: path, Digest: digest(keepers[version]), Action: action, ExpectedRevision: keeperState(path).Revision, Reason: "Helm chart " + action})
		if err := os.WriteFile(body, raw, 0600); err != nil {
			t.Fatal(err)
		}
		code, _ := cli("admin", "--method", "PUT", "--path", "/api/v1/repositories/retained/artifacts/lifecycle", "--body-file", body, "--idempotency-key", "keeper-"+version+"-"+action)
		return code
	}
	if code := keeperLifecycle("1.0.0", "hold"); code != 200 || !keeperState("charts/keeper-1.0.0.tgz").Held {
		t.Fatal("hold keeper 1.0.0", code)
	}
	items, progress := retainNewestThroughProcesses(f, tenant, "retained", 1)
	for version, status := range map[string]string{"1.0.0": "held", "1.1.0": "eligible", "2.0.0": "newest"} {
		if items["charts/keeper-"+version+".tgz"].Status != status {
			t.Fatal("chart retention plan", version, items)
		}
	}
	if progress["retired"] != float64(1) {
		t.Fatal("chart retention", progress)
	}
	addRepo("reader", "reader", "retained")
	if got := versions("reader", "keeper"); !slices.Equal(got, []string{"2.0.0", "1.0.0"}) {
		t.Fatal("index after retention", got)
	}
	if out, err := pull("reader", "keeper", "1.1.0"); err == nil {
		t.Fatal("stock helm pulled a retired chart", out)
	}
	if file, err := pull("reader", "keeper", "1.0.0"); err != nil || digest(file) != digest(keepers["1.0.0"]) {
		t.Fatal("a held chart", err)
	}
	if code := keeperLifecycle("1.0.0", "delete"); code != 409 || keeperState("charts/keeper-1.0.0.tgz").Deleted {
		t.Fatal("a held chart was deleted", code)
	}
	if code := keeperLifecycle("1.0.0", "release_hold"); code != 200 || keeperState("charts/keeper-1.0.0.tgz").Held {
		t.Fatal("release the hold on keeper 1.0.0", code)
	}
	if code := keeperLifecycle("1.0.0", "delete"); code != 200 {
		t.Fatal("delete keeper 1.0.0 after its hold was released", code)
	}
	if got := versions("reader", "keeper"); !slices.Equal(got, []string{"2.0.0"}) {
		t.Fatal("index after deleting the released chart", got)
	}
	restoreThroughProcesses(f, "retained", items["charts/keeper-1.1.0.tgz"])
	if got := versions("reader", "keeper"); !slices.Equal(got, []string{"2.0.0", "1.1.0"}) {
		t.Fatal("index after restore", got)
	}
	if file, err := pull("reader", "keeper", "1.1.0"); err != nil || digest(file) != digest(keepers["1.1.0"]) {
		t.Fatal("a restored chart", err)
	}
	addRepo("reader", "reader", "charts")

	// Revocation ends consumption with the configured credential.
	if err := store.Revoke(ctx, f.database.OwnerDSN, tokens["reader"]); err != nil {
		t.Fatal(err)
	}
	// Helm 4 exits nonzero when a named repository fails to update; Helm 3
	// reports the failure and exits zero. Either way the index must not refresh.
	if out, err := runHelm("reader", "", "repo", "update", "cratectl"); err == nil &&
		(!strings.Contains(out, "401 Unauthorized") || strings.Contains(out, `Successfully got an update from the "cratectl"`)) {
		t.Fatal("revoked credential refreshed the index", out)
	}
	if code := native("reader", "GET", "/helm/charts/charts/web-1.0.0.tgz", ""); code != 401 {
		t.Fatal("revoked credential downloaded a chart", code)
	}
}
