//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

type searchHit struct {
	Repository string `json:"repository"`
	Path       string `json:"path"`
	Digest     string `json:"digest"`
}

// Stock curl searches generic packages in hosted, cached proxy and ordered
// group repositories served by a real cratectld process. A group lists the
// reference its live pull order serves from local state; a path whose
// preferred proxy member could fetch different bytes is not listed from a
// lower member. Equal coordinates in another tenant stay separate.
func TestGenericSearchWithStockCurlAcrossHostedProxyGroupAndTenants(t *testing.T) {
	const tenant, other = "generic-search", "generic-search-other"
	f := newReclaimProcesses(t, tenant)
	ctx := context.Background()
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	otherToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Provision(ctx, f.database.OwnerDSN, other, "operator", "admin", otherToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	tokenFile := map[string]string{tenant: f.adminFile, other: filepath.Join(f.private, "other.token")}
	if err = os.WriteFile(tokenFile[other], []byte(otherToken+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp6", "[::1]:38443")
	if err != nil {
		t.Fatal("owned IPv6 loopback origin listener:", err)
	}
	var originCalls atomic.Int32
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originCalls.Add(1)
		w.Header().Set("Cache-Control", "max-age=600")
		_, _ = w.Write([]byte("origin bytes for " + r.URL.Path))
	})}}
	origin.Start()
	defer origin.Close()

	db, err := store.Open(ctx, f.database.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	identity, err := db.Authenticate(ctx, f.admin)
	if err != nil {
		t.Fatal(err)
	}
	mirror := store.Repository{Name: "mirror", Format: "generic", Mode: "proxy", Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: "http://[::1]:38443/origin/", Networks: []string{"::1/128"}}, Cache: store.CacheSettings{FreshSeconds: 600}}}
	if err = db.Tx(ctx, identity, true, func(tx pgx.Tx) error { return store.CreateRepository(ctx, tx, identity, mirror) }); err != nil {
		t.Fatal(err)
	}
	f.serve("cratectld-search")
	for _, r := range []store.Repository{{Name: "files", Format: "generic", Mode: "hosted"}, {Name: "all", Format: "generic", Mode: "group", Settings: store.RepositorySettings{Members: []string{"files", "mirror"}}}, {Name: "mirror-first", Format: "generic", Mode: "group", Settings: store.RepositorySettings{Members: []string{"mirror", "files"}}}} {
		if code, raw := f.request("POST", "/api/v1/repositories", "cli-search-"+r.Name, r); code != 0 {
			t.Fatal("CLI repository creation", r.Name, string(raw))
		}
	}
	run := func(token string, args ...string) (int, []byte) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(curl, append([]string{"--silent", "--show-error", "--noproxy", "*", "--max-time", "15", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + token}, args...)...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + f.private}, f.private, &out, os.Stderr
		if err := cmd.Run(); err != nil {
			t.Fatal("curl failed", args, err)
		}
		body := out.Bytes()
		n := bytes.LastIndexByte(body, '\n')
		code, err := json.Number(string(body[n+1:])).Int64()
		if err != nil {
			t.Fatal("curl status", string(body[n+1:]))
		}
		return int(code), body[:n]
	}
	// curl reads the authorization header from a private file.
	headers := map[string]string{}
	for t2, file := range tokenFile {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		headers[t2] = filepath.Join(f.private, t2+".header")
		if err = os.WriteFile(headers[t2], []byte("Authorization: Bearer "+string(bytes.TrimSpace(raw))+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	upload := func(t2, repo, path string, body []byte) string {
		t.Helper()
		file := filepath.Join(f.private, "upload.bin")
		if err := os.WriteFile(file, body, 0600); err != nil {
			t.Fatal(err)
		}
		if code, raw := run(headers[t2], "--upload-file", file, reclaimPublicURL+"/r/"+repo+"/"+path); code/100 != 2 {
			t.Fatal("curl publish", t2, repo, path, code, string(raw))
		}
		return crypt.Digest(body)
	}
	search := func(t2, repo, q string) []searchHit {
		t.Helper()
		code, raw := run(headers[t2], "--get", "--data-urlencode", "q="+q, "--data-urlencode", "limit=50", reclaimPublicURL+"/api/v1/repositories/"+repo+"/artifacts")
		var page struct {
			Items []searchHit `json:"items"`
		}
		if code != 200 || json.Unmarshal(raw, &page) != nil {
			t.Fatal("curl search", t2, repo, q, code, string(raw))
		}
		return page.Items
	}
	paths := func(hits []searchHit) []string {
		out := []string{}
		for _, h := range hits {
			out = append(out, h.Path+"@"+h.Repository+"@"+h.Digest[:12])
		}
		slices.Sort(out)
		return out
	}

	app1 := upload(tenant, "files", "acme/app/1.0/app-1.0.tar", bytes.Repeat([]byte("app one "), 200))
	app2 := upload(tenant, "files", "acme/app/2.0/app-2.0.tar", bytes.Repeat([]byte("app two "), 300))
	lib := upload(tenant, "files", "acme/lib/1.0/lib-1.0.tar", []byte("hosted dependency"))
	// The other tenant publishes different bytes at the same coordinate.
	repository := filepath.Join(f.private, "other-repository.json")
	if err = os.WriteFile(repository, []byte(`{"name":"files","format":"generic","mode":"hosted"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if code, raw := run(headers[other], "--header", "Content-Type: application/json", "--header", "Idempotency-Key: curl-other-files", "--data-binary", "@"+repository, reclaimPublicURL+"/api/v1/repositories"); code != 201 {
		t.Fatal("curl repository creation in the other tenant", code, string(raw))
	}
	otherApp := upload(other, "files", "acme/app/1.0/app-1.0.tar", []byte("another tenant's bytes at the same coordinate"))
	// Cache two proxy paths through stock curl: one the group also has hosted.
	for _, p := range []string{"acme/lib/1.0/lib-1.0.tar", "acme/tool/3.0/tool-3.0.tar"} {
		if code, raw := run(headers[tenant], reclaimPublicURL+"/r/mirror/"+p); code != 200 || !bytes.Equal(raw, []byte("origin bytes for /origin/"+p)) {
			t.Fatal("curl proxy fill", p, code, string(raw))
		}
	}
	tool := crypt.Digest([]byte("origin bytes for /origin/acme/tool/3.0/tool-3.0.tar"))
	cachedLib := crypt.Digest([]byte("origin bytes for /origin/acme/lib/1.0/lib-1.0.tar"))
	fills := originCalls.Load()
	inspect := func(t2, group, path string, status int, member, digest string) {
		t.Helper()
		code, raw := run(headers[t2], "--get", "--data-urlencode", "path="+path, reclaimPublicURL+"/api/v1/repositories/"+group+"/artifacts/reference")
		var hit searchHit
		if code != status || (code == 200 && (json.Unmarshal(raw, &hit) != nil || hit.Path != path || hit.Repository != member || hit.Digest != digest)) {
			t.Fatal("group reference differs from current search", group, path, code, hit)
		}
	}

	if got, want := paths(search(tenant, "files", "app")), []string{"acme/app/1.0/app-1.0.tar@files@" + app1[:12], "acme/app/2.0/app-2.0.tar@files@" + app2[:12]}; !slices.Equal(got, want) {
		t.Fatal("hosted search", got, want)
	}
	if got, want := paths(search(tenant, "mirror", "ACME/")), []string{"acme/lib/1.0/lib-1.0.tar@mirror@" + cachedLib[:12], "acme/tool/3.0/tool-3.0.tar@mirror@" + tool[:12]}; !slices.Equal(got, want) {
		t.Fatal("cached proxy search", got, want)
	}
	// The group serves the hosted dependency first and the tool from the proxy.
	if got, want := paths(search(tenant, "all", "acme")), []string{"acme/app/1.0/app-1.0.tar@files@" + app1[:12], "acme/app/2.0/app-2.0.tar@files@" + app2[:12], "acme/lib/1.0/lib-1.0.tar@files@" + lib[:12], "acme/tool/3.0/tool-3.0.tar@mirror@" + tool[:12]}; !slices.Equal(got, want) {
		t.Fatal("ordered group search", got, want)
	}
	if got, want := paths(search(tenant, "mirror-first", "lib")), []string{"acme/lib/1.0/lib-1.0.tar@mirror@" + cachedLib[:12]}; !slices.Equal(got, want) {
		t.Fatal("proxy-first group search", got, want)
	}
	const dependency = "acme/lib/1.0/lib-1.0.tar"
	inspect(tenant, "all", dependency, 200, "files", lib)
	inspect(tenant, "mirror-first", dependency, 200, "mirror", cachedLib)
	inspect(tenant, "mirror-first", "acme/app/1.0/app-1.0.tar", 404, "", "")
	inspect(other, "all", dependency, 404, "", "")
	// Each listed digest is what the group serves to curl.
	if code, raw := run(headers[tenant], reclaimPublicURL+"/r/all/acme/lib/1.0/lib-1.0.tar"); code != 200 || crypt.Digest(raw) != lib {
		t.Fatal("group read differs from its search result", code)
	}
	// When the preferred proxy's cached copy is stale, a read would revalidate
	// upstream; search must not list the lower member's bytes instead.
	owner, err := pgx.Connect(ctx, f.database.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	tx, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('cratectl.tenant',$1,true)`, tenant); err == nil {
		_, err = tx.Exec(ctx, `UPDATE cratectl.retrievals SET fresh_until=clock_timestamp()-interval '1 second' WHERE repository='mirror' AND path='acme/lib/1.0/lib-1.0.tar'`)
	}
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		t.Fatal(err)
	}
	if got := search(tenant, "mirror-first", "lib"); len(got) != 0 {
		t.Fatal("a stale preferred proxy let search attribute the path to a lower member", got)
	}
	inspect(tenant, "mirror-first", dependency, 404, "", "")
	inspect(tenant, "all", dependency, 200, "files", lib)
	if originCalls.Load() != fills {
		t.Fatal("group discovery contacted the origin")
	}
	if got, want := paths(search(tenant, "all", "lib")), []string{"acme/lib/1.0/lib-1.0.tar@files@" + lib[:12]}; !slices.Equal(got, want) {
		t.Fatal("hosted-first group search after proxy expiry", got, want)
	}
	// Equal coordinates in another tenant are isolated.
	if got, want := paths(search(other, "files", "app")), []string{"acme/app/1.0/app-1.0.tar@files@" + otherApp[:12]}; !slices.Equal(got, want) {
		t.Fatal("other tenant search", got, want)
	}
	if code, _ := run(headers[other], reclaimPublicURL+"/api/v1/repositories/all/artifacts?q=acme"); code != 404 {
		t.Fatal("another tenant reached this tenant's group", code)
	}
}
