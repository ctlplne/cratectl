// SPDX-License-Identifier: BUSL-1.1
package upstream

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"testing"
)

func TestDestinationAndCredentialBoundary(t *testing.T) {
	leaked := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked = true }))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer configured-private-token" {
			t.Error("configured credential missing")
		}
		if strings.HasSuffix(r.URL.Path, "redirect") {
			http.Redirect(w, r, other.URL+"/sink", 302)
			return
		}
		io.WriteString(w, "exact bytes")
	}))
	defer origin.Close()
	e, err := New(Config{URL: origin.URL + "/base/", Networks: []string{"127.0.0.1/32"}}, "configured-private-token", "127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	response, err := e.Get(context.Background(), "pkg/file", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || string(b) != "exact bytes" {
		t.Fatal("wrong response")
	}
	if _, err = e.Get(context.Background(), "redirect", nil); err == nil {
		t.Fatal("cross-authority redirect accepted")
	}
	if leaked {
		t.Fatal("credential reached another authority")
	}
	denied, err := New(Config{URL: origin.URL + "/base/", Networks: []string{"192.0.2.0/24"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	defer denied.Close()
	if _, err = denied.Get(context.Background(), "pkg/file", nil); err == nil {
		t.Fatal("unauthorized destination dialed")
	}
	for _, p := range []string{"../escape", "x/../escape", "/absolute", "x%2f..%2fsecret", "x\\secret", "x?query"} {
		if _, err = e.Get(context.Background(), p, nil); err == nil {
			t.Fatalf("accepted ambiguous path %q", p)
		}
	}
}
func TestConfiguration(t *testing.T) {
	for _, cfg := range []Config{{URL: "https://example.com/"}, {URL: "http://example.com/", Networks: []string{"0.0.0.0/0"}}, {URL: "https://user:secret@example.com/", Networks: []string{"0.0.0.0/0"}}, {URL: "https://example.com/?secret=x", Networks: []string{"0.0.0.0/0"}}} {
		if _, err := New(cfg, ""); err == nil {
			t.Fatal("unsafe configuration accepted")
		}
	}
}

func TestScopedPackageEncodingAndPinnedURL(t *testing.T) {
	var uri string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { uri = r.RequestURI; io.WriteString(w, "fixture") }))
	defer origin.Close()
	e, err := New(Config{URL: origin.URL + "/base/", Networks: []string{"127.0.0.1/32"}}, "", "127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	r, err := e.GetPackage(context.Background(), "@scope/pkg", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if !strings.Contains(strings.ToLower(uri), "%2f") {
		t.Fatal("scoped package separator was not encoded", uri)
	}
	for _, raw := range []string{origin.URL + "/outside/pkg.tgz", origin.URL + "/base/%2e%2e/escape", origin.URL + "/base/%252e%252e/escape", origin.URL + "/base/pkg.tgz?credential=private"} {
		if e.AllowsURL(raw) {
			t.Fatal("unapproved complete URL accepted", raw)
		}
		if _, err = e.GetURL(context.Background(), raw, nil); err == nil {
			t.Fatal("unapproved URL fetched")
		}
	}
	if !e.AllowsURL(origin.URL + "/base/@scope%2Fpkg/file.tgz") {
		t.Fatal("canonical encoded scope rejected")
	}
}

func TestOperatorNetworkCeilingAndRebinding(t *testing.T) {
	hits := 0
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; io.WriteString(w, "owned fixture") }))
	defer origin.Close()
	cfg := Config{URL: origin.URL + "/base/", Networks: []string{"0.0.0.0/0"}}
	denied, e := New(cfg, "")
	if e != nil {
		t.Fatal(e)
	}
	defer denied.Close()
	if _, e = denied.Get(context.Background(), "file", nil); e == nil {
		t.Fatal("tenant network authorization exceeded operator private-network ceiling")
	}
	approved, e := New(cfg, "", "127.0.0.1/32")
	if e != nil {
		t.Fatal(e)
	}
	defer approved.Close()
	// A pooled connection remains bound to its already approved IP. Force a new
	// dial here to test rebinding rather than racing connection-pool cleanup.
	approved.transport.DisableKeepAlives = true
	r, e := approved.Get(context.Background(), "file", nil)
	if e != nil {
		t.Fatal(e)
	}
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
	approved.Close()
	approved.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	}
	if _, e = approved.Get(context.Background(), "file", nil); e == nil {
		t.Fatal("DNS rebinding escaped network ceiling")
	}
	if hits != 1 {
		t.Fatal("unexpected upstream request count")
	}
}
func FuzzUpstreamPath(f *testing.F) {
	for _, p := range []string{"package/file.jar", "../escape", "x%2f..", "x?query", "x\\file"} {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if SafePath(p) {
			u := url.URL{Scheme: "https", Host: "registry.invalid", Path: "/approved/" + p}
			parsed, e := url.Parse(u.String())
			if e != nil || parsed.Host != "registry.invalid" || !strings.HasPrefix(path.Clean(parsed.Path), "/approved/") || parsed.RawQuery != "" || parsed.Fragment != "" {
				t.Fatal("path escaped its authority")
			}
		}
	})
}

func TestConfiguredBasicAuthentication(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || user != "fixture-user" || password != "fixture-password" {
			t.Error("configured Basic authentication mismatch")
		}
		io.WriteString(w, "fixture")
	}))
	defer origin.Close()
	endpoint, e := New(Config{URL: origin.URL + "/", Networks: []string{"127.0.0.1/32"}, Authentication: "basic"}, "fixture-user:fixture-password", "127.0.0.1/32")
	if e != nil {
		t.Fatal(e)
	}
	defer endpoint.Close()
	r, e := endpoint.Get(context.Background(), "file", nil)
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
}

// Galaxy NG and Automation Hub accept only "Authorization: Token"; the
// token scheme sends exactly that and refuses credentials with spaces.
func TestTokenSchemeSendsGalaxyTokenAuthorization(t *testing.T) {
	var seen string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get("Authorization")
		io.WriteString(w, "{}")
	}))
	defer origin.Close()
	config := Config{URL: origin.URL + "/api/", Networks: []string{"127.0.0.1/32"}, Authentication: "token"}
	e, err := New(config, "0123abcd", "127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	response, err := e.Get(context.Background(), "v3/collections", nil)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if seen != "Token 0123abcd" {
		t.Fatal("token scheme header", seen)
	}
	if _, err := New(config, "two words", "127.0.0.1/32"); err == nil {
		t.Fatal("token credential with a space accepted")
	}
}

func TestPageQueryIsChosenByTheEndpoint(t *testing.T) {
	var seen []string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.RequestURI())
		switch r.URL.RawQuery {
		case "limit=1&offset=3":
			if r.URL.Path == "/base/list/" {
				http.Redirect(w, r, "/base/moved/list/?limit=1&offset=3", 302)
				return
			}
		case "limit=1&offset=1":
			http.Redirect(w, r, "/base/list/?limit=1&offset=2", 302)
			return
		case "limit=1&offset=4":
			http.Redirect(w, r, "/elsewhere/list/?limit=1&offset=4", 302)
			return
		}
		io.WriteString(w, "page")
	}))
	defer origin.Close()
	e, err := New(Config{URL: origin.URL + "/base/", Networks: []string{"127.0.0.1/32"}}, "", "127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	response, err := e.GetPage(context.Background(), "list", 100, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if len(seen) != 1 || seen[0] != "/base/list/?limit=100&offset=0" {
		t.Fatal("page request", seen)
	}
	// A redirect carrying another query is refused, so a source cannot
	// choose one; one inside the endpoint that keeps the query is followed.
	if _, err := e.GetPage(context.Background(), "list", 1, 1, nil); err == nil {
		t.Fatal("redirect with a query followed")
	}
	seen = nil
	if response, err := e.GetPage(context.Background(), "list", 1, 3, nil); err != nil || len(seen) != 2 || seen[1] != "/base/moved/list/?limit=1&offset=3" {
		t.Fatal("redirect keeping the page query", seen, err)
	} else {
		response.Body.Close()
	}
	if _, err := e.GetPage(context.Background(), "list", 1, 4, nil); err == nil {
		t.Fatal("redirect outside the endpoint followed")
	}
	for _, bad := range []struct {
		p             string
		limit, offset int
	}{{"list?x=1", 1, 0}, {"../list", 1, 0}, {"list", 0, 0}, {"list", 1001, 0}, {"list", 1, -1}} {
		if _, err := e.GetPage(context.Background(), bad.p, bad.limit, bad.offset, nil); err == nil {
			t.Fatal("accepted page request", bad)
		}
	}
}

// A skills query reaches only the configured source with allowed keys and
// the configured credential; other keys are refused before a request is
// sent, and a redirect is not followed.
func TestSkillsQueryStaysWithTheSource(t *testing.T) {
	var seen []string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.RequestURI+" "+r.Header.Get("Authorization"))
		if r.URL.Query().Get("slug") == "moved" {
			http.Redirect(w, r, "/base/api/v1/download?slug=other", http.StatusFound)
			return
		}
		io.WriteString(w, "zip")
	}))
	defer origin.Close()
	e, err := New(Config{URL: origin.URL + "/base/", Networks: []string{"127.0.0.1/32"}}, "configured-private-token", "127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	response, err := e.GetQuery(context.Background(), "api/v1/download", url.Values{"slug": {"weather"}, "version": {"1.2.0-beta.1+build"}})
	if err != nil || response.StatusCode != 200 {
		t.Fatal(err)
	}
	response.Body.Close()
	if len(seen) != 1 || seen[0] != "/base/api/v1/download?slug=weather&version=1.2.0-beta.1%2Bbuild Bearer configured-private-token" {
		t.Fatal(seen)
	}
	if _, err := e.GetQuery(context.Background(), "api/v1/download", url.Values{"owner": {"x"}}); err == nil {
		t.Error("sent an unlisted query key")
	}
	if response, err := e.GetQuery(context.Background(), "api/v1/download", url.Values{"slug": {"moved"}}); err == nil {
		response.Body.Close()
		t.Error("followed a redirect")
	}
	if len(seen) != 2 {
		t.Fatal("a refused query reached the source", seen)
	}
}

func TestAnExplicitDefaultPortIsTheSameAuthority(t *testing.T) {
	for _, c := range []struct {
		base, raw string
		want      bool
	}{
		{"https://supermarket.example.test/", "https://supermarket.example.test:443/api/v1/cookbooks/apt/download", true},
		{"https://supermarket.example.test:443/", "https://supermarket.example.test/api/v1/cookbooks/apt/download", true},
		{"http://127.0.0.1/", "http://127.0.0.1:80/files/a.tgz", true},
		{"http://127.0.0.1/", "http://127.0.0.1:8080/files/a.tgz", false},
		{"https://supermarket.example.test/", "https://supermarket.example.test:4430/api/v1/cookbooks/apt/download", false},
		{"https://supermarket.example.test/", "https://supermarket.example.test:8443/api/v1/cookbooks/apt/download", false},
		{"https://supermarket.example.test/", "http://supermarket.example.test:443/api/v1/cookbooks/apt/download", false},
		{"https://supermarket.example.test/", "https://other.example.test:443/api/v1/cookbooks/apt/download", false},
	} {
		e, err := New(Config{URL: c.base, Networks: []string{"0.0.0.0/0"}}, "")
		if err != nil {
			t.Fatal(err)
		}
		if got := e.AllowsURL(c.raw); got != c.want {
			t.Fatal("AllowsURL", c.base, c.raw, got)
		}
		if got := e.RegistryDeliveryPriority(c.raw) > 0; got != c.want {
			t.Fatal("RegistryDeliveryPriority", c.base, c.raw, got)
		}
		e.Close()
	}
}

// Upstream requests name cratectl rather than Go's default client, which
// registries throttle.
func TestUpstreamRequestsNameCratectl(t *testing.T) {
	var seen string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.UserAgent()
		io.WriteString(w, "fixture")
	}))
	defer origin.Close()
	endpoint, e := New(Config{URL: origin.URL + "/", Networks: []string{"127.0.0.1/32"}}, "", "127.0.0.1/32")
	if e != nil {
		t.Fatal(e)
	}
	defer endpoint.Close()
	r, e := endpoint.Get(context.Background(), "file", nil)
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	if seen != UserAgent {
		t.Fatal("upstream User-Agent", seen)
	}
}

// A redirect to another authority is followed only into a configured
// redirect source, without the source's credential.
func TestRedirectsReachOnlyConfiguredRedirectSources(t *testing.T) {
	var forwarded string
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded = r.Header.Get("Authorization")
		io.WriteString(w, "mirrored")
	}))
	defer mirror.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := mirror.URL + "/cdn/" + strings.TrimPrefix(r.URL.Path, "/specs/")
		if r.URL.Path == "/specs/outside" {
			target = mirror.URL + "/elsewhere/outside"
		}
		http.Redirect(w, r, target, http.StatusMovedPermanently)
	}))
	defer origin.Close()
	get := func(redirects []string, p string) (string, error) {
		endpoint, err := New(Config{URL: origin.URL + "/specs/", Networks: []string{"127.0.0.1/32"}, RedirectSources: redirects}, "fixture-token", "127.0.0.1/32")
		if err != nil {
			return "", err
		}
		defer endpoint.Close()
		r, err := endpoint.Get(context.Background(), p, nil)
		if err != nil {
			return "", err
		}
		defer r.Body.Close()
		body, err := io.ReadAll(r.Body)
		return string(body), err
	}
	if _, err := get(nil, "pod.json"); !errors.Is(err, ErrRedirect) {
		t.Fatal("followed a redirect to another authority without a redirect source", err)
	}
	if body, err := get([]string{mirror.URL + "/cdn/"}, "pod.json"); err != nil || body != "mirrored" || forwarded != "" {
		t.Fatal("redirect into a redirect source", body, err, forwarded)
	}
	if _, err := get([]string{mirror.URL + "/cdn/"}, "outside"); !errors.Is(err, ErrRedirect) {
		t.Fatal("followed a redirect outside the redirect source's path", err)
	}
	for _, bad := range []string{"https://cdn.example.test/cdn", "ftp://cdn.example.test/", "https://user@cdn.example.test/", "https://cdn.example.test/a/../b/", "http://cdn.example.test/"} {
		if _, err := New(Config{URL: origin.URL + "/", Networks: []string{"127.0.0.1/32"}, RedirectSources: []string{bad}}, ""); err == nil {
			t.Fatal("accepted the redirect source", bad)
		}
	}
}

func TestGitLFSLocksSendsOnlyTheListingQueryToLocks(t *testing.T) {
	leaked := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked = true }))
	defer other.Close()
	var seen []string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer configured-private-token" || r.Header.Get("Accept") != "application/vnd.git-lfs+json" {
			t.Error("credential or media type missing", r.Header)
		}
		seen = append(seen, r.URL.Path+"?"+r.URL.RawQuery)
		if r.URL.Query().Get("path") == "redirect" {
			http.Redirect(w, r, other.URL+"/sink", 302)
			return
		}
		io.WriteString(w, `{"locks":[]}`)
	}))
	defer origin.Close()
	e, err := New(Config{URL: origin.URL + "/team/assets.git/info/lfs/", Networks: []string{"127.0.0.1/32"}}, "configured-private-token", "127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	response, err := e.GetGitLFSLocks(context.Background(), url.Values{"path": {"art/model one.bin"}, "id": {"7"}, "cursor": {"c"}, "limit": {"50"}, "refspec": {"refs/heads/main"}}, "application/vnd.git-lfs+json")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if len(seen) != 1 || seen[0] != "/team/assets.git/info/lfs/locks?cursor=c&id=7&limit=50&path=art%2Fmodel+one.bin&refspec=refs%2Fheads%2Fmain" {
		t.Fatal("lock listing request", seen)
	}
	if _, err = e.GetGitLFSLocks(context.Background(), url.Values{"path": {"redirect"}}, "application/vnd.git-lfs+json"); err == nil || leaked {
		t.Fatal("a redirected listing was followed", err, leaked)
	}
	for _, query := range []url.Values{{"q": {"x"}}, {"path": {"a", "b"}}, {"path": {"line\nbreak"}}, {"path": {strings.Repeat("x", 2049)}}, {"id": {"\xff"}}} {
		if _, err = e.GetGitLFSLocks(context.Background(), query, "application/vnd.git-lfs+json"); !errors.Is(err, ErrPath) {
			t.Fatal("an unbounded listing query was sent", query, err)
		}
	}
	if len(seen) != 2 {
		t.Fatal("refused queries reached the remote", seen)
	}
}

func TestNuGetSearchSendsOnlyTheClientQueryToTheExactResource(t *testing.T) {
	leaked := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked = true }))
	defer other.Close()
	var seen []string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer configured-private-token" {
			t.Error("configured credential missing")
		}
		seen = append(seen, r.URL.Path+"?"+r.URL.RawQuery)
		if r.URL.Query().Get("q") == "redirect" {
			http.Redirect(w, r, other.URL+"/sink", 302)
			return
		}
		io.WriteString(w, `{"totalHits":0,"data":[]}`)
	}))
	defer origin.Close()
	e, err := New(Config{URL: origin.URL + "/v3/query", Networks: []string{"127.0.0.1/32"}}, "configured-private-token", "127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	response, err := e.GetNuGetSearch(context.Background(), url.Values{"q": {"words & more"}, "skip": {"0"}, "take": {"20"}, "prerelease": {"false"}, "semVerLevel": {"2.0.0"}})
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if len(seen) != 1 || seen[0] != "/v3/query?prerelease=false&q=words+%26+more&semVerLevel=2.0.0&skip=0&take=20" {
		t.Fatal("search request", seen)
	}
	if _, err = e.GetNuGetSearch(context.Background(), url.Values{"q": {"redirect"}}); err == nil || leaked {
		t.Fatal("a redirected search was followed", err, leaked)
	}
	for _, query := range []url.Values{{"other": {"x"}}, {"q": {"a", "b"}}, {"q": {"line\nbreak"}}, {"q": {strings.Repeat("x", 513)}}, {"q": {"\xff"}}} {
		if _, err = e.GetNuGetSearch(context.Background(), query); !errors.Is(err, ErrPath) {
			t.Fatal("an unbounded search query was sent", query, err)
		}
	}
	if len(seen) != 2 {
		t.Fatal("refused queries reached the resource", seen)
	}
}
