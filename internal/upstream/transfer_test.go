// SPDX-License-Identifier: BUSL-1.1
package upstream

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// A batch POST carries the endpoint's credential and refuses redirects; an
// action GET carries the action's headers, replaces the credential with the
// action's Authorization, and stays inside the endpoint's path and query
// permission.
func TestPostJSONAndTransferActions(t *testing.T) {
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.RequestURI()+" auth="+r.Header.Get("Authorization")+" x="+r.Header.Get("X-Action")+" ct="+r.Header.Get("Content-Type"))
		switch r.URL.Path {
		case "/lfs/objects/batch":
			body, _ := io.ReadAll(r.Body)
			_, _ = w.Write(body)
		case "/lfs/moved":
			http.Redirect(w, r, "/lfs/objects/batch", http.StatusTemporaryRedirect)
		default:
			_, _ = io.WriteString(w, "object")
		}
	}))
	defer server.Close()
	config := Config{URL: server.URL + "/lfs/", Networks: []string{"127.0.0.1/32"}}
	e, err := New(config, "origin-secret", "127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx := context.Background()
	const media = "application/vnd.git-lfs+json"
	response, err := e.PostJSON(ctx, "objects/batch", []byte(`{"operation":"download"}`), media)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if string(body) != `{"operation":"download"}` || seen[0] != "POST /lfs/objects/batch auth=Bearer origin-secret x= ct="+media {
		t.Fatal("batch request", seen, string(body))
	}
	if _, err := e.PostJSON(ctx, "moved", []byte(`{}`), media); err == nil {
		t.Fatal("batch POST followed a redirect")
	}
	for _, bad := range []struct {
		p, media string
		size     int
	}{{"../batch", media, 2}, {"objects/batch", media + "; charset=x", 2}, {"objects/batch", media, MaxPostBytes + 1}} {
		if _, err := e.PostJSON(ctx, bad.p, make([]byte, bad.size), bad.media); err != ErrPath {
			t.Fatal("accepted", bad.p, bad.media, bad.size, err)
		}
	}

	seen = nil
	response, err = e.GetAction(ctx, server.URL+"/lfs/objects/aa", http.Header{"X-Action": {"one"}, "Authorization": {"RemoteAuth action"}})
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if seen[0] != "GET /lfs/objects/aa auth=RemoteAuth action x=one ct=" {
		t.Fatal("action replaced credential", seen)
	}
	response, err = e.GetAction(ctx, server.URL+"/lfs/objects/bb", nil)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if seen[1] != "GET /lfs/objects/bb auth=Bearer origin-secret x= ct=" {
		t.Fatal("action without its own Authorization", seen)
	}
	response, err = e.GetAction(ctx, server.URL+"/lfs/moved", nil)
	if err != nil || response.StatusCode != http.StatusTemporaryRedirect {
		t.Fatal("action followed a redirect", err)
	}
	response.Body.Close()
	refused := []struct {
		raw    string
		header http.Header
	}{
		{server.URL + "/elsewhere/object", nil},
		{server.URL + "/lfs/object?X-Signature=1", nil},
		{strings.Replace(server.URL, "127.0.0.1", "localhost", 1) + "/lfs/object", nil},
		{server.URL + "/lfs/object", http.Header{"Host": {"other"}}},
		{server.URL + "/lfs/object", http.Header{"Cookie": {"a=b"}}},
		{server.URL + "/lfs/object", http.Header{"Range": {"bytes=0-1"}}},
		{server.URL + "/lfs/object", http.Header{"X-Bad": {"a\r\nb"}}},
		{server.URL + "/lfs/object", http.Header{"Bad Name": {"a"}}},
		{server.URL + "/lfs/object", http.Header{"X-Two": {"a", "b"}}},
		{server.URL + "/lfs/object", http.Header{"X-Long": {strings.Repeat("a", maxActionHeaderBytes)}}},
	}
	for _, c := range refused {
		if _, err := e.GetAction(ctx, c.raw, c.header); err != ErrDestination {
			t.Fatal("accepted action", c.raw, c.header, err)
		}
	}
	many := http.Header{}
	for _, name := range strings.Split("A B C D E F G H I J K L M N O P Q", " ") {
		many.Set("X-"+name, "v")
	}
	if _, err := e.GetAction(ctx, server.URL+"/lfs/object", many); err != ErrDestination {
		t.Fatal("accepted too many action headers", err)
	}
	if len(seen) != 3 {
		t.Fatal("a refused action reached the network", seen)
	}

	config.AllowSignedQuery = true
	signed, err := New(config, "", "127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	defer signed.Close()
	response, err = signed.GetAction(ctx, server.URL+"/lfs/object?X-Signature=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if seen[3] != "GET /lfs/object?X-Signature=1 auth= x= ct=" {
		t.Fatal("signed action", seen)
	}
}

// A replication query carries only bounded after, limit and path values and
// follows no redirect.
func TestGetQueryBoundsReplicationRequests(t *testing.T) {
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.RequestURI()+" "+r.Header.Get("Authorization"))
		if r.URL.Path == "/feed/moved" {
			http.Redirect(w, r, "/feed/entries", http.StatusFound)
		}
	}))
	defer server.Close()
	e, err := New(Config{URL: server.URL + "/feed/", Networks: []string{"127.0.0.1/32"}}, "feed-secret", "127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx := context.Background()
	response, err := e.GetQuery(ctx, "entries", url.Values{"after": {"a/b c"}, "limit": {"2"}})
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if seen[0] != "/feed/entries?after=a%2Fb+c&limit=2 Bearer feed-secret" {
		t.Fatal("query request", seen)
	}
	if _, err := e.GetQuery(ctx, "moved", nil); err == nil {
		t.Fatal("followed a redirect")
	}
	for _, q := range []url.Values{{"cursor": {"x"}}, {"after": {"a", "b"}}, {"path": {"a\nb"}}, {"path": {strings.Repeat("a", 2049)}}} {
		if _, err := e.GetQuery(ctx, "entries", q); err != ErrPath {
			t.Fatal("accepted query", q, err)
		}
	}
	if _, err := e.GetQuery(ctx, "../entries", nil); err != ErrPath || len(seen) != 2 {
		t.Fatal("accepted path", err, seen)
	}
}

// An operator's private CA bundle lets upstream connections verify a server
// the system roots do not trust; without it, the connection fails.
func TestTrustRootsAddAPrivateCA(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "trusted") }))
	defer server.Close()
	bundle := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	defer SetTrustRoots(nil)
	get := func() error {
		e, err := New(Config{URL: server.URL + "/", Networks: []string{"127.0.0.1/32"}}, "", "127.0.0.1/32")
		if err != nil {
			t.Fatal(err)
		}
		defer e.Close()
		response, err := e.Get(context.Background(), "file", nil)
		if err == nil {
			response.Body.Close()
		}
		return err
	}
	if err := get(); err == nil {
		t.Fatal("an untrusted private CA was accepted")
	}
	if err := SetTrustRoots([]byte("not a certificate")); err == nil {
		t.Fatal("an invalid bundle was accepted")
	}
	if err := SetTrustRoots(bundle); err != nil {
		t.Fatal(err)
	}
	if err := get(); err != nil {
		t.Fatal("the configured private CA was not trusted", err)
	}
	if err := SetTrustRoots(nil); err != nil || get() == nil {
		t.Fatal("clearing the bundle kept trusting the private CA", err)
	}
}
