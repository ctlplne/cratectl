// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// --all-pages follows next cursors with the same credential and filters and
// writes every page's items in one document; anything but a list page is
// refused, an error page is passed through, and the total stays bounded.
func TestReadAllPagesFollowsCursors(t *testing.T) {
	var seen []string
	pages := map[string]string{
		"":   `{"items":[{"n":1},{"n":2}],"limit":2,"next":"c1"}`,
		"c1": `{"items":[],"limit":2,"next":"c2"}`,
		"c2": `{"items":[{"n":3}],"limit":2,"next":null}`,
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.RawQuery+" "+r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/api/v1/things":
			io.WriteString(w, pages[r.URL.Query().Get("cursor")])
		case "/api/v1/plain":
			io.WriteString(w, `{"name":"not a list"}`)
		case "/api/v1/denied":
			if r.URL.Query().Get("cursor") == "" {
				io.WriteString(w, `{"items":[1],"next":"d1"}`)
				return
			}
			w.WriteHeader(403)
			io.WriteString(w, `{"error":"forbidden"}`)
		case "/api/v1/loop":
			io.WriteString(w, `{"items":[1],"next":"same"}`)
		}
	}))
	defer server.Close()
	read := func(path string, limit int64) (string, error) {
		u, _ := url.Parse(server.URL + path)
		var out bytes.Buffer
		err := readAllPages(server.Client(), u, func(target string) (*http.Request, error) {
			req, err := http.NewRequest("GET", target, nil)
			req.Header.Set("Authorization", "Bearer t")
			return req, err
		}, &out, limit)
		return out.String(), err
	}
	got, err := read("/api/v1/things?limit=2&q=a", 1<<20)
	if err != nil || got != `{"items":[{"n":1},{"n":2},{"n":3}],"pages":3}` {
		t.Fatal(got, err)
	}
	if len(seen) != 3 || seen[0] != "limit=2&q=a Bearer t" || seen[1] != "cursor=c1&limit=2&q=a Bearer t" || seen[2] != "cursor=c2&limit=2&q=a Bearer t" {
		t.Fatal("requests", seen)
	}
	if _, err := read("/api/v1/plain", 1<<20); err == nil || !strings.Contains(err.Error(), "list page") {
		t.Fatal("a non-list response", err)
	}
	if got, err := read("/api/v1/denied", 1<<20); err == nil || !strings.Contains(err.Error(), "HTTP 403 on page 2") || got != `{"error":"forbidden"}` {
		t.Fatal("an error page", got, err)
	}
	if _, err := read("/api/v1/things", 60); err == nil || !strings.Contains(err.Error(), "--response-limit") {
		t.Fatal("the response limit", err)
	}
	if _, err := read("/api/v1/loop", 1<<20); err == nil || !strings.Contains(err.Error(), "same cursor") {
		t.Fatal("a repeated cursor", err)
	}
}
