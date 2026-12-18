// SPDX-License-Identifier: MPL-2.0

package cratectl

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewRefusesUnsafeConfiguration(t *testing.T) {
	for _, base := range []string{"ftp://registry.test", "https://user:pass@registry.test", "https://registry.test/?q=1", "https://registry.test/#f", "registry.test", ""} {
		if _, err := New(base, "token-value"); err == nil {
			t.Fatal("accepted base", base)
		}
	}
	for _, token := range []string{"", "has space", "line\nbreak", strings.Repeat("x", 4097)} {
		if _, err := New("https://registry.test", token); err == nil {
			t.Fatal("accepted token", token)
		}
	}
}

func TestClientRequestsAndRefusals(t *testing.T) {
	var seen []string
	redirected := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token-value" {
			t.Error("missing token", r.URL.Path)
		}
		seen = append(seen, r.Method+" "+r.URL.EscapedPath()+"?"+r.URL.RawQuery+" "+r.Header.Get("Idempotency-Key"))
		switch {
		case r.URL.Path == "/elsewhere":
			redirected = true
		case strings.HasPrefix(r.URL.Path, "/r/"):
			io.Copy(io.Discard, r.Body)
			w.WriteHeader(201)
			io.WriteString(w, `{"digest":"abc","size":5}`)
		case r.URL.Path == "/api/v1/repositories/moved":
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case r.URL.Path == "/api/v1/releases":
			w.WriteHeader(409)
			io.WriteString(w, `{"error":{"code":"release_exists","action":"Choose a new version."}}`)
		case r.URL.Path == "/api/v1/search":
			io.WriteString(w, `{"items":[{"repository":"files","path":"a.txt","digest":"d","size":1,"media_type":"text/plain"}],"next":"n1"}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	c, err := New(server.URL+"/", "token-value")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	stored, err := c.Upload(ctx, "files", "app/1.0/a b.tar", strings.NewReader("bytes"), 5, "", map[string]string{"note": "a;b", "build": "7"})
	if err != nil || stored.Digest != "abc" {
		t.Fatal("upload", stored, err)
	}
	if want := "PUT /r/files/app/1.0/a%20b.tar;build=7;note=a%3Bb? "; seen[0] != want {
		t.Fatalf("upload request %q, want %q", seen[0], want)
	}
	page, err := c.Search(ctx, SearchQuery{Package: "acme-words", Version: "1.0.0", Limit: 2})
	if err != nil || len(page.Items) != 1 || page.Next != "n1" || !strings.Contains(seen[1], "package=acme-words") || !strings.Contains(seen[1], "limit=2") {
		t.Fatal("search", page, err, seen[1])
	}
	_, err = c.CreateRelease(ctx, "app", "1.0", []ReleaseArtifact{{Repository: "files", Path: "a.txt"}}, "release-app-1.0")
	var api *APIError
	if !errors.As(err, &api) || api.Status != 409 || api.Code != "release_exists" || !strings.HasSuffix(seen[2], "release-app-1.0") {
		t.Fatal("refusal", err, seen[2])
	}
	if _, err := c.Repository(ctx, "moved"); err == nil || redirected {
		t.Fatal("a redirect was followed", err)
	}
	if _, err := c.Repository(ctx, "absent"); !IsNotFound(err) {
		t.Fatal("not found", err)
	}
	if _, err := c.CreateRelease(ctx, "app", "1.0", nil, "short"); err == nil {
		t.Fatal("a short idempotency key was sent")
	}
}
