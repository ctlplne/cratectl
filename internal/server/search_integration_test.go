//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock curl searches every repository a credential can read in one query.
// A restricted repository's results appear only with a grant, denied,
// unreviewed and retired artifacts are hidden, another tenant finds nothing,
// and a scoped cursor pages across repositories without repeats.
func TestTenantSearchAcrossAuthorizedRepositoriesWithCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "search-other")
	defer done()
	ctx := context.Background()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "alpha", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "beta", Format: "generic", Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "gamma", Format: "generic", Mode: "hosted", Access: "tenant", RequireReview: true},
		store.Repository{Name: "delta", Format: "generic", Mode: "hosted", Access: "tenant"})
	files := map[string]string{"alpha/widget/1.0/widget.txt": "alpha widget\n", "alpha/widget/2.0/widget.txt": "alpha widget two\n", "beta/widget/1.0/widget.txt": "beta widget\n",
		"gamma/widget/1.0/widget.txt": "gamma widget\n", "delta/widget/1.0/widget.txt": "delta widget\n", "delta/denied/widget.txt": "denied widget\n", "alpha/other/thing.txt": "other\n"}
	for key, body := range files {
		repo, path, _ := strings.Cut(key, "/")
		mavenPut(t, p.s, p.sourceOwner, repo, path, body)
	}
	reader := provisionReader(t, p, "search-reader")
	private := t.TempDir()
	search := func(token, query string, extra ...string) (int, []string, string) {
		t.Helper()
		header := filepath.Join(private, token[:8]+".header")
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		values := url.Values{"q": {query}}
		for n := 0; n+1 < len(extra); n += 2 {
			values.Set(extra[n], extra[n+1])
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@"+header, p.base+"/api/v1/search?"+values.Encode())
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		text := out.String()
		n := strings.LastIndexByte(text, '\n')
		code, _ := strconv.Atoi(text[n+1:])
		var page struct {
			Items []store.Artifact `json:"items"`
			Next  string           `json:"next"`
		}
		_ = json.Unmarshal([]byte(text[:n]), &page)
		found := []string{}
		for _, a := range page.Items {
			found = append(found, a.Repository+"/"+a.Path)
		}
		return code, found, page.Next
	}
	p.deny("delta", "denied/widget.txt", crypt.Digest([]byte("denied widget\n")))
	want := []string{"alpha/widget/1.0/widget.txt", "alpha/widget/2.0/widget.txt", "delta/widget/1.0/widget.txt"}
	if code, found, _ := search(reader, "WIDGET"); code != 200 || !slices.Equal(found, want) {
		t.Fatal("reader search", code, found)
	}
	// A grant on the restricted repository adds its results.
	if w := lifecycleHTTP(t, p.s, p.sourceOwner)("PUT", "/api/v1/repositories/beta/grants", map[string]any{"actor": "search-reader", "read": true}, "search-grant"); w.Code != 200 {
		t.Fatal("grant", w.Code)
	}
	if code, found, _ := search(reader, "widget"); code != 200 || !slices.Contains(found, "beta/widget/1.0/widget.txt") || len(found) != 4 {
		t.Fatal("search after the grant", code, found)
	}
	// Retiring an artifact hides it.
	state, err := p.s.DB.ArtifactState(ctx, p.source, "alpha", "widget/2.0/widget.txt")
	if err != nil {
		t.Fatal(err)
	}
	if w := lifecycleHTTP(t, p.s, p.sourceOwner)("PUT", "/api/v1/repositories/alpha/artifacts/lifecycle", store.ArtifactStateRequest{Path: "widget/2.0/widget.txt",
		Digest: crypt.Digest([]byte(files["alpha/widget/2.0/widget.txt"])), Action: "delete", ExpectedRevision: state.Revision, Reason: "Retire the search fixture"}, "search-delete"); w.Code != 200 {
		t.Fatal("retire", w.Code, w.Body.String())
	}
	code, all, _ := search(reader, "widget")
	if code != 200 || slices.Contains(all, "alpha/widget/2.0/widget.txt") || len(all) != 3 {
		t.Fatal("search after retirement", code, all)
	}
	// Paging one result at a time crosses repositories without repeats.
	paged := []string{}
	cursor := ""
	for pages := 0; pages < 10; pages++ {
		extra := []string{"limit", "1"}
		if cursor != "" {
			extra = append(extra, "cursor", cursor)
		}
		code, found, next := search(reader, "widget", extra...)
		if code != 200 || len(found) > 1 {
			t.Fatal("page", code, found)
		}
		paged = append(paged, found...)
		if next == "" {
			break
		}
		cursor = next
	}
	if !slices.Equal(paged, all) {
		t.Fatal("paged results differ", paged, all)
	}
	if code, _, _ := search(reader, "widget", "cursor", cursor+"x"); code != 400 {
		t.Fatal("tampered cursor", code)
	}
	if code, _, _ := search(reader, ""); code != 400 {
		t.Fatal("empty query", code)
	}
	// Another tenant finds nothing of this tenant's.
	if code, found, _ := search(p.replicaReader, "widget"); code != 200 || len(found) != 0 {
		t.Fatal("another tenant's search", code, found)
	}
}
