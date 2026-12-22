//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"net/url"
	"slices"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

// Search for an actor with only selectors returns the selected paths, page
// by page, and neither a result nor a cursor for anything else, whatever the
// repository's other rules hide or allow.
func TestSelectorsScopeSearchResultsAndCursors(t *testing.T) {
	p, done := newReplicationPair(t, "selector-search-other")
	defer done()
	vault := store.Repository{Name: "vault", Format: "generic", Mode: "hosted", Access: "restricted"}
	mavenRepositories(t, p.s, p.source, vault, store.Repository{Name: "crates", Format: "cargo", Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "java", Format: "maven", Mode: "hosted", Access: "restricted"})
	mavenRepositories(t, p.s, p.replica, vault)
	for path, body := range map[string]string{"team/a.bin": "a", "team/b.bin": "b", "team/c.bin": "c", "teams/d.bin": "d", "exact.bin": "e", "exact.bin.old": "f", "hidden/zz.bin": "g"} {
		mavenPut(t, p.s, p.sourceOwner, "vault", path, body)
		mavenPut(t, p.s, p.replicaAdmin, "vault", path, body)
	}
	for _, path := range []string{"com/acme/app/1.0/app-1.0.jar", "com/other/app/1.0/app-1.0.jar"} {
		mavenPut(t, p.s, p.sourceOwner, "java", path, path)
	}
	reader := galleryToken(t, p.ownerDSN, p.source.Tenant, "search-reader", "reader")
	selectors := func(repo string, list ...store.PathSelector) {
		t.Helper()
		if err := p.s.DB.SetPathGrants(t.Context(), p.source, repo, "search-reader", list); err != nil {
			t.Fatal(err)
		}
	}
	// search follows every cursor and returns the paths and the pages read.
	search := func(token, query string) ([]string, int) {
		t.Helper()
		out, cursor := []string{}, ""
		for page := 1; ; page++ {
			w := galleryRequest(p.s, token, "GET", "/api/v1/search?limit=1&"+query+"&cursor="+url.QueryEscape(cursor), nil)
			var got struct {
				Items []struct{ Path string }
				Next  string
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil {
				t.Fatal("search", query, w.Code, w.Body.String())
			}
			for _, item := range got.Items {
				out = append(out, item.Path)
			}
			if got.Next == "" {
				return out, page
			}
			cursor = got.Next
		}
	}
	expect := func(why, query string, want ...string) {
		t.Helper()
		got, pages := search(reader, query)
		if !slices.Equal(got, want) || pages != max(1, len(want)) {
			t.Fatal(why, got, want, "in", pages, "pages")
		}
	}
	expect("without a selector", "q=bin")
	selectors("vault", store.PathSelector{Selector: "team/"}, store.PathSelector{Selector: "exact.bin"})
	selectors("java", store.PathSelector{Selector: "com/acme/"})
	// A stored Cargo path is not one a request names, so its selector is inert.
	selectors("crates", store.PathSelector{Selector: "words/"})
	expect("selected paths", "q=bin", "exact.bin", "team/a.bin", "team/b.bin", "team/c.bin")
	expect("a hidden path", "q=hidden")
	expect("a hidden digest", "q=cd0aa9856147b6c5b4ff2b7dfee5da20aa38253099ef1b4a64aced233c9afe29")
	expect("a Maven path", "q=app-1.0.jar", "com/acme/app/1.0/app-1.0.jar")
	expect("another Maven group", "q=com/other")
	galleryDecide(t, p.s, p.source, "vault", "team/b.bin", []byte("b"), "denied")
	expect("a denied path", "q=bin", "exact.bin", "team/a.bin", "team/c.bin")
	galleryGrant(t, p.s, p.source, "vault", "search-reader", true, false)
	if got, _ := search(reader, "q=bin"); len(got) != 6 {
		t.Fatal("a grant beside selectors", got)
	}
	galleryGrant(t, p.s, p.source, "vault", "search-reader", false, false)
	selectors("vault", store.PathSelector{Selector: `csel:path =~ "/team/.*"`})
	expect("an expression", "q=bin")
	selectors("vault")
	expect("after revocation", "q=bin")
	if got, _ := search(p.replicaAdmin, "q=team"); len(got) != 4 {
		t.Fatal("the other tenant", got)
	}
}
