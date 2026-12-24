// SPDX-License-Identifier: BUSL-1.1
package agentplugins

import (
	"context"
	"slices"
	"strings"
	"testing"
)

const catalogBase = "https://gallery.example/plugins/"

func listing(name, version, source string) string {
	return `{"name":"` + name + `","version":"` + version + `","description":"Notes","author":{"name":"Docs"},"category":"writing","source":` + source + `}`
}

func pinned(path string) string {
	return `{"source":"url","url":"` + catalogBase + path + `?sha256=` + strings.Repeat("a", 64) + `"}`
}

func TestParseCatalogBindsEveryListingToOneArchive(t *testing.T) {
	raw := `{"name":"team","owner":{"name":"docs"},"metadata":{"version":"1"},"plugins":[` + listing("notes", "1.10.0", pinned("any/notes.zip")) + `]}`
	entries, err := ParseCatalog(t.Context(), []byte(raw), catalogBase, "claude", 10)
	e := entries["notes/1.10.0/notes-1.10.0.zip"]
	if err != nil || len(entries) != 1 || e.Relative != "any/notes.zip" || e.Digest != strings.Repeat("a", 64) || e.Harness != "claude" || e.Description != "Notes" || e.Author != "Docs" {
		t.Fatal(err, entries)
	}
	if empty, err := ParseCatalog(t.Context(), []byte(`{"plugins":[]}`), catalogBase, "", 10); err != nil || empty == nil || len(empty) != 0 {
		t.Fatal("an empty marketplace", err, empty)
	}
	p := Plugin{Coordinate: e.Coordinate, Manifests: map[string]Details{"claude": {Description: "Notes", Author: "Docs"}, "codex": {Description: "Other"}}}
	if !e.Binds(p) {
		t.Fatal("a matching archive")
	}
	for name, change := range map[string]func(*Remote){
		"another version":     func(r *Remote) { r.Version = "1.11.0" },
		"another description": func(r *Remote) { r.Description = "Changed" },
		"another author":      func(r *Remote) { r.Author = "Other" },
		"another harness":     func(r *Remote) { r.Harness = "codex" },
		"an absent harness":   func(r *Remote) { r.Harness, r.Description, r.Author = "cursor", "", "" },
	} {
		changed := e
		change(&changed)
		if changed.Binds(p) {
			t.Fatal("bound", name)
		}
	}
}

func TestParseCatalogRefusesWhatItCannotBind(t *testing.T) {
	good := listing("notes", "1.0.0", pinned("notes.zip"))
	document := func(entry string) string { return `{"plugins":[` + entry + `]}` }
	hash := strings.Repeat("a", 64)
	for name, raw := range map[string]string{
		"nothing": "", "no list": `{}`, "null list": `{"plugins":null}`, "truncated": document(good)[:40], "trailing data": document(good) + "{}",
		"duplicate member": `{"plugins":[],"plugins":[]}`,
		"duplicate name":   document(good + "," + listing("notes", "2.0.0", pinned("two.zip"))),
		"git source":       document(listing("notes", "1.0.0", `{"source":"github","repo":"acme/notes"}`)),
		"relative source":  document(listing("notes", "1.0.0", `"./notes"`)),
		"no digest":        document(listing("notes", "1.0.0", `{"source":"url","url":"`+catalogBase+`notes.zip"}`)),
		"short digest":     document(listing("notes", "1.0.0", `{"source":"url","url":"`+catalogBase+`notes.zip?sha256=aa"}`)),
		"extra query":      document(listing("notes", "1.0.0", `{"source":"url","url":"`+catalogBase+`notes.zip?sha256=`+hash+`&token=x"}`)),
		"fragment":         document(listing("notes", "1.0.0", `{"source":"url","url":"`+catalogBase+`notes.zip?sha256=`+hash+`#x"}`)),
		"another host":     document(listing("notes", "1.0.0", `{"source":"url","url":"https://evil.example/plugins/notes.zip?sha256=`+hash+`"}`)),
		"plain HTTP":       document(listing("notes", "1.0.0", `{"source":"url","url":"http://gallery.example/plugins/notes.zip?sha256=`+hash+`"}`)),
		"outside the base": document(listing("notes", "1.0.0", pinned("../notes.zip"))),
		"encoded path":     document(listing("notes", "1.0.0", pinned("%2e%2e/notes.zip"))),
		"not an archive":   document(listing("notes", "1.0.0", pinned("notes.tar.gz"))),
		"bad name":         document(listing("Notes", "1.0.0", pinned("notes.zip"))),
		"bad version":      document(listing("notes", "1.0", pinned("notes.zip"))),
		"control text":     document(strings.Replace(good, "Docs", `Do\u0000cs`, 1)),
	} {
		if entries, err := ParseCatalog(t.Context(), []byte(raw), catalogBase, "", 10); err == nil {
			t.Error("accepted", name, entries)
		}
	}
	if _, err := ParseCatalog(t.Context(), []byte(document(good)), "http://gallery.example/plugins/", "", 10); err == nil {
		t.Error("accepted a base the links do not match")
	}
	if _, err := ParseCatalog(t.Context(), []byte(document(good+","+listing("two", "1.0.0", pinned("two.zip")))), catalogBase, "", 1); err == nil {
		t.Error("exceeded the entry limit")
	}
	if _, err := ParseCatalog(t.Context(), []byte(document(good)), catalogBase, "emacs", 10); err == nil {
		t.Error("accepted an unknown harness")
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ParseCatalog(stopped, []byte(document(good)), catalogBase, "", 10); err == nil {
		t.Error("ignored cancellation")
	}
}

func FuzzPluginCatalog(f *testing.F) {
	f.Add([]byte(`{"plugins":[` + listing("notes", "1.0.0", pinned("notes.zip")) + `]}`))
	f.Add([]byte(`{"plugins":[` + listing("notes", "1.0.0", pinned("note..zip")) + `]}`))
	f.Add([]byte(`{"plugins":[]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		entries, err := ParseCatalog(t.Context(), raw, catalogBase, "", 50)
		if err != nil {
			return
		}
		for path, e := range entries {
			if !e.Valid() || e.Path() != path || slices.Contains(strings.Split(e.Relative, "/"), "..") || strings.ContainsAny(e.Relative, "?#") {
				t.Fatal("unbound entry", path, e)
			}
		}
	})
}
