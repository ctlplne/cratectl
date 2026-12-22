// SPDX-License-Identifier: BUSL-1.1
package agentplugins

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

func inspectFixture(t *testing.T, files ...string) (Plugin, error) {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for n := 0; n < len(files); n += 2 {
		f, err := w.Create(files[n])
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write([]byte(files[n+1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return Inspect(t.Context(), bytes.NewReader(buf.Bytes()), int64(buf.Len()), Coordinate{"notes", "1.2.3"})
}

const standard = `{"$schema":"` + Schema + `","name":"notes","description":"standard","extensions":{"org.example":{"opaque":null}}}`
const cursor = `{"name":"notes","version":"1.2.3","description":"cursor","commands":"./commands/"}`

func TestPluginManifestUnion(t *testing.T) {
	p, err := inspectFixture(t, "plugin.json", standard, ".cursor-plugin/plugin.json", cursor, ".claude-plugin/plugin.json", `{"name":"notes","author":{"name":"docs"}}`, "README.md", "test")
	if err != nil || !p.Valid() {
		t.Fatal(err)
	}
	for harness, want := range map[string]string{"": "standard", "cursor": "cursor", "vscode": "standard", "claude": ""} {
		d, ok := p.For(harness)
		if !ok || d.Description != want {
			t.Fatal(harness, ok, d)
		}
	}
	if _, ok := p.For("codex"); ok {
		t.Fatal("unexpected support")
	}
	if d, _ := p.For("claude"); d.Author != "docs" {
		t.Fatal("author", d)
	}
}

func TestRefuseAmbiguousPlugin(t *testing.T) {
	const root = "plugin.json"
	const desc = ".cursor-plugin/plugin.json"
	for n, fixture := range [][]string{
		{"README.md", "only"}, {root, cursor}, {root, standard, ".Cursor-plugin/plugin.json", cursor},
		{root, standard, root, standard}, {root, standard, desc, `{"name":"other"}`}, {root, standard, desc, `{"name":"notes","version":"2.0.0"}`},
		{desc, `{"name":"notes","version":""}`}, {desc, `{"name":"notes","name":"notes"}`}, {desc, `{"name":"notes","version":null}`},
		{root, strings.Replace(standard, "standard", "bad\x00", 1)}, {root, strings.Replace(standard, Schema, "unknown", 1)},
		{root, strings.Replace(standard, "description", "extra", 1)}, {root, strings.Replace(standard, `{"opaque":null}`, `["bad"]`, 1)},
		{desc, cursor + "{}"}, {desc, cursor, "../bad", "extra"}, {desc, cursor + strings.Repeat(" ", 512<<10)},
		{desc, strings.Replace(cursor, "cursor", strings.Repeat("x", 4097), 1)},
		{desc, `{"name":"notes","detail":` + strings.Repeat("[", 40) + strings.Repeat("]", 40) + "}"},
		{desc, `{"name":"notes","detail":[` + strings.Repeat("0,", 65536) + "0]}"},
	} {
		if _, err := inspectFixture(t, fixture...); err == nil {
			t.Fatal("accepted", n)
		}
	}
}

func TestCoordinateAndOrder(t *testing.T) {
	for _, name := range []string{"", "A", "two..dots", "a--b", "a/b", "-notes", "notes.", strings.Repeat("a", 65)} {
		if ValidName(name) {
			t.Fatal(name)
		}
	}
	for _, v := range []string{"", "v1.2.0", "1", "1.2", "1.2-rc.1", "1.2+build.1", "1.02.3", "1.2.3/"} {
		if (Coordinate{"notes", v}).Valid() {
			t.Fatal(v)
		}
	}
	if !Newer("1.10.0", "1.9.0") || !Newer("1.0.0", "1.0.0-rc.1") || !Newer("1.0.0+b", "1.0.0+a") {
		t.Fatal("version ordering")
	}
}

func FuzzPluginCoordinates(f *testing.F) {
	f.Add("team.notes", "1.0.0+build")
	f.Add("notes", "1.0.0-rc.1")
	f.Fuzz(func(t *testing.T, name, v string) {
		c := Coordinate{name, v}
		if !c.Valid() {
			return
		}
		path := c.Path()
		if got, ok := ParsePath(path); !ok || got != c || len(path) > 300 {
			t.Fatal(c)
		}
		if _, ok := ParsePath(path + "/"); ok {
			t.Fatal("ambiguous path")
		}
	})
}

func FuzzPluginArchive(f *testing.F) {
	f.Add([]byte("invalid"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		p, err := Inspect(t.Context(), bytes.NewReader(data), int64(len(data)), Coordinate{"notes", "1.2.3"})
		if err == nil && !p.Valid() {
			t.Fatal(p)
		}
	})
}
