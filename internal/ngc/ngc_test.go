// SPDX-License-Identifier: BUSL-1.1
package ngc

import (
	"bytes"
	"strings"
	"testing"
)

const sha = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"

func TestPathsAreUnambiguous(t *testing.T) {
	for _, m := range []Model{{"nim", "meta", "llama-3.1-8b", "hf-8c22764-nim1.3b"}, {"nvidia", "", "models", "1.0"}, {"team", "models", "team", "models"}, {"org", "", "team", "files"}} {
		for _, file := range []string{"", "config.json", "a/manifest.json", "objects/x"} {
			p := m.ManifestPath()
			if file != "" {
				p = m.FilePath(file)
			}
			if got, f, ok := ParseVersionPath(p); !ok || got != m || f != file {
				t.Error(p, got, f, ok)
			}
			if _, ok := ParseObjectPath(p); ok {
				t.Error("a version path is an object", p)
			}
		}
		if got, ok := ParseObjectPath(m.ObjectPath(sha)); !ok || got != sha {
			t.Error("object path", m)
		}
	}
	for _, p := range []string{"", "org", "org/a", "org/a/models", "org//models/x/versions/1/files/a", "org/a/team//models/x/versions/1/files/a", "org/a/models/x/versions/1/files/../a",
		"org/a/models/x/versions/../files/a", "org/a/models/x/versions/1/files/", "org/a/models/x/versions/1/files/a%2fb", "models/x/versions/1/manifest.json"} {
		if m, f, ok := ParseVersionPath(p); ok {
			t.Error("accepted", p, m, f)
		}
	}
}

func TestListingKeepsMissingAndMalformedChecksumsApart(t *testing.T) {
	page := func(sum string) []byte {
		return []byte(`{"urls":["https://x/a?s=1","https://x/b"],"filepath":["b.json","a.json"],"sha256_base64":[` + sum + `,null],"paginationInfo":{"index":0,"size":100,"totalResults":2,"totalPages":1},"requestStatus":{"statusCode":"SUCCESS","requestId":"r"}}`)
	}
	_, files, err := ParseListing(page(`"` + *Checksum(sha) + `"`))
	if err != nil || files[0] != (File{Path: "b.json", SHA256: sha}) || files[1] != (File{Path: "a.json"}) {
		t.Fatal(files, err)
	}
	for _, bad := range []string{`"nope"`, `"` + sha + `"`, `3`} {
		if _, _, err := ParseListing(page(bad)); err == nil {
			t.Error("accepted checksum", bad)
		}
	}
	for name, raw := range map[string]string{
		"lengths": `{"urls":["u"],"filepath":[],"requestStatus":{"statusCode":"SUCCESS"}}`,
		"escape":  `{"urls":["u"],"filepath":["../a"],"requestStatus":{"statusCode":"SUCCESS"}}`,
		"failure": `{"urls":[],"filepath":[],"requestStatus":{"statusCode":"FORBIDDEN"}}`,
		"count":   `{"urls":[],"filepath":[],"paginationInfo":{"totalResults":9999999},"requestStatus":{"statusCode":"SUCCESS"}}`,
	} {
		if _, _, err := ParseListing([]byte(raw)); err == nil {
			t.Error("accepted", name)
		}
	}
}

func TestManifestIsStoredInOneForm(t *testing.T) {
	model := Model{"nim", "meta", "llama", "1"}
	m, err := Commit([]byte(`{"files":[{"path":"b","size":5,"sha256":"`+sha+`"},{"path":"a/c","size":5,"sha256":"`+sha+`"}]}`), model)
	if err != nil {
		t.Fatal(err)
	}
	data, err := Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := Encode(again); err != nil || !bytes.Equal(second, data) {
		t.Fatal("not canonical", err)
	}
	for name, files := range map[string]string{
		"none": ``, "no checksum": `{"path":"a","size":1}`, "duplicate": `{"path":"a","size":1,"sha256":"` + sha + `"},{"path":"a","size":1,"sha256":"` + sha + `"}`,
		"two sizes": `{"path":"a","size":1,"sha256":"` + sha + `"},{"path":"b","size":2,"sha256":"` + sha + `"}`,
		"directory": `{"path":"a","size":1,"sha256":"` + sha + `"},{"path":"a/b","size":1,"sha256":"` + sha + `"}`,
		"unknown":   `{"path":"a","size":1,"sha256":"` + sha + `","url":"x"}`, "upper": `{"path":"a","size":1,"sha256":"` + strings.ToUpper(sha) + `"}`,
	} {
		if _, err := Commit([]byte(`{"files":[`+files+`]}`), model); err == nil {
			t.Error("accepted", name)
		}
	}
}

func FuzzListing(f *testing.F) {
	f.Add([]byte(`{"urls":["https://x/a"],"filepath":["a"],"sha256_base64":[null],"requestStatus":{"statusCode":"SUCCESS"}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, files, err := ParseListing(raw)
		if err != nil {
			return
		}
		data, err := Encode(Manifest{Model: Model{"o", "", "n", "1"}, Remote: true, Files: files})
		if err != nil {
			return
		}
		m, err := Decode(data)
		if err != nil {
			t.Fatal("stored form not readable", err)
		}
		if again, err := Encode(m); err != nil || !bytes.Equal(again, data) {
			t.Fatal("stored form changed", err)
		}
	})
}
