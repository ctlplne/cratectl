// SPDX-License-Identifier: BUSL-1.1
package pubpkg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json/v2"
	"strings"
	"testing"
)

func archive(t *testing.T, members ...*tar.Header) []byte {
	t.Helper()
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	w := tar.NewWriter(z)
	for _, header := range members {
		body := []byte(header.Linkname)
		if header.Typeflag == tar.TypeReg {
			header.Linkname = ""
			header.Size = int64(len(body))
		}
		if header.Mode == 0 {
			header.Mode = 0o644
		}
		if err := w.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if header.Typeflag == tar.TypeReg {
			if _, err := w.Write(body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if w.Close() != nil || z.Close() != nil {
		t.Fatal("archive")
	}
	return out.Bytes()
}

// file carries its body in Linkname until archive writes it.
func file(name, body string) *tar.Header {
	return &tar.Header{Name: name, Typeflag: tar.TypeReg, Linkname: body}
}

const spec = "name: greeter\nversion: 1.2.0-dev.1+3\ndescription: Says hello.\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  words: ^1.0.0\n"

func TestInspectReadsPubspecFromAnInertArchive(t *testing.T) {
	data := archive(t, file("pubspec.yaml", spec), &tar.Header{Name: "lib/", Typeflag: tar.TypeDir, Mode: 0o755}, file("lib/greeter.dart", "void main() {}\n"),
		file("./README.md", "# greeter\n"))
	got, err := Inspect(context.Background(), bytes.NewReader(data), int64(len(data)))
	if err != nil || got.Name != "greeter" || got.Version != "1.2.0-dev.1+3" || got.PublishTo != "" {
		t.Fatal(got, err)
	}
	var document map[string]any
	if json.Unmarshal(got.Document, &document) != nil || document["description"] != "Says hello." ||
		document["dependencies"].(map[string]any)["words"] != "^1.0.0" {
		t.Fatal(string(got.Document))
	}
	if path := ArchivePath(got.Name, got.Version); path != "packages/greeter/versions/1.2.0-dev.1+3.tar.gz" {
		t.Fatal(path)
	} else if name, version, ok := ParseArchivePath(path); !ok || name != "greeter" || version != got.Version {
		t.Fatal(name, version, ok)
	}
}

func TestInspectRefusesUnsafeOrIncompleteArchives(t *testing.T) {
	for label, members := range map[string][]*tar.Header{
		"no pubspec":         {file("lib/a.dart", "")},
		"nested pubspec":     {file("sub/pubspec.yaml", spec)},
		"symlink":            {file("pubspec.yaml", spec), {Name: "lib/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}},
		"hard link":          {file("pubspec.yaml", spec), {Name: "lib/link", Typeflag: tar.TypeLink, Linkname: "pubspec.yaml"}},
		"escape":             {file("pubspec.yaml", spec), file("../outside.dart", "")},
		"absolute":           {file("pubspec.yaml", spec), file("/etc/x", "")},
		"case duplicate":     {file("pubspec.yaml", spec), file("lib/A.dart", ""), file("lib/a.dart", "")},
		"duplicate pubspec":  {file("pubspec.yaml", spec), file("./pubspec.yaml", spec)},
		"device":             {file("pubspec.yaml", spec), {Name: "dev", Typeflag: tar.TypeChar}},
		"oversized pubspec":  {file("pubspec.yaml", spec+"# "+strings.Repeat("x", MaxPubspecBytes)+"\n")},
		"pubspec not a name": {file("pubspec.yaml", "name: Greeter\nversion: 1.0.0\n")},
	} {
		data := archive(t, members...)
		if _, err := Inspect(context.Background(), bytes.NewReader(data), int64(len(data))); err == nil {
			t.Fatal(label, "accepted")
		}
	}
	if _, err := Inspect(context.Background(), bytes.NewReader([]byte("not gzip at all, but long enough")), 32); err == nil {
		t.Fatal("non-gzip accepted")
	}
}

func TestParsePubspecRefusesAmbiguousYAMLAndBadIdentity(t *testing.T) {
	for label, body := range map[string]string{
		"alias":           "name: greeter\nversion: 1.0.0\nx: &a [1]\ny: *a\n",
		"merge":           "name: greeter\nversion: 1.0.0\nbase: {a: 1}\nother:\n  <<: {a: 2}\n",
		"two documents":   "name: greeter\nversion: 1.0.0\n---\nname: other\n",
		"non-string key":  "name: greeter\nversion: 1.0.0\n1: one\n",
		"reserved name":   "name: class\nversion: 1.0.0\n",
		"leading digit":   "name: 1greeter\nversion: 1.0.0\n",
		"loose version":   "name: greeter\nversion: v1.0.0\n",
		"partial version": "name: greeter\nversion: 1.0\n",
		"no version":      "name: greeter\n",
		"not published":   "name: greeter\nversion: 1.0.0\npublish_to: none\n",
		"sequence":        "- name\n",
		"invalid utf8":    "name: greeter\nversion: 1.0.0\nx: \xff\n",
	} {
		if _, err := ParsePubspec([]byte(body)); err == nil {
			t.Fatal(label, "accepted")
		}
	}
	got, err := ParsePubspec([]byte("name: greeter\nversion: 2.0.0\npublish_to: https://cratectl.example.test/pub/dart/\n"))
	if err != nil || got.PublishTo != "https://cratectl.example.test/pub/dart/" {
		t.Fatal(got, err)
	}
	for _, path := range []string{"packages/greeter/versions/1.0.tar.gz", "packages/Greeter/versions/1.0.0.tar.gz", "packages/greeter/1.0.0.tar.gz",
		"packages/greeter/versions/1.0.0.zip", "other/greeter/versions/1.0.0.tar.gz"} {
		if _, _, ok := ParseArchivePath(path); ok {
			t.Fatal("parsed", path)
		}
	}
}
