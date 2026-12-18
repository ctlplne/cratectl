// SPDX-License-Identifier: BUSL-1.1
package swiftpkg

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
)

type entry struct {
	name, body string
	mode       fs.FileMode
	method     uint16
}

func archive(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for _, e := range entries {
		header := &zip.FileHeader{Name: e.name, Method: e.method}
		if e.method == 0 {
			header.Method = zip.Deflate
		}
		if e.mode != 0 {
			header.SetMode(e.mode)
		}
		w, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

const manifest = "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Greeter\")\n"

func inspect(t *testing.T, data []byte) ([]Manifest, error) {
	t.Helper()
	return Inspect(context.Background(), bytes.NewReader(data), int64(len(data)))
}

func TestInspectReadsRootManifestsAsInertText(t *testing.T) {
	data := archive(t, entry{name: "example.greeter/"}, entry{name: "example.greeter/Package.swift", body: manifest},
		entry{name: "example.greeter/Package@swift-5.7.swift", body: "// swift-tools-version: 5.7\nimport PackageDescription\n"},
		entry{name: "example.greeter/Sources/Greeter/Greeter.swift", body: "public func greet() -> String { \"hello\" }\n"},
		entry{name: "example.greeter/Sources/Greeter/Package.swift", body: "not a root manifest"})
	manifests, err := inspect(t, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifests) != 2 || manifests[0].File() != "Package.swift" || manifests[0].ToolsVersion != "5.9" || manifests[0].Content != manifest ||
		manifests[1].File() != "Package@swift-5.7.swift" || manifests[1].ToolsVersion != "5.7" {
		t.Fatalf("%#v", manifests)
	}
}

func TestInspectRefusesUnsafeArchives(t *testing.T) {
	root := entry{name: "pkg/Package.swift", body: manifest}
	cases := map[string][]byte{
		"no manifest":      archive(t, entry{name: "pkg/README.md", body: "x"}),
		"no tools version": archive(t, entry{name: "pkg/Package.swift", body: "import PackageDescription\n"}),
		"two roots":        archive(t, root, entry{name: "other/Package.swift", body: manifest}),
		"root file":        archive(t, root, entry{name: "README.md", body: "x"}),
		"escape":           archive(t, root, entry{name: "pkg/../evil", body: "x"}),
		"absolute":         archive(t, entry{name: "/pkg/Package.swift", body: manifest}),
		"backslash":        archive(t, root, entry{name: "pkg\\evil", body: "x"}),
		"symlink":          archive(t, root, entry{name: "pkg/link", body: "/etc/passwd", mode: fs.ModeSymlink | 0o777}),
		"case collision":   archive(t, root, entry{name: "pkg/Sources/A.swift", body: "a"}, entry{name: "pkg/sources/a.swift", body: "b"}),
		"file parent":      archive(t, root, entry{name: "pkg/Sources", body: "a"}, entry{name: "pkg/Sources/A.swift", body: "b"}),
		"bad alternate":    archive(t, root, entry{name: "pkg/Package@swift-latest.swift", body: manifest}),
		"oversized":        archive(t, entry{name: "pkg/Package.swift", body: manifest + strings.Repeat("/", MaxManifestBytes)}),
	}
	for name, data := range cases {
		if _, err := inspect(t, data); !errors.Is(err, ErrPackage) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := inspect(t, []byte("not a zip archive at all, just text")); !errors.Is(err, ErrPackage) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	data := archive(t, root)
	if _, err := Inspect(ctx, bytes.NewReader(data), int64(len(data))); err == nil {
		t.Fatal("canceled inspection accepted")
	}
}

func TestIdentityAndArchivePath(t *testing.T) {
	id, ok := ParseIdentity("Example-Org", "Swift_Greeter")
	if !ok || id.String() != "Example-Org.Swift_Greeter" || ArchivePath(id, "1.2.0-beta.1") != "packages/example-org/swift_greeter/1.2.0-beta.1.zip" {
		t.Fatal(id, ok)
	}
	parsed, version, ok := ParseArchivePath("packages/example-org/swift_greeter/1.2.0-beta.1.zip")
	if !ok || parsed.Key() != id.Key() || version != "1.2.0-beta.1" {
		t.Fatal(parsed, version, ok)
	}
	for _, bad := range [][2]string{{"-org", "x"}, {"org-", "x"}, {"or--g", "x"}, {"org", "_x"}, {"org", "x__y"}, {"org", "x.y"},
		{strings.Repeat("a", 40), "x"}, {"org", strings.Repeat("a", 101)}, {"", "x"}} {
		if _, ok := ParseIdentity(bad[0], bad[1]); ok {
			t.Errorf("accepted %v", bad)
		}
	}
	for _, bad := range []string{"packages/Example/x/1.0.0.zip", "packages/a/b/1.0.zip", "packages/a/b/c/1.0.0.zip", "packages/a/b/1.0.0"} {
		if _, _, ok := ParseArchivePath(bad); ok {
			t.Errorf("accepted %s", bad)
		}
	}
	if !ValidVersion("1.0.0") || ValidVersion("v1.0.0") || ValidVersion("1.0") {
		t.Fatal("version rules")
	}
}

func TestParseMetadataKeepsBoundedKnownFields(t *testing.T) {
	m, err := ParseMetadata([]byte(`{"description":"Greets","repositoryURLs":["https://example.test/greeter.git","git@example.test:greeter.git"],
		"author":{"name":"Platform","organization":{"name":"Example"}},"licenseURL":"https://example.test/LICENSE","unknown":1}`))
	if err != nil || m.Description != "Greets" || len(m.RepositoryURLs) != 2 || m.Author.Organization.Name != "Example" {
		t.Fatal(m, err)
	}
	for _, bad := range []string{`{"licenseURL":"ftp://x/y"}`, `{"author":{"email":"a@b"}}`, `{"repositoryURLs":["https://u:p@x/y"]}`,
		`{"originalPublicationTime":"yesterday"}`, `[]`, `{"description":` + strings.Repeat(`"x"`, 1) + `}x`} {
		if _, err := ParseMetadata([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestManifestSignature(t *testing.T) {
	manifest := "// swift-tools-version:5.9\nimport PackageDescription\n\nlet package = Package(name: \"Demo\")\n"
	signed, format, signature, found, err := ManifestSignature(manifest + "\n// signature: cms-1.0.0;AQID")
	if err != nil || !found || signed != manifest || format != SignatureFormat || string(signature) != "\x01\x02\x03" {
		t.Fatal("signed manifest", signed, format, signature, found, err)
	}
	if _, _, _, found, err := ManifestSignature(manifest); found || err != nil {
		t.Fatal("an unsigned manifest carried a signature", found, err)
	}
	// A signature that is not the last line is an ordinary comment.
	if _, _, _, found, err := ManifestSignature(manifest + "// signature: cms-1.0.0;AQID\n"); found || err != nil {
		t.Fatal("a non-final signature line", found, err)
	}
	for _, bad := range []string{"\n// signature: cms-1.0.0;", "\n// signature: cms-1.0.0", "\n// signature: ;AQID", "\n// signature: cms-1.0.0;not base64!", "\n// signature: cms-1.0.0;" + strings.Repeat("A", 90000)} {
		if _, _, _, found, err := ManifestSignature(manifest + bad); !found || !errors.Is(err, ErrPackage) {
			t.Fatal("accepted a malformed signature line", bad[:min(len(bad), 40)], found, err)
		}
	}
	if _, _, _, found, err := ManifestSignature("// signature: cms-1.0.0;AQID"); !found || !errors.Is(err, ErrPackage) {
		t.Fatal("a manifest that is only a signature line", found, err)
	}
}
