// SPDX-License-Identifier: BUSL-1.1
package conanpkg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"strings"
	"testing"
)

type member struct {
	name, body, link string
	kind             byte
}

func archive(t *testing.T, members ...member) []byte {
	t.Helper()
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	w := tar.NewWriter(z)
	for _, m := range members {
		h := &tar.Header{Name: m.name, Mode: 0644, Typeflag: m.kind, Linkname: m.link, Size: int64(len(m.body))}
		if m.kind != tar.TypeReg {
			h.Size = 0
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if m.kind == tar.TypeReg {
			_, _ = w.Write([]byte(m.body))
		}
	}
	if w.Close() != nil || z.Close() != nil {
		t.Fatal("archive")
	}
	return out.Bytes()
}

func inspect(t *testing.T, data []byte) (*Archive, error) {
	t.Helper()
	a, err := InspectArchive(context.Background(), bytes.NewReader(data), int64(len(data)))
	return &a, err
}

// The manifests and revisions below are exactly what stock Conan 2.35 wrote
// for a recipe with one exported source and its package.
func TestManifestDerivesTheClientRevisions(t *testing.T) {
	recipe, err := ParseManifest([]byte("1796347336\nconanfile.py: 5302fb3ba9555d8f631b1b98a034a085\nexport_source/src/words.txt: b1946ac92492d2347c6235b4d2611184\n"))
	if err != nil || recipe.Revision() != "45a09e670a216d8d52f63d92d5f3cd7d" {
		t.Fatal("recipe revision", err, recipe.Revision())
	}
	pkg, err := ParseManifest([]byte("1796347336\nconaninfo.txt: d41d8cd98f00b204e9800998ecf8427e\nshare/made.txt: 997710386ced649a27695de80cdd0721\nshare/words.txt: b1946ac92492d2347c6235b4d2611184\n"))
	if err != nil || pkg.Revision() != "c082e483e207f03c10df359bb79a3046" {
		t.Fatal("package revision", err, pkg.Revision())
	}
	for label, text := range map[string]string{
		"no newline":     "1\nconanfile.py: 5302fb3ba9555d8f631b1b98a034a085",
		"unsorted":       "1\nz: 5302fb3ba9555d8f631b1b98a034a085\na: 5302fb3ba9555d8f631b1b98a034a085\n",
		"duplicate":      "1\na: 5302fb3ba9555d8f631b1b98a034a085\na: 5302fb3ba9555d8f631b1b98a034a085\n",
		"escape":         "1\n../a: 5302fb3ba9555d8f631b1b98a034a085\n",
		"upper md5":      "1\na: 5302FB3BA9555D8F631B1B98A034A085\n",
		"bad time":       "01\na: 5302fb3ba9555d8f631b1b98a034a085\n",
		"absolute":       "1\n/a: 5302fb3ba9555d8f631b1b98a034a085\n",
		"blank line":     "1\n\na: 5302fb3ba9555d8f631b1b98a034a085\n",
		"missing sum":    "1\na:\n",
		"not a manifest": "conanfile.py\n",
	} {
		if _, err := ParseManifest([]byte(text)); err == nil {
			t.Error(label, "accepted")
		}
	}
}

func TestVerifyBindsRevisionsToExactBytes(t *testing.T) {
	conanfile := []byte("from conan import ConanFile\n")
	words := "hello\n"
	m := Manifest{Time: 1, Files: map[string]string{RecipeFile: TextSum(conanfile), "export_source/src/words.txt": TextSum([]byte(words)), "conandata.yml": TextSum([]byte("x: 1\n"))}}
	sources, err := inspect(t, archive(t, member{name: "src", kind: tar.TypeDir}, member{name: "src/words.txt", body: words, kind: tar.TypeReg}))
	if err != nil {
		t.Fatal(err)
	}
	export, err := inspect(t, archive(t, member{name: "conandata.yml", body: "x: 1\n", kind: tar.TypeReg}))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRecipe(m.Revision(), m, conanfile, export, sources); err != nil {
		t.Fatal("matching recipe", err)
	}
	extra, _ := inspect(t, archive(t, member{name: "src/words.txt", body: words, kind: tar.TypeReg}, member{name: "src/more.txt", body: "x", kind: tar.TypeReg}))
	changed, _ := inspect(t, archive(t, member{name: "src/words.txt", body: "changed\n", kind: tar.TypeReg}))
	for label, check := range map[string]error{
		"wrong revision":  VerifyRecipe("00000000000000000000000000000000", m, conanfile, export, sources),
		"changed recipe":  VerifyRecipe(m.Revision(), m, append(conanfile, '#'), export, sources),
		"unlisted source": VerifyRecipe(m.Revision(), m, conanfile, export, extra),
		"changed source":  VerifyRecipe(m.Revision(), m, conanfile, export, changed),
		"missing sources": VerifyRecipe(m.Revision(), m, conanfile, export, nil),
		"missing export":  VerifyRecipe(m.Revision(), m, conanfile, nil, sources),
	} {
		if check == nil {
			t.Error(label, "verified")
		}
	}

	info := []byte{}
	pkgFiles := map[string]string{InfoFile: TextSum(info), "lib/libw.so.1": TextSum([]byte("elf")), "lib/libw.so": TextSum([]byte("libw.so.1"))}
	pm := Manifest{Time: 1, Files: pkgFiles}
	pkg, err := inspect(t, archive(t, member{name: "lib/libw.so.1", body: "elf", kind: tar.TypeReg}, member{name: "lib/libw.so", link: "libw.so.1", kind: tar.TypeSymlink},
		member{name: "include", link: "lib", kind: tar.TypeSymlink}))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPackage(pm.Revision(), pm, info, pkg); err != nil {
		t.Fatal("matching package with a file and a folder symlink", err)
	}
	if VerifyPackage(pm.Revision(), pm, []byte("x"), pkg) == nil || VerifyPackage(pm.Revision(), pm, info, nil) == nil {
		t.Fatal("changed info or missing archive verified")
	}
	empty, err := inspect(t, archive(t))
	only := Manifest{Time: 1, Files: map[string]string{InfoFile: TextSum(info)}}
	if err != nil || VerifyPackage(only.Revision(), only, info, empty) != nil {
		t.Fatal("empty package", err)
	}
}

func TestInspectArchiveRefusesUnsafeMembers(t *testing.T) {
	for label, data := range map[string][]byte{
		"escape":         archive(t, member{name: "../x", body: "x", kind: tar.TypeReg}),
		"absolute":       archive(t, member{name: "/x", body: "x", kind: tar.TypeReg}),
		"duplicate":      archive(t, member{name: "x", body: "x", kind: tar.TypeReg}, member{name: "x", body: "y", kind: tar.TypeReg}),
		"escaping link":  archive(t, member{name: "a/l", link: "../../etc", kind: tar.TypeSymlink}),
		"absolute link":  archive(t, member{name: "l", link: "/etc/passwd", kind: tar.TypeSymlink}),
		"hard link":      archive(t, member{name: "x", body: "x", kind: tar.TypeReg}, member{name: "h", link: "x", kind: tar.TypeLink}),
		"device":         archive(t, member{name: "d", kind: tar.TypeChar}),
		"backslash":      archive(t, member{name: `a\b`, body: "x", kind: tar.TypeReg}),
		"not an archive": []byte("plain bytes, certainly not gzip at all"),
		"truncated":      archive(t, member{name: "x", body: "x", kind: tar.TypeReg})[:30],
	} {
		if _, err := inspect(t, data); err == nil {
			t.Error(label, "accepted")
		}
	}
}

func TestReferencesAndPaths(t *testing.T) {
	ref, ok := ParseReference("words", "1.0", "_", "_")
	if !ok || ref.String() != "words/1.0@_/_" {
		t.Fatal("reference", ref)
	}
	p := PackagePath(ref, "c082e483e207f03c10df359bb79a3046", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "c082e483e207f03c10df359bb79a3046", PackageArchive)
	l, ok := ParsePath(p)
	if !ok || l.Reference != ref || l.File != PackageArchive || l.PackageID == "" {
		t.Fatal("package path", p, l)
	}
	if l, ok := ParsePath(RecipePath(ref, "45a09e670a216d8d52f63d92d5f3cd7d", RecipeFile)); !ok || l.PackageID != "" || l.File != RecipeFile {
		t.Fatal("recipe path", l)
	}
	for _, bad := range [][4]string{{"Words", "1.0", "_", "_"}, {"w", "1.0", "_", "_"}, {"words", "1.0", "user", "_"}, {"words", "../x", "_", "_"}, {"words", "1.", "_", "_"}} {
		if _, ok := ParseReference(bad[0], bad[1], bad[2], bad[3]); ok {
			t.Error("accepted reference", bad)
		}
	}
	// Metadata files are named metadata/ and safe components, under a recipe
	// or a package revision.
	const rrev, pkg = "45a09e670a216d8d52f63d92d5f3cd7d", "da39a3ee5e6b4b0d3255bfef95601890afd80709"
	for path, file := range map[string]string{
		RecipePath(ref, rrev, "metadata/logs/build.log"):                "metadata/logs/build.log",
		PackagePath(ref, rrev, pkg, rrev, "metadata/sign/pkgsign.json"): "metadata/sign/pkgsign.json",
		RecipePath(ref, rrev, "metadata/sbom.cdx.json"):                 "metadata/sbom.cdx.json",
	} {
		if l, ok := ParsePath(path); !ok || l.File != file || !IsMetadata(l.File) {
			t.Fatal("metadata path", path, l)
		}
	}
	for _, bad := range []string{"metadata/", "metadata/../x", "metadata/.hidden", "metadata/a//b", "meta/x", "metadata/" + strings.Repeat("a/", 8) + "b", "metadata/x y"} {
		if IsMetadata(bad) {
			t.Error("accepted metadata name", bad)
		}
	}
	for _, bad := range []string{
		"conan/words/1.0/_/_/45a09e670a216d8d52f63d92d5f3cd7d/export/metadata",
		"conan/words/1.0/_/_/45a09e670a216d8d52f63d92d5f3cd7d/export/other/x.log",
		"conan/words/1.0/_/_/45a09e670a216d8d52f63d92d5f3cd7d/export/metadata/../conanfile.py",
		"conan/words/1.0/_/_/45A09E670A216D8D52F63D92D5F3CD7D/export/conanfile.py",
		"conan/words/1.0/_/_/45a09e670a216d8d52f63d92d5f3cd7d/package/abc/45a09e670a216d8d52f63d92d5f3cd7d/conaninfo.txt",
		"conan/words/1.0/_/_/45a09e670a216d8d52f63d92d5f3cd7d/export/conan_export.txz",
	} {
		if _, ok := ParsePath(bad); ok {
			t.Error("accepted path", bad)
		}
	}
}
