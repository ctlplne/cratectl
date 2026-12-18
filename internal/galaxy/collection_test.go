// SPDX-License-Identifier: BUSL-1.1
package galaxy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"os"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

func sum(data string) string {
	h := crypt.CompatibilityHash("sha256")
	h.Write([]byte(data))
	return hex.EncodeToString(h.Sum(nil))
}

type entry struct {
	name, body, link string
	kind             byte
}

// build writes a collection the way ansible-galaxy does: MANIFEST.json and
// FILES.json first, then the listed members.
func build(t *testing.T, info map[string]any, listed []map[string]any, members []entry, edit func(m map[string]any)) []byte {
	t.Helper()
	filesJSON, err := json.Marshal(map[string]any{"files": listed, "format": 1})
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{"collection_info": info, "format": 1,
		"file_manifest_file": map[string]any{"name": "FILES.json", "ftype": "file", "chksum_type": "sha256", "chksum_sha256": sum(string(filesJSON)), "format": 1}}
	if edit != nil {
		edit(m)
	}
	manifestJSON, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	all := append([]entry{{name: "MANIFEST.json", body: string(manifestJSON), kind: tar.TypeReg}, {name: "FILES.json", body: string(filesJSON), kind: tar.TypeReg}}, members...)
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	w := tar.NewWriter(z)
	for _, e := range all {
		h := &tar.Header{Name: e.name, Mode: 0644, Typeflag: e.kind, Linkname: e.link, Size: int64(len(e.body))}
		if e.kind != tar.TypeReg {
			h.Size = 0
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.kind == tar.TypeReg {
			_, _ = w.Write([]byte(e.body))
		}
	}
	if w.Close() != nil || z.Close() != nil {
		t.Fatal("archive")
	}
	return out.Bytes()
}

func file(name, body string) map[string]any {
	return map[string]any{"name": name, "ftype": "file", "chksum_type": "sha256", "chksum_sha256": sum(body), "format": 1}
}

func dir(name string) map[string]any {
	return map[string]any{"name": name, "ftype": "dir", "chksum_type": nil, "chksum_sha256": nil, "format": 1}
}

func inspect(data []byte) (Collection, error) {
	return Inspect(context.Background(), bytes.NewReader(data), int64(len(data)))
}

func TestInspectAcceptsTheStockBuild(t *testing.T) {
	data, err := os.ReadFile("testdata/demo-words-1.0.0.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	c, err := inspect(data)
	if err != nil || c.Namespace != "demo" || c.Name != "words" || c.Version != "1.0.0" || len(c.Dependencies) != 0 {
		t.Fatal("stock ansible-galaxy 2.22 build", c, err)
	}
}

func TestInspectBindsEveryMemberToTheManifests(t *testing.T) {
	info := map[string]any{"namespace": "demo", "name": "greeter", "version": "1.2.0", "dependencies": map[string]any{"demo.words": ">=1.0.0"}}
	listed := []map[string]any{dir("."), dir("files"), file("files/a.txt", "a\n"), file("files/b.txt", "a\n")}
	members := []entry{{name: "files", kind: tar.TypeDir}, {name: "files/a.txt", body: "a\n", kind: tar.TypeReg}, {name: "files/b.txt", link: "a.txt", kind: tar.TypeSymlink}}
	c, err := inspect(build(t, info, listed, members, nil))
	if err != nil || c.Version != "1.2.0" || c.Dependencies["demo.words"] != ">=1.0.0" {
		t.Fatal("valid collection", c, err)
	}
	bad := func(i map[string]any, l []map[string]any, m []entry, edit func(map[string]any)) []byte {
		return build(t, i, l, m, edit)
	}
	with := func(key string, value any) map[string]any {
		out := map[string]any{}
		for k, v := range info {
			out[k] = v
		}
		out[key] = value
		return out
	}
	for label, data := range map[string][]byte{
		"changed file":        bad(info, listed, []entry{members[0], {name: "files/a.txt", body: "b\n", kind: tar.TypeReg}, members[2]}, nil),
		"unlisted member":     bad(info, listed, append(members, entry{name: "files/extra.txt", body: "x", kind: tar.TypeReg}), nil),
		"missing member":      bad(info, listed, members[:2], nil),
		"changed FILES.json":  bad(info, listed, members, func(m map[string]any) { m["file_manifest_file"].(map[string]any)["chksum_sha256"] = sum("x") }),
		"escaping link":       bad(info, listed, []entry{members[0], members[1], {name: "files/b.txt", link: "../../etc/passwd", kind: tar.TypeSymlink}}, nil),
		"absolute link":       bad(info, listed, []entry{members[0], members[1], {name: "files/b.txt", link: "/etc/passwd", kind: tar.TypeSymlink}}, nil),
		"escaping member":     bad(info, append(listed, file("../x", "x")), append(members, entry{name: "../x", body: "x", kind: tar.TypeReg}), nil),
		"hard link":           bad(info, listed, []entry{members[0], members[1], {name: "files/b.txt", link: "files/a.txt", kind: tar.TypeLink}}, nil),
		"bad namespace":       bad(with("namespace", "Demo"), listed, members, nil),
		"double underscore":   bad(with("name", "a__b"), listed, members, nil),
		"bad version":         bad(with("version", "1.0"), listed, members, nil),
		"bad dependency name": bad(with("dependencies", map[string]any{"demo": "*"}), listed, members, nil),
		"bad format":          bad(info, listed, members, func(m map[string]any) { m["format"] = 2 }),
		"truncated":           build(t, info, listed, members, nil)[:40],
		"not gzip":            []byte(strings.Repeat("plain bytes ", 8)),
	} {
		if _, err := inspect(data); err == nil {
			t.Error(label, "accepted")
		}
	}
}

func TestFileNames(t *testing.T) {
	if p := ArtifactPath("demo", "words", "1.0.0-rc.1+b-2"); p != "collections/demo-words-1.0.0-rc.1+b-2.tar.gz" {
		t.Fatal(p)
	}
	if ns, name, v, ok := ParseArtifactPath("collections/demo-words-1.0.0-rc.1+b-2.tar.gz"); !ok || ns != "demo" || name != "words" || v != "1.0.0-rc.1+b-2" {
		t.Fatal("parse", ns, name, v)
	}
	for _, bad := range []string{"collections/demo-words-1.0.tar.gz", "collections/Demo-words-1.0.0.tar.gz", "collections/a/demo-words-1.0.0.tar.gz", "demo-words-1.0.0.tar.gz", "collections/demo-words-1.0.0.tgz"} {
		if _, _, _, ok := ParseArtifactPath(bad); ok {
			t.Error("accepted", bad)
		}
	}
}

func TestManifestReturnsTheInspectedManifestBytes(t *testing.T) {
	data, err := os.ReadFile("testdata/demo-words-1.0.0.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	c, manifest, err := Manifest(context.Background(), bytes.NewReader(data), int64(len(data)))
	if err != nil || c.Name != "words" || !bytes.Contains(manifest, []byte(`"collection_info"`)) {
		t.Fatal(c, string(manifest), err)
	}
}
