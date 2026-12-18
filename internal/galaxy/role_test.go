// SPDX-License-Identifier: BUSL-1.1
package galaxy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"testing"
)

func roleArchive(t *testing.T, files map[string]string, links ...string) []byte {
	return roleArchiveLinks(t, files, links, "main.yml")
}

func roleArchiveLinks(t *testing.T, files map[string]string, links []string, target string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for name, body := range files {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	for _, link := range links {
		if err := w.WriteHeader(&tar.Header{Name: link, Linkname: target, Typeflag: tar.TypeSymlink}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil || z.Close() != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestInspectRole(t *testing.T) {
	meta := "galaxy_info:\n  role_name: base\ndependencies: []\n"
	for label, files := range map[string]map[string]string{
		"top-level directory": {"base/meta/main.yml": meta, "base/tasks/main.yml": "- debug: msg=hi\n"},
		"at the root":         {"meta/main.yml": meta, "tasks/main.yml": "[]\n"},
		"main.yaml":           {"base/meta/main.yaml": meta},
	} {
		data := roleArchive(t, files, "base/tasks/link.yml")
		if err := InspectRole(context.Background(), bytes.NewReader(data), int64(len(data))); err != nil {
			t.Fatal(label, err)
		}
	}
	for label, data := range map[string][]byte{
		"no meta":          roleArchive(t, map[string]string{"base/tasks/main.yml": "[]\n"}),
		"two directories":  roleArchive(t, map[string]string{"a/meta/main.yml": meta, "b/tasks/main.yml": "[]\n"}),
		"escaping path":    roleArchive(t, map[string]string{"base/meta/main.yml": meta, "../escape": "x"}),
		"absolute path":    roleArchive(t, map[string]string{"base/meta/main.yml": meta, "/etc/passwd": "x"}),
		"escaping symlink": roleArchiveLinks(t, map[string]string{"base/meta/main.yml": meta}, []string{"base/tasks/link.yml"}, "../../outside"),
		"absolute symlink": roleArchiveLinks(t, map[string]string{"base/meta/main.yml": meta}, []string{"base/tasks/link.yml"}, "/etc/passwd"),
		"symlinked meta":   roleArchiveLinks(t, map[string]string{"base/meta/real.yml": meta}, []string{"base/meta/main.yml"}, "real.yml"),
		"not gzip":         []byte("this is not a gzip archive at all......"),
	} {
		if err := InspectRole(context.Background(), bytes.NewReader(data), int64(len(data))); err == nil {
			t.Fatal("accepted", label)
		}
	}
	for _, c := range []struct {
		path string
		ok   bool
	}{{"roles/demo/base/1.0.0.tar.gz", true}, {"roles/demo/my-role_2/1.2.3-rc.1.tar.gz", true}, {"roles/Demo/base/1.0.0.tar.gz", false},
		{"roles/demo/base/1.0.tar.gz", false}, {"roles/demo/base/x/1.0.0.tar.gz", false}, {"collections/demo-base-1.0.0.tar.gz", false}} {
		if _, _, _, ok := ParseRolePath(c.path); ok != c.ok {
			t.Fatal("ParseRolePath", c.path, ok)
		}
	}
}
