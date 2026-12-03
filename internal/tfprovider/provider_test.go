// SPDX-License-Identifier: BUSL-1.1
package tfprovider

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

var example = Address{Namespace: "example", Type: "widget"}

func zipped(t *testing.T, files map[string]fs.FileMode) []byte {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for name, mode := range files {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		h.SetMode(mode)
		f, err := w.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if mode.IsRegular() {
			f.Write([]byte("inert provider bytes " + name))
		} else if mode&fs.ModeSymlink != 0 {
			f.Write([]byte("/etc/passwd"))
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func sum(b []byte) string { return crypt.Digest(b) }

type bundleFile struct {
	name string
	body []byte
}

func tarred(t *testing.T, files []bundleFile) []byte {
	t.Helper()
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	for _, f := range files {
		if err := w.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		w.Write(f.body)
	}
	w.Close()
	return out.Bytes()
}

func stageAll(staged map[string][]byte) Stage {
	return func(name string, r io.Reader, size int64) (string, error) {
		b, err := io.ReadAll(r)
		if err != nil || int64(len(b)) != size {
			return "", errors.New("short member")
		}
		staged[name] = b
		return sum(b), nil
	}
}

func validBundle(t *testing.T) []bundleFile {
	linux := zipped(t, map[string]fs.FileMode{"terraform-provider-widget_v1.2.0": 0o755, "LICENSE": 0o644})
	darwin := zipped(t, map[string]fs.FileMode{"terraform-provider-widget": 0o755})
	manifest := []byte(`{"version":1,"metadata":{"protocol_versions":["6.0","5.0"]}}`)
	sums := sum(darwin) + "  terraform-provider-widget_1.2.0_darwin_arm64.zip\n" + sum(linux) + "  terraform-provider-widget_1.2.0_linux_amd64.zip\n" +
		sum(manifest) + "  terraform-provider-widget_1.2.0_manifest.json\n"
	return []bundleFile{
		{"terraform-provider-widget_1.2.0_linux_amd64.zip", linux}, {"terraform-provider-widget_1.2.0_darwin_arm64.zip", darwin},
		{"terraform-provider-widget_1.2.0_manifest.json", manifest}, {"terraform-provider-widget_1.2.0_SHA256SUMS", []byte(sums)},
		{"terraform-provider-widget_1.2.0_SHA256SUMS.sig", []byte("signature checked by the caller")}, {KeyFile, []byte("key checked by the caller")},
	}
}

func TestReadBundleStagesConsistentRelease(t *testing.T) {
	staged := map[string][]byte{}
	b, err := ReadBundle(context.Background(), bytes.NewReader(tarred(t, validBundle(t))), example, "1.2.0", stageAll(staged))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Members) != 6 || len(staged) != 6 || len(b.Protocols) != 2 || b.Protocols[0] != "6.0" || string(b.Key) != "key checked by the caller" {
		t.Fatalf("%+v", b)
	}
	platforms := 0
	for _, m := range b.Members {
		if m.Role == RoleZip {
			platforms++
			exe, err := InspectZip(bytes.NewReader(staged[m.Name]), int64(len(staged[m.Name])), example)
			if err != nil || exe == "" {
				t.Fatal(m.Name, exe, err)
			}
		}
	}
	if platforms != 2 || FilePath(example, "1.2.0", KeyFile) != "providers/example/widget/1.2.0/signing-key.asc" {
		t.Fatal(platforms)
	}
	if a, v, f, ok := ParseFilePath("providers/example/widget/1.2.0/terraform-provider-widget_1.2.0_linux_amd64.zip"); !ok || a.Key() != "example/widget" || v != "1.2.0" || f == "" {
		t.Fatal("file path", a, v, f)
	}
}

func TestReadBundleRefusesInconsistentReleases(t *testing.T) {
	mutate := map[string]func([]bundleFile) []bundleFile{
		"zip absent from sums": func(f []bundleFile) []bundleFile {
			f[3].body = bytes.Join(bytes.SplitAfter(f[3].body, []byte("\n"))[1:], nil)
			return f
		},
		"zip changed after sums": func(f []bundleFile) []bundleFile { f[0].body = append(f[0].body, 0); return f },
		"listed zip missing":     func(f []bundleFile) []bundleFile { return append(f[1:2], f[2:]...) },
		"missing signature":      func(f []bundleFile) []bundleFile { return append(f[:4], f[5]) },
		"missing manifest":       func(f []bundleFile) []bundleFile { return append(f[:2], f[3:]...) },
		"unknown member":         func(f []bundleFile) []bundleFile { return append(f, bundleFile{"README", []byte("x")}) },
		"other provider's zip": func(f []bundleFile) []bundleFile {
			f[0].name = "terraform-provider-other_1.2.0_linux_amd64.zip"
			return f
		},
		"duplicate member": func(f []bundleFile) []bundleFile { return append(f, f[0]) },
		"bad protocols": func(f []bundleFile) []bundleFile {
			f[2].body = []byte(`{"version":1,"metadata":{"protocol_versions":["latest"]}}`)
			return f
		},
	}
	for name, change := range mutate {
		files := change(validBundle(t))
		if _, err := ReadBundle(context.Background(), bytes.NewReader(tarred(t, files)), example, "1.2.0", stageAll(map[string][]byte{})); !errors.Is(err, ErrBundle) {
			t.Fatal(name, err)
		}
	}
	var linked bytes.Buffer
	w := tar.NewWriter(&linked)
	w.WriteHeader(&tar.Header{Name: KeyFile, Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink})
	w.Close()
	if _, err := ReadBundle(context.Background(), &linked, example, "1.2.0", stageAll(map[string][]byte{})); !errors.Is(err, ErrBundle) {
		t.Fatal("linked member", err)
	}
}

func TestInspectZipRefusesUnsafeOrForeignContents(t *testing.T) {
	for name, files := range map[string]map[string]fs.FileMode{
		"symlink":            {"terraform-provider-widget": 0o755, "link": fs.ModeSymlink | 0o777},
		"escape":             {"terraform-provider-widget": 0o755, "../x": 0o644},
		"absolute":           {"terraform-provider-widget": 0o755, "/x": 0o644},
		"no executable":      {"README": 0o644},
		"foreign executable": {"terraform-provider-other": 0o755},
		"case collision":     {"terraform-provider-widget": 0o755, "A": 0o644, "a": 0o644},
	} {
		z := zipped(t, files)
		if _, err := InspectZip(bytes.NewReader(z), int64(len(z)), example); !errors.Is(err, ErrBundle) {
			t.Fatal(name, err)
		}
	}
	if _, ok := ParseAddress("example", "terraform-widget"); ok {
		t.Fatal("reserved type prefix accepted")
	}
	if a, ok := ParseAddress("Example", "Widget"); !ok || a.Key() != "example/widget" {
		t.Fatal("case", a)
	}
	if _, ok := ParseAddress("infra_example", "widget"); ok {
		t.Fatal("underscore namespace accepted")
	}
}
