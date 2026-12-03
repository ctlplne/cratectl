// SPDX-License-Identifier: BUSL-1.1
package tfmodule

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"slices"
	"testing"
)

type member struct {
	name string
	kind byte
	body string
}

func archive(t *testing.T, members ...member) []byte {
	t.Helper()
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	w := tar.NewWriter(z)
	for _, m := range members {
		kind := m.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		header := &tar.Header{Name: m.name, Typeflag: kind, Mode: 0o644, Size: int64(len(m.body))}
		if kind == tar.TypeSymlink {
			header.Size, header.Linkname = 0, "/etc/passwd"
		}
		if err := w.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(m.body)); err != nil && kind == tar.TypeReg {
			t.Fatal(err)
		}
	}
	if w.Close() != nil || z.Close() != nil {
		t.Fatal("archive")
	}
	return out.Bytes()
}

func TestInspectFindsRootConfigurationAndRefusesUnsafeArchives(t *testing.T) {
	good := archive(t, member{name: "./", kind: tar.TypeDir}, member{name: "main.tf", body: "output \"x\" { value = 1 }"},
		member{name: "variables.tf.json", body: "{}"}, member{name: "modules", kind: tar.TypeDir}, member{name: "modules/inner/main.tf", body: "#"})
	root, err := Inspect(context.Background(), bytes.NewReader(good), int64(len(good)))
	if err != nil || !slices.Equal(root, []string{"main.tf", "variables.tf.json"}) {
		t.Fatal(root, err)
	}
	for name, bad := range map[string][]byte{
		"no root configuration": archive(t, member{name: "modules/inner/main.tf", body: "#"}),
		"link":                  archive(t, member{name: "main.tf", body: "#"}, member{name: "secret", kind: tar.TypeSymlink}),
		"escape":                archive(t, member{name: "main.tf", body: "#"}, member{name: "../outside.tf", body: "#"}),
		"case collision":        archive(t, member{name: "main.tf", body: "#"}, member{name: "Main.tf", body: "#"}),
		"not gzip":              []byte("plain text that is long enough to pass the size floor"),
		"truncated":             good[:len(good)/2],
	} {
		if _, err := Inspect(context.Background(), bytes.NewReader(bad), int64(len(bad))); !errors.Is(err, ErrModule) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAddressesAndVersions(t *testing.T) {
	a, ok := ParseAddress("Example", "Greeter", "null")
	if !ok || a.Key() != "example/greeter/null" || ArchivePath(a, "1.1.0") != "modules/example/greeter/null/1.1.0.tar.gz" {
		t.Fatal(a, ok)
	}
	if back, version, ok := ParseArchivePath("modules/example/greeter/null/1.1.0.tar.gz"); !ok || back.Key() != a.Key() || version != "1.1.0" {
		t.Fatal("archive path", back, version)
	}
	for _, bad := range []string{"modules/Example/greeter/null/1.1.0.tar.gz", "modules/example/greeter/null/v1.1.0.tar.gz", "modules/example/greeter/1.1.0.tar.gz"} {
		if _, _, ok := ParseArchivePath(bad); ok {
			t.Error("accepted", bad)
		}
	}
	if _, ok := ParseAddress("a__b", "x", "aws"); !ok {
		t.Fatal("underscore namespace refused")
	}
	if _, ok := ParseAddress("-a", "x", "aws"); ok || ValidVersion("v1.0.0") || ValidVersion("1.0") || !ValidVersion("1.0.0-beta.1") {
		t.Fatal("address/version rules")
	}
}
