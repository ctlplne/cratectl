// SPDX-License-Identifier: BUSL-1.1
package puppetmod

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"testing"
)

func release(t *testing.T, entries ...[2]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	w := tar.NewWriter(compressed)
	for _, e := range entries {
		if err := w.WriteHeader(&tar.Header{Name: e[0], Mode: 0o644, Size: int64(len(e[1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil || compressed.Close() != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestInspectBindsMetadataToTheFileName(t *testing.T) {
	c, ok := ParseFilePath("v3/files/acme-motd-1.2.0.tar.gz")
	if !ok || c.Full() != "acme-motd" || c.Version != "1.2.0" {
		t.Fatal(c, ok)
	}
	good := `{"name": "acme/motd", "version": "1.2.0", "dependencies": [{"name": "acme-base", "version_requirement": ">= 1.0.0 < 2.0.0"}]}`
	if doc, err := Inspect(context.Background(), bytes.NewReader(release(t, [2]string{"acme-motd-1.2.0/metadata.json", good}, [2]string{"acme-motd-1.2.0/manifests/init.pp", "class motd {}\n"})), c); err != nil || string(doc) != good {
		t.Fatal(err)
	}
	for name, archive := range map[string][]byte{
		"other module":    release(t, [2]string{"x/metadata.json", `{"name": "acme-other", "version": "1.2.0"}`}),
		"other version":   release(t, [2]string{"x/metadata.json", `{"name": "acme-motd", "version": "1.3.0"}`}),
		"bad dependency":  release(t, [2]string{"x/metadata.json", `{"name": "acme-motd", "version": "1.2.0", "dependencies": [{"name": "../x"}]}`}),
		"nested metadata": release(t, [2]string{"x/sub/metadata.json", `{"name": "acme-motd", "version": "1.2.0"}`}),
		"two roots":       release(t, [2]string{"x/metadata.json", `{"name": "acme-motd", "version": "1.2.0"}`}, [2]string{"y/z", ""}),
		"traversal":       release(t, [2]string{"x/metadata.json", `{"name": "acme-motd", "version": "1.2.0"}`}, [2]string{"../z", ""}),
		"no metadata":     release(t, [2]string{"x/README", ""}),
	} {
		if _, err := Inspect(context.Background(), bytes.NewReader(archive), c); err == nil {
			t.Fatal("accepted", name)
		}
	}
	for _, p := range []string{"v3/files/Acme-motd-1.2.0.tar.gz", "v3/files/acme-motd-1.2.tar.gz", "v3/files/acme-motd-1.2.0.zip", "v3/files/acme-9motd-1.2.0.tar.gz"} {
		if _, ok := ParseFilePath(p); ok {
			t.Fatal("accepted", p)
		}
	}
}

func TestIdentifyReadsTheCoordinateFromMetadata(t *testing.T) {
	good := `{"name": "acme/motd", "version": "1.2.0", "dependencies": [{"name": "acme-base", "version_requirement": ">= 1.0.0"}]}`
	c, doc, err := Identify(context.Background(), bytes.NewReader(release(t, [2]string{"acme-motd-1.2.0/metadata.json", good})))
	if err != nil || c != (Coordinate{Owner: "acme", Name: "motd", Version: "1.2.0"}) || string(doc) != good {
		t.Fatal(c, err)
	}
	for name, archive := range map[string][]byte{
		"invalid owner":   release(t, [2]string{"x/metadata.json", `{"name": "Acme-motd", "version": "1.2.0"}`}),
		"invalid module":  release(t, [2]string{"x/metadata.json", `{"name": "acme-9motd", "version": "1.2.0"}`}),
		"invalid version": release(t, [2]string{"x/metadata.json", `{"name": "acme-motd", "version": "1.2"}`}),
		"no name":         release(t, [2]string{"x/metadata.json", `{"version": "1.2.0"}`}),
		"bad dependency":  release(t, [2]string{"x/metadata.json", `{"name": "acme-motd", "version": "1.2.0", "dependencies": [{"name": "../x"}]}`}),
		"two roots":       release(t, [2]string{"x/metadata.json", `{"name": "acme-motd", "version": "1.2.0"}`}, [2]string{"y/z", ""}),
		"no metadata":     release(t, [2]string{"x/README", ""}),
		"not an archive":  []byte("not gzip"),
	} {
		if _, _, err := Identify(context.Background(), bytes.NewReader(archive)); err == nil {
			t.Fatal("identified", name)
		}
	}
}

func TestValidOwnerPrefix(t *testing.T) {
	for prefix, want := range map[string]bool{"acme/": true, "acme/motd/": true, "acme/motd_2/": true, "acme": false, "Acme/": false, "acme/Motd/": false,
		"acme/motd": false, "acme/motd/x/": false, "v3/files/acme-motd-": false, "acme/2motd/": false, "/": false} {
		if ValidOwnerPrefix(prefix) != want {
			t.Fatal(prefix, !want)
		}
	}
}
