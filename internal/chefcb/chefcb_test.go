// SPDX-License-Identifier: BUSL-1.1
package chefcb

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"testing"
)

func cookbook(t *testing.T, entries ...[2]string) []byte {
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

func TestInspectReadsOnlyMetadataJSON(t *testing.T) {
	c, ok := ParseArchivePath("cookbooks/app/1.2.0/app-1.2.0.tar.gz")
	if !ok {
		t.Fatal("path")
	}
	good := `{"name": "app", "version": "1.2.0", "dependencies": {"base": ">= 1.0", "util": "~> 2.1.0"}}`
	if doc, err := Inspect(context.Background(), bytes.NewReader(cookbook(t, [2]string{"app/metadata.json", good}, [2]string{"app/recipes/default.rb", "log 'hi'\n"})), c); err != nil || string(doc) != good {
		t.Fatal(err)
	}
	for name, archive := range map[string][]byte{
		"metadata.rb only": cookbook(t, [2]string{"app/metadata.rb", "name 'app'\nversion '1.2.0'\n"}),
		"other name":       cookbook(t, [2]string{"app/metadata.json", `{"name": "other", "version": "1.2.0"}`}),
		"other version":    cookbook(t, [2]string{"app/metadata.json", `{"name": "app", "version": "1.3.0"}`}),
		"bad constraint":   cookbook(t, [2]string{"app/metadata.json", `{"name": "app", "version": "1.2.0", "dependencies": {"base": "latest"}}`}),
		"two roots":        cookbook(t, [2]string{"app/metadata.json", good}, [2]string{"other/x", ""}),
		"traversal":        cookbook(t, [2]string{"app/metadata.json", good}, [2]string{"../x", ""}),
	} {
		if _, err := Inspect(context.Background(), bytes.NewReader(archive), c); err == nil {
			t.Fatal("accepted", name)
		}
	}
	for _, p := range []string{"cookbooks/app/1.2.0/other-1.2.0.tar.gz", "cookbooks/app/v1/app-v1.tar.gz", "cookbooks/app/1.2.3.4/app-1.2.3.4.tar.gz"} {
		if _, ok := ParseArchivePath(p); ok {
			t.Fatal("accepted", p)
		}
	}
}
