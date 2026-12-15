// SPDX-License-Identifier: BUSL-1.1
package bazelreg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"testing"
)

func archive(t *testing.T, entries ...[2]string) []byte {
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

func TestInspectBindsTheArchivesOwnModuleFile(t *testing.T) {
	c := Coordinate{Name: "greet", Version: "1.0.0"}
	module := "module(\n    name = \"greet\",  # the module\n    version = \"1.0.0\",\n    compatibility_level = 1,\n)\n"
	got, err := Inspect(context.Background(), bytes.NewReader(archive(t, [2]string{"greet-1.0.0/MODULE.bazel", module}, [2]string{"greet-1.0.0/BUILD.bazel", ""})), c)
	if err != nil || got.StripPrefix != "greet-1.0.0" || string(got.ModuleFile) != module {
		t.Fatal(err, got)
	}
	for name, a := range map[string][]byte{
		"other name":       archive(t, [2]string{"greet/MODULE.bazel", `module(name = "other", version = "1.0.0")`}),
		"other version":    archive(t, [2]string{"greet/MODULE.bazel", `module(name = "greet", version = "2.0.0")`}),
		"no module file":   archive(t, [2]string{"greet/BUILD.bazel", ""}),
		"nested file":      archive(t, [2]string{"greet/sub/MODULE.bazel", `module(name = "greet", version = "1.0.0")`}),
		"two roots":        archive(t, [2]string{"greet/MODULE.bazel", `module(name = "greet", version = "1.0.0")`}, [2]string{"other/x", ""}),
		"traversal":        archive(t, [2]string{"greet/MODULE.bazel", `module(name = "greet", version = "1.0.0")`}, [2]string{"../x", ""}),
		"two module calls": archive(t, [2]string{"greet/MODULE.bazel", "module(name = \"greet\", version = \"1.0.0\")\nmodule(name = \"greet\", version = \"1.0.0\")\n"}),
		"computed name":    archive(t, [2]string{"greet/MODULE.bazel", `module(name = NAME, version = "1.0.0")`}),
		"not gzip":         []byte("plain"),
	} {
		if _, err := Inspect(context.Background(), bytes.NewReader(a), c); err == nil {
			t.Fatal("accepted", name)
		}
	}
}

func TestArchivePathsAndNames(t *testing.T) {
	c := Coordinate{Name: "rules_x.y-z", Version: "1.2.3-rc.1+b"}
	if got, ok := ParseArchivePath(ArchivePath(c)); !ok || got != c {
		t.Fatal(got, ok)
	}
	for _, p := range []string{"archives/greet/1.0.0/other-1.0.0.tar.gz", "archives/Greet/1.0.0/Greet-1.0.0.tar.gz", "archives/greet/../greet-..tar.gz", "modules/greet/1.0.0/source.json"} {
		if _, ok := ParseArchivePath(p); ok {
			t.Fatal("accepted", p)
		}
	}
}
