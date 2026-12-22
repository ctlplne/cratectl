// SPDX-License-Identifier: BUSL-1.1
package mlrepo

import (
	"bytes"
	"strings"
	"testing"
)

var hash = strings.Repeat("ab", 32)

func file(path, size, sha string) string {
	return `{"artifact_path":"` + path + `","size":` + size + `,"checksums":{"sha2":"` + sha + `"}}`
}

func model(files string) string {
	return `{"created_date":"2026-12-22T06:41:10.12","model_artifacts":[` + files + `],"model_format":{"framework":"files","framework_version":"","serialization_format":"files","runtime":"python","runtime_version":"3.13.1"}}`
}

func TestManifestIsStoredInOneForm(t *testing.T) {
	e := Entity{"model", "team/fraud", "1.0"}
	raw := model(file("weights/b.bin", "4", hash) + "," + file("a b.txt", "4", hash))
	m, err := Parse([]byte(raw), e, map[string]string{"stage": "test"})
	if err != nil {
		t.Fatal(err)
	}
	data, err := Encode(m)
	if err != nil || m.Models[0].Path != "a b.txt" {
		t.Fatal(err, m.Models)
	}
	again, err := Parse(data, e, nil)
	if err != nil {
		t.Fatal(err)
	}
	if twice, err := Encode(again); err != nil || !bytes.Equal(data, twice) {
		t.Fatal("the stored form changed", err)
	}
	if len(again.Files()) != 1 || again.Properties["stage"] != "test" {
		t.Fatal(again)
	}
	if _, err := Parse(data, Entity{"model", "team/other", "1.0"}, nil); err == nil {
		t.Fatal("a manifest moved to another model")
	}
	if e.ManifestPath() != "models/team/fraud/1.0/model-manifest.json" {
		t.Fatal(e.ManifestPath())
	}
}

func TestParseRefusesUnsafeManifests(t *testing.T) {
	e := Entity{"model", "fraud", "1.0"}
	good := file("weights.bin", "4", hash)
	for name, raw := range map[string]string{
		"empty": "", "no files": model(""), "null": "null", "duplicate member": `{"created_date":"2026-12-22T06:41:10","created_date":"x"}`,
		"no format":             strings.Replace(model(good), `,"model_format"`, `,"other"`, 1),
		"dataset files":         strings.Replace(model(good), "model_artifacts", "dataset_artifacts", 1),
		"no date":               strings.Replace(model(good), "2026-12-22T06:41:10.12", "", 1),
		"same path":             model(good + "," + good),
		"file as directory":     model(good + "," + file("weights.bin/x", "4", hash)),
		"two sizes, one digest": model(good + "," + file("b", "5", hash)),
		"negative size":         model(file("a", "-1", hash)), "bad digest": model(file("a", "1", "xyz")),
		"traversal": model(file("../a", "1", hash)), "inner traversal": model(file("a/../../b", "1", hash)), "absolute": model(file("/a", "1", hash)),
		"dots": model(file("a/.../b", "1", hash)), "padded": model(file("a/.. /b", "1", hash)), "backslash": model(file(`a\\b`, "1", hash)),
		"escape": model(file("a%2e", "1", hash)), "query": model(file("a?b", "1", hash)), "control": model(file(`a\u0001`, "1", hash)),
	} {
		if m, err := Parse([]byte(raw), e, nil); err == nil {
			t.Error("accepted", name, m)
		}
	}
	if _, err := Parse([]byte(model(good)), e, map[string]string{"k": "a\nb"}); err == nil {
		t.Error("accepted a control character in a property")
	}
}

func TestParseEntityIsUnambiguous(t *testing.T) {
	for p, want := range map[string]Entity{
		"models/a/1.0/files/x/y":                  {"model", "a", "1.0"},
		"models/a/b/1.0/files/files/z":            {"model", "a/b", "1.0"},
		"models/a/b/code/code.zip":                {"model", "a", "b"},
		"datasets/a/b/c/dataset-manifest.json":    {"dataset", "a/b", "c"},
		"models/a/b/model-manifest.json":          {"model", "a", "b"},
		"models/a/b/dependencies/requirements.in": {"model", "a", "b"},
	} {
		if e, _, ok := ParseEntity(p); !ok || e != want {
			t.Error(p, e, ok)
		}
	}
	for _, p := range []string{"models/a/objects/" + hash, "models/a/tmp/1.0/123/files/x", "models/a/1.0", "models/a/1.0/files", "models/a/1.0/dataset-manifest.json",
		"other/a/1.0/files/x", "models/a/1.0/files/../x", "models/files/1.0/files/x", "models//1.0/files/x", "models/a/b/c/d/files/x"} {
		if e, rest, ok := ParseEntity(p); ok {
			t.Error("accepted", p, e, rest)
		}
	}
}

func FuzzManifest(f *testing.F) {
	f.Add([]byte(model(file("a", "1", hash))), "1.0")
	f.Fuzz(func(t *testing.T, raw []byte, version string) {
		e := Entity{"model", "fraud", version}
		if !e.Valid() {
			return
		}
		m, err := Parse(raw, e, nil)
		if err != nil {
			return
		}
		data, err := Encode(m)
		if err != nil {
			return
		}
		again, err := Parse(data, e, nil)
		if err != nil {
			t.Fatal("the stored form does not parse", err)
		}
		if twice, err := Encode(again); err != nil || !bytes.Equal(data, twice) {
			t.Fatal("the stored form is not stable")
		}
		for _, x := range again.Models {
			if back, rest, ok := ParseEntity(e.FilePath("files", x.Path)); !ok || back != e || rest != "files/"+x.Path {
				t.Fatal("a stored file has no address", x.Path)
			}
		}
	})
}
