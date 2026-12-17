// SPDX-License-Identifier: BUSL-1.1
package luarock

import (
	"archive/zip"
	"bytes"
	"slices"
	"strings"
	"testing"
)

const spec = `-- A qualification rock.
rockspec_format = "3.0"
package = "lua-greeter"
version = "1.0-1"
source = { url = "file:///dev/null" }
description = { summary = [[Says hello.]], license = "MIT" }
dependencies = { "lua >= 5.1", "words >= 1.0" }
build = { type = "builtin", modules = { greeter = "greeter.lua" } }
`

func TestParseRockspecReadsLiteralIdentityOnly(t *testing.T) {
	got, err := ParseRockspec([]byte(spec))
	if err != nil || got.Package != "lua-greeter" || got.Version != "1.0-1" {
		t.Fatal(got, err)
	}
	if got, err := ParseRockspec([]byte("package = [==[words]==]\nversion = 'scm-2'\n")); err != nil || got.Package != "words" || got.Version != "scm-2" {
		t.Fatal("long bracket and single quotes", got, err)
	}
	for label, body := range map[string]string{
		"computed version":   "package = \"x\"\nlocal v = \"1.0\"\nversion = v .. \"-1\"\n",
		"concatenated":       "package = \"x\"\nversion = \"1.0\" .. \"-1\"\n",
		"assigned twice":     "package = \"x\"\npackage = \"y\"\nversion = \"1.0-1\"\n",
		"missing version":    "package = \"x\"\n",
		"escaped":            "package = \"x\\65\"\nversion = \"1.0-1\"\n",
		"local":              "local package = \"x\"\nversion = \"1.0-1\"\n",
		"in a function":      "function f() package = \"x\" end\nversion = \"1.0-1\"\n",
		"conditional":        "if true then package = \"x\" end\nversion = \"1.0-1\"\n",
		"call":               "package = (\"x\")\nversion = \"1.0-1\"\n",
		"bad version":        "package = \"x\"\nversion = \"1.0\"\n",
		"uppercase dash":     "package = \"-x\"\nversion = \"1.0-1\"\n",
		"unterminated":       "package = \"x\nversion = \"1.0-1\"\n",
		"unbalanced":         "package = \"x\"\nversion = \"1.0-1\"\nsource = {\n",
		"nul":                "package = \"x\"\x00\nversion = \"1.0-1\"\n",
		"unknown character":  "package = \"x\"\nversion = \"1.0-1\"\n@\n",
		"method call target": "package = \"x\"\nversion = \"1.0-1\":upper()\n",
	} {
		if _, err := ParseRockspec([]byte(body)); err == nil {
			t.Fatal(label, "accepted")
		}
	}
}

func TestFileNamesRoundTripWithDashedNames(t *testing.T) {
	for _, c := range []struct{ name, version, arch string }{{"lua-greeter", "1.0-1", ArchRockspec}, {"words", "2.10.3-12", ArchSource}, {"x", "scm-1", ArchRockspec},
		{"lua-greeter", "1.0-1", "macosx-arm64"}, {"words", "2.10.3-12", "linux-x86_64"}, {"x", "1.0-1", ArchAll}, {"x", "1.0-1", "win32-x86"}} {
		file := FileName(c.name, c.version, c.arch)
		name, version, arch, ok := ParseFileName(file)
		if !ok || name != c.name || version != c.version || arch != c.arch {
			t.Fatal(file, name, version, arch, ok)
		}
	}
	for _, file := range []string{"x-1.0.rockspec", "x-1.0-1.rock", "-1.0-1.rockspec", "X-1.0-1.rockspec", "x-1.0-1.rockspec.sig", "x-1.0-1.rockspec.rock",
		"x-1.0-1.linux.rock", "x-1.0-1.MacOSX-arm64.rock", "x-1.0-1.linux-x86-64-v2.rock", "x-1.0-1.1linux-x86_64.rock", "x-1.0.linux-x86_64.rock", "x-1.0-1..rock"} {
		if _, _, _, ok := ParseFileName(file); ok {
			t.Fatal("parsed", file)
		}
	}
}

func sourceRock(t *testing.T, entries map[string]string, links ...string) []byte {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for name, body := range entries {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte(body))
	}
	for _, name := range links {
		h := &zip.FileHeader{Name: name}
		h.SetMode(0o777 | 1<<27) // os.ModeSymlink
		f, err := w.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte("/etc/passwd"))
	}
	if w.Close() != nil {
		t.Fatal("zip")
	}
	return out.Bytes()
}

func TestInspectSourceRockRequiresTheExactRockspec(t *testing.T) {
	ok := sourceRock(t, map[string]string{"lua-greeter-1.0-1.rockspec": spec, "greeter/greeter.lua": "return {}\n"})
	if err := InspectSourceRock(bytes.NewReader(ok), int64(len(ok)), "lua-greeter", "1.0-1", []byte(spec)); err != nil {
		t.Fatal(err)
	}
	for label, data := range map[string][]byte{
		"other rockspec":   sourceRock(t, map[string]string{"lua-greeter-1.0-1.rockspec": spec + "-- changed\n"}),
		"no rockspec":      sourceRock(t, map[string]string{"greeter.lua": ""}),
		"escape":           sourceRock(t, map[string]string{"lua-greeter-1.0-1.rockspec": spec, "../x.lua": ""}),
		"case duplicate":   sourceRock(t, map[string]string{"lua-greeter-1.0-1.rockspec": spec, "A.lua": "", "a.lua": ""}),
		"symlink":          sourceRock(t, map[string]string{"lua-greeter-1.0-1.rockspec": spec}, "link"),
		"not a zip at all": []byte(strings.Repeat("not a zip ", 10)),
	} {
		if err := InspectSourceRock(bytes.NewReader(data), int64(len(data)), "lua-greeter", "1.0-1", []byte(spec)); err == nil {
			t.Fatal(label, "accepted")
		}
	}
}

func TestManifestIsSortedLuaWithoutEscapes(t *testing.T) {
	got, err := Manifest(map[string]map[string][]string{"words": {"1.1-1": {"src", "rockspec"}, "1.0-1": {"rockspec"}}, "lua-greeter": {"1.0-1": {"rockspec", "rockspec"}}})
	if err != nil {
		t.Fatal(err)
	}
	want := "commands = {}\nmodules = {}\nrepository = {\n" +
		"   [\"lua-greeter\"] = {\n      [\"1.0-1\"] = {\n         {\n            arch = \"rockspec\"\n         },\n      },\n   },\n" +
		"   [\"words\"] = {\n      [\"1.0-1\"] = {\n         {\n            arch = \"rockspec\"\n         },\n      },\n" +
		"      [\"1.1-1\"] = {\n         {\n            arch = \"rockspec\"\n         },\n         {\n            arch = \"src\"\n         },\n      },\n   },\n}\n"
	if got != want {
		t.Fatalf("%s", got)
	}
	for _, bad := range []map[string]map[string][]string{{"a\"]=os.exit()--": {"1.0-1": {"src"}}}, {"a": {"1.0-1\n": {"src"}}}, {"a": {"1.0-1": {"linux"}}},
		{"a": {"1.0-1": {"linux-x86_64\"}"}}}} {
		if _, err := Manifest(bad); err == nil {
			t.Fatal("rendered", bad)
		}
	}
	binary, err := Manifest(map[string]map[string][]string{"hello": {"1.0-1": {"rockspec", "src", "macosx-aarch64", "all"}}})
	if err != nil || !strings.Contains(binary, "arch = \"all\"") || !strings.Contains(binary, "arch = \"macosx-aarch64\"") {
		t.Fatal("binary arches", binary, err)
	}
}

func TestRootRockspecsListsOnlyRootRockspecs(t *testing.T) {
	data := sourceRock(t, map[string]string{"lua-greeter-1.0-1.rockspec": spec, "nested/words-1.0-1.rockspec": spec, "words-2.0-1.rockspec": spec,
		"greeter.lua": ""})
	got, err := RootRockspecs(bytes.NewReader(data), int64(len(data)))
	slices.Sort(got)
	if err != nil || strings.Join(got, ",") != "lua-greeter-1.0-1.rockspec,words-2.0-1.rockspec" {
		t.Fatal(got, err)
	}
	if _, err := RootRockspecs(bytes.NewReader([]byte(strings.Repeat("x", 40))), 40); err == nil {
		t.Fatal("non-zip listed")
	}
}
