// SPDX-License-Identifier: BUSL-1.1
package luarock

import (
	"slices"
	"strings"
	"testing"
)

// A manifest rendered by Manifest reads back to the same versions.
func TestParseManifestReadsRenderedManifests(t *testing.T) {
	text, err := Manifest(map[string]map[string][]string{
		"words":       {"1.0-1": {ArchRockspec, ArchSource}, "2.0-1": {ArchRockspec, ArchSource}},
		"lua-cjson":   {"2.1.0-1": {ArchSource, ArchRockspec}},
		"only-a-spec": {"1.0-1": {ArchRockspec}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rocks, err := ParseManifest([]byte(text), 10)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(rocks["words"])
	if len(rocks) != 2 || strings.Join(rocks["words"], ",") != "1.0-1,2.0-1" || strings.Join(rocks["lua-cjson"], ",") != "2.1.0-1" {
		t.Fatal(rocks)
	}
}

// The upstream LuaRocks server writes bare keys, other top-level tables and
// binary rocks; only versions with a rockspec and a source rock are read.
func TestParseManifestSkipsBinaryRocksAndOtherTables(t *testing.T) {
	text := `-- written by luarocks-admin
commands = {
   busted = { "busted/2.2.0-1" },
}
modules = {
   ["lpeg.re"] = { "lpeg/1.1.0-2" },
}
repository = {
   lpeg = {
      ["1.1.0-2"] = {
         { arch = "rockspec" }, { arch = "src" }, { arch = "macosx-arm64", dependencies = { lua = { { op = ">=", version = { 5, 1 } } } } };
      },
      ["1.0.0-1"] = {
         { arch = "macosx-arm64" },
      },
   },
   ["Bad Name"] = { ["1.0-1"] = { { arch = "rockspec" }, { arch = "src" } } },
   words = { ["not a version"] = { { arch = "rockspec" }, { arch = "src" } }, ["scm-1"] = { { arch = "rockspec" }, { arch = "src" } } },
   flag = true,
}
`
	rocks, err := ParseManifest([]byte(text), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rocks) != 2 || strings.Join(rocks["lpeg"], ",") != "1.1.0-2" || strings.Join(rocks["words"], ",") != "scm-1" {
		t.Fatal(rocks)
	}
}

// Anything that is not a literal table assignment is refused, as are
// escapes, unbounded nesting and more versions than the limit.
func TestParseManifestRefusesComputedOrUnboundedManifests(t *testing.T) {
	entry := `{ ["1.0-1"] = { { arch = "rockspec" }, { arch = "src" } } }`
	for label, text := range map[string]string{
		"empty":                 "",
		"no repository":         "commands = {}\n",
		"two repositories":      "repository = {}\nrepository = {}\n",
		"variable":              "repository = other\n",
		"call":                  "repository = load('x')\n",
		"concatenation":         "repository = { a = \"x\" .. \"y\" }\n",
		"local":                 "local repository = {}\n",
		"control flow":          "if true then repository = {} end\n",
		"function":              "repository = { a = function() end }\n",
		"escaped string":        "repository = { [\"w\\111rds\"] = " + entry + " }\n",
		"nil":                   "repository = { a = nil }\n",
		"missing separator":     "repository = { a = {} b = {} }\n",
		"unterminated":          "repository = { a = {}\n",
		"bare value as key":     "repository = { [words] = {} }\n",
		"field reference":       "repository = { a = b.c }\n",
		"too deep":              "repository = {{{{{{{{{{}}}}}}}}}}\n",
		"too many versions":     "repository = { a = " + entry + ", b = " + entry + ", c = " + entry + " }\n",
		"nul byte":              "repository = {}\x00\n",
		"index assignment":      "repository = {}\nrepository.a = {}\n",
		"skipped table is code": "modules = { x = os.exit() }\nrepository = {}\n",
	} {
		if _, err := ParseManifest([]byte(text), 2); err == nil {
			t.Error("accepted", label)
		}
	}
}

// The fields kept from the repository table are bounded, whatever the
// manifest size.
func TestParseManifestBoundsKeptFields(t *testing.T) {
	var b strings.Builder
	b.WriteString("modules = {")
	for range maxManifestFields + 10 {
		b.WriteString("{},")
	}
	b.WriteString("}\nrepository = {}\n")
	if _, err := ParseManifest([]byte(b.String()), 10); err != nil {
		t.Fatal("skipped tables count toward the kept-field bound", err)
	}
	b.Reset()
	b.WriteString("repository = {")
	for range maxManifestFields + 10 {
		b.WriteString("{},")
	}
	b.WriteString("}\n")
	if _, err := ParseManifest([]byte(b.String()), 10); err == nil {
		t.Fatal("unbounded repository fields accepted")
	}
}

// Binary arches are returned for the versions kept, sorted; a version that
// offers only a binary rock is still skipped, as are invalid arches.
func TestParseManifestBinariesListsBinaryArchesOfKeptVersions(t *testing.T) {
	text := `repository = {
   lpeg = {
      ["1.1.0-2"] = {
         { arch = "rockspec" }, { arch = "src" }, { arch = "macosx-arm64" }, { arch = "all" }, { arch = "linux-x86_64" }, { arch = "Bad-Arch" },
      },
      ["1.0.0-1"] = { { arch = "macosx-arm64" } },
   },
   words = { ["1.0-1"] = { { arch = "rockspec" }, { arch = "src" } } },
}
`
	rocks, binaries, err := ParseManifestBinaries([]byte(text), 10)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rocks["lpeg"], ",") != "1.1.0-2" || strings.Join(binaries["lpeg"]["1.1.0-2"], ",") != "all,linux-x86_64,macosx-arm64" ||
		len(binaries["lpeg"]) != 1 || binaries["words"] != nil {
		t.Fatal(rocks, binaries)
	}
	// Versions and binary arches share the limit.
	if _, _, err := ParseManifestBinaries([]byte(text), 4); err == nil {
		t.Fatal("more versions and binary arches than the limit were accepted")
	}
}
