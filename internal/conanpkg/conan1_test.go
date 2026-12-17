// SPDX-License-Identifier: BUSL-1.1
package conanpkg

import (
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// Real conaninfo.txt files written by stock Conan 1.66.0 for a package with
// no settings, settings with two option sets (one false-valued), and a
// package requiring both, with their package IDs.
var conanOneInfos = map[string]string{
	"62cc63811f6e7d7b70b3a004c57e12c554849884": `[settings]
    arch=x86_64
    os=Linux

[requires]
    lib/2.Y.Z
    words/1.Y.Z

[options]


[full_settings]
    arch=x86_64
    os=Linux

[full_requires]
    lib/2.1:442a0da7c1cd282aeb772b2a309b49aef8a20b60
    words/1.0@demo/stable:5ab84d6acfe1f23c4fae0ab88f26e3a396351ac9

[full_options]
    lib:level=high
    lib:shared=True

[recipe_hash]
    f3a34d8ebfe4ecfee51d0e6c91557ee7

[env]

`,
	"0896a2dd0b93c3b043f42b2374ae1a2e67e92f84": `[settings]
    arch=x86_64
    build_type=Release
    os=Linux

[requires]


[options]
    level=low
    shared=True

[full_settings]
    arch=x86_64
    build_type=Release
    os=Linux

[full_requires]


[full_options]
    level=low
    shared=True

[recipe_hash]
    1bb1b561f7b5385c6cfc52a6851133ce

[env]

`,
	"442a0da7c1cd282aeb772b2a309b49aef8a20b60": `[settings]
    arch=x86_64
    build_type=Release
    os=Linux

[requires]


[options]
    level=high
    shared=True

[full_settings]
    arch=x86_64
    build_type=Release
    os=Linux

[full_requires]


[full_options]
    level=high
    shared=True

[recipe_hash]
    1bb1b561f7b5385c6cfc52a6851133ce

[env]

`,
	"747bf973bca6361e73feff411feefa6479c60ce6": `[settings]
    arch=x86_64
    build_type=Release
    os=Linux

[requires]


[options]
    level=high
    shared=False

[full_settings]
    arch=x86_64
    build_type=Release
    os=Linux

[full_requires]


[full_options]
    level=high
    shared=False

[recipe_hash]
    1bb1b561f7b5385c6cfc52a6851133ce

[env]

`,
	"5ab84d6acfe1f23c4fae0ab88f26e3a396351ac9": `[settings]


[requires]


[options]


[full_settings]


[full_requires]


[full_options]


[recipe_hash]
    84c32ed5d420131087669de2e3443c34

[env]

`,
}

func TestConanOnePackageIDsMatchStockConan(t *testing.T) {
	if len(conanOneInfos) != 5 {
		t.Fatal("fixtures", len(conanOneInfos))
	}
	for id, info := range conanOneInfos {
		if !InfoMatchesPackageID([]byte(info), id) {
			got, ok := conanOnePackageID([]byte(info))
			t.Fatal("package", id, got, ok)
		}
		for other := range conanOneInfos {
			if other != id && InfoMatchesPackageID([]byte(info), other) {
				t.Fatal(id, "matched another package ID", other)
			}
		}
		// Changing a hashed setting changes the ID.
		if changed := strings.Replace(info, "arch=x86_64", "arch=armv8", 1); changed != info && InfoMatchesPackageID([]byte(changed), id) {
			t.Fatal(id, "kept its ID with another setting")
		}
	}
	// Conan 2 hashes the file itself; files naming python_requires never match.
	conanTwo := "[settings]\nos=Linux\n"
	if !InfoMatchesPackageID([]byte(conanTwo), crypt.SHA1([]byte(conanTwo))) {
		t.Fatal("Conan 2 info")
	}
	for id, info := range conanOneInfos {
		if InfoMatchesPackageID([]byte(info+"\n[python_requires]\n    tool/1.Y.Z\n"), id) {
			t.Fatal("matched a file naming python_requires")
		}
		break
	}
}
