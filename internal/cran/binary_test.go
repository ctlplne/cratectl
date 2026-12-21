// SPDX-License-Identifier: BUSL-1.1
package cran

import "testing"

func TestPinnedBinaryPathKeepsTheExactChannel(t *testing.T) {
	const digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const prefix = "sha256/" + digest + "/"
	const windows = "bin/windows/contrib/4.6/"
	const mac = "bin/macosx/sonoma-arm64/contrib/4.6/"
	const app = "CratectlBinary_1.0"
	for dir, extension := range map[string]string{windows: ".zip", mac: ".tgz", "bin/macosx/big-sur-x86_64/contrib/4.5/": ".tgz", "bin/macosx/big-sur-arm64/contrib/4.3/": ".tgz"} {
		path, got, ok := ParsePinnedBinaryPath(dir + prefix + app + extension)
		if !ok || path != dir+app+extension || got != digest {
			t.Fatal(path, got, ok)
		}
	}
	for _, bad := range []string{
		windows + app + ".zip", windows + prefix + app + ".tgz", mac + prefix + app + ".zip",
		SourceDirectory + prefix + app + ".tar.gz", windows + "sha256/" + digest[:63] + "/" + app + ".zip",
		windows + "sha256/X" + digest[1:] + "/" + app + ".zip", windows + prefix + "extra/" + app + ".zip",
		"bin/windows/contrib/4.06/" + prefix + app + ".zip", windows + prefix + prefix + app + ".zip",
	} {
		if _, _, ok := ParsePinnedBinaryPath(bad); ok {
			t.Errorf("admitted %q", bad)
		}
	}
}

func TestBinaryChannelBindsNativeCoordinatesAndBuiltMetadata(t *testing.T) {
	for _, row := range []struct {
		directory, extension, built string
		requiresCompilation         bool
		valid                       bool
	}{
		{"bin/macosx/sonoma-arm64/contrib/4.6/", ".tgz", "R 4.6.2; aarch64-apple-darwin23; owned date; unix", true, true},
		{"bin/macosx/big-sur-arm64/contrib/4.5/", ".tgz", "R 4.5.3; ; owned date; unix", false, true},
		{"bin/macosx/big-sur-x86_64/contrib/4.6/", ".tgz", "R 4.6.1; x86_64-apple-darwin20.0; owned date; unix", true, true},
		{"bin/windows/contrib/4.6/", ".zip", "R 4.6.0; x86_64-w64-mingw32; owned date; windows", true, true},
		{"bin/windows/contrib/4.6/", ".zip", "R 4.6.0; ; owned date; windows", false, true},
		{"bin/windows/contrib/4.6/", ".zip", "R 4.5.3; ; owned date; windows", false, false},
		{"bin/windows/contrib/4.6/", ".zip", "R 4.6.0; ; owned date; unix", false, false},
		{"bin/windows/contrib/4.6/", ".zip", "R 4.6.0; ; owned date; windows", true, false},
		{"bin/macosx/sonoma-arm64/contrib/4.6/", ".tgz", "R 4.6.2; x86_64-apple-darwin20; owned date; unix", true, false},
	} {
		path := row.directory + "CratectlBinary_1.2-3" + row.extension
		channel, coordinate, ok := ParseBinaryPath(path)
		if !ok || coordinate.Name != "CratectlBinary" || coordinate.Version != "1.2-3" {
			t.Fatal("did not parse exact binary coordinate", path)
		}
		metadata := Package{}
		if row.requiresCompilation {
			metadata["NeedsCompilation"] = "yes"
		}
		if valid := channel.ValidBuilt(row.built, metadata); valid != row.valid {
			t.Errorf("%s with Built %q returned %v", path, row.built, valid)
		}
	}
	for _, path := range []string{
		"bin/macosx/sonoma-arm64/contrib/4.6.2/CratectlBinary_1.0.tgz",
		"bin/macosx/other/contrib/4.6/CratectlBinary_1.0.tgz",
		"bin/macosx/sonoma-arm64/contrib/4.6/CratectlBinary_1.0.zip",
		"bin/windows/contrib/4.06/CratectlBinary_1.0.zip",
		"bin/windows/contrib/4.6/other/CratectlBinary_1.0.zip",
		"bin/windows/contrib/4.6/CratectlBinary_1.0.tgz",
	} {
		if _, _, ok := ParseBinaryPath(path); ok {
			t.Errorf("accepted unsupported binary coordinate %s", path)
		}
	}
}
