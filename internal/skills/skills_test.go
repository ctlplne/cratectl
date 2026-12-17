// SPDX-License-Identifier: BUSL-1.1
package skills

import (
	"bytes"
	"context"
	"io"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// The fingerprints were computed by ClawHub's algorithm under Node.js 26
// (localeCompare in the en-US locale); paths mix case, punctuation and
// accents, which byte order would sort differently.
func TestFingerprintMatchesClawHubOrdering(t *testing.T) {
	for _, c := range []struct {
		paths []string
		want  string
	}{
		{[]string{"SKILL.md", "references/api.md", "README.md", "scripts/run.sh", "Zeta.txt", "alpha.txt"}, "0110b282ab9dfe4adcc86f4c0ce32cbba1ac71438c98cb825fc1b4f93aa12868"},
		{[]string{"_private.md", "a-b.md", "a_b.md", "a.b.md", "A.md", "a.md", "b10.md", "b2.md", "SKILL.md"}, "405badbb4020ef4423625cf142c77620c443e16c0bdf75b512d0c5232ac882ad"},
		{[]string{"docs/Intro.md", "docs/intro-2.md", "docs/intro.md", "docs/ïntro.md", "SKILL.md", "x y.md"}, "00cd993cd54ed7cc8cd4d683d6d4239b22c1ebdc710712af4e0bc1089e4baf90"},
	} {
		files := make([]File, len(c.paths))
		for i, p := range c.paths {
			files[i] = File{Path: p, SHA256: crypt.Digest([]byte(strconv.Itoa(i) + p))}
		}
		if got := Fingerprint(files); got != c.want {
			t.Errorf("%v: %s", c.paths, got)
		}
	}
}

func TestSlugsVersionsAndPaths(t *testing.T) {
	for s, ok := range map[string]bool{"weather": true, "my-skill-2": true, "-x": false, "a--b": false, "A": false, "a_b": false, "": false, strings.Repeat("a", 129): false} {
		if ValidSlug(s) != ok {
			t.Errorf("slug %q", s)
		}
	}
	for v, ok := range map[string]bool{"1.0.0": true, "1.2.3-beta.1": true, "v1.0.0": false, "1.0": false, "01.0.0": false} {
		if ValidVersion(v) != ok {
			t.Errorf("version %q", v)
		}
	}
	if slug, version, ok := ParsePackagePath("weather/1.2.0/weather-1.2.0.zip"); !ok || slug != "weather" || version != "1.2.0" {
		t.Error("package path")
	}
	for _, p := range []string{"weather/1.2.0/other-1.2.0.zip", "weather/1.2/weather-1.2.zip", "weather/1.2.0/weather-1.2.0.tgz", "weather/1.2.0"} {
		if _, _, ok := ParsePackagePath(p); ok {
			t.Errorf("accepted %s", p)
		}
	}
	for p, ok := range map[string]bool{"SKILL.md": true, "refs/a b.md": true, "../x": false, "/x": false, "a//b": false, "a/./b": false, "a\\b": false, ".clawhub/origin.json": false, "a\x00b": false, "a\nb": false} {
		if ValidFilePath(p) != ok {
			t.Errorf("path %q", p)
		}
	}
}

func TestManifestFrontmatterIsDataOnly(t *testing.T) {
	got, err := ParseManifest([]byte("\xef\xbb\xbf---\r\nname: weather\r\ndescription: |\r\n  Forecasts.\r\nversion: 1.2.0\r\nmetadata: {clawdbot: {requires: {bins: [curl]}}}\r\n---\r\n# Weather\r\n"))
	if err != nil || got.Name != "weather" || got.Description != "Forecasts." || got.Version != "1.2.0" {
		t.Fatal(got, err)
	}
	if got, err := ParseManifest([]byte("# No frontmatter\n")); err != nil || got != (Frontmatter{}) {
		t.Fatal("plain SKILL.md", got, err)
	}
	for _, bad := range []string{"---\nname: [unclosed\n---\n", "---\nname: x\n", "---\n" + strings.Repeat("a: b\n", 60000) + "---\n", "---\nname: \xff\n---\n"} {
		if _, err := ParseManifest([]byte(bad)); err == nil {
			t.Errorf("accepted %.40q", bad)
		}
	}
	// An alias bomb is refused rather than expanded.
	bomb := "---\na: &a [x,x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]\nf: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]\ng: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f]\nh: &h [*g,*g,*g,*g,*g,*g,*g,*g,*g]\nname: [*h,*h,*h,*h,*h,*h,*h,*h,*h]\n---\n"
	if _, err := ParseManifest([]byte(bomb)); err == nil {
		t.Error("expanded an alias bomb")
	}
}

func TestDeterministicZipRoundTrips(t *testing.T) {
	contents := map[string]string{"SKILL.md": "---\nname: weather\ndescription: Forecasts.\n---\n# Weather\n", "scripts/forecast.sh": "#!/bin/sh\necho never run by cratectl\n", "references/units.md": "Celsius\n"}
	files := []File{}
	for p, body := range contents {
		files = append(files, File{Path: p, Size: int64(len(body)), SHA256: crypt.Digest([]byte(body))})
	}
	open := func(f File) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(contents[f.Path])), nil }
	var first, second bytes.Buffer
	if err := WriteZip(&first, files, open); err != nil {
		t.Fatal(err)
	}
	reversed := []File{files[2], files[1], files[0]}
	if err := WriteZip(&second, reversed, open); err != nil || !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Fatal("the archive depends on the order files were given", err)
	}
	inspected, front, err := Inspect(context.Background(), bytes.NewReader(first.Bytes()), int64(first.Len()))
	if err != nil || len(inspected) != 3 || front.Name != "weather" || Fingerprint(inspected) != Fingerprint(files) {
		t.Fatal(inspected, front, err)
	}
	// Bytes that differ from the declared digest are refused while writing.
	files[0].SHA256 = strings.Repeat("0", 64)
	if err := WriteZip(io.Discard, files, open); err == nil {
		t.Fatal("wrote a file that does not match its digest")
	}
	for _, bad := range [][]File{
		{{Path: "README.md", Size: 1, SHA256: strings.Repeat("a", 64)}},
		{{Path: "SKILL.md", Size: 1, SHA256: strings.Repeat("a", 64)}, {Path: "skill.md", Size: 1, SHA256: strings.Repeat("a", 64)}},
		{{Path: "SKILL.md", Size: 1, SHA256: strings.Repeat("A", 64)}},
	} {
		if ValidateFiles(bad) == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}
