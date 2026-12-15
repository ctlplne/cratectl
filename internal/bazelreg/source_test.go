// SPDX-License-Identifier: BUSL-1.1
package bazelreg

import (
	"strings"
	"testing"
)

func TestParseSourceBoundsArchiveSources(t *testing.T) {
	sha, _ := Integrity(strings.Repeat("ab", 32))
	good := `{"url": "https://example.test/a.tar.gz", "integrity": "` + sha + `", "strip_prefix": "a-1.0",
		"patches": {"fix.patch": "` + sha + `"}, "patch_strip": 1, "overlay": {"BUILD.bazel": "` + sha + `"}, "mirror_urls": ["ignored"]}`
	s, err := ParseSource([]byte(good))
	if err != nil || s.PatchStrip != 1 || len(s.Patches) != 1 || len(s.Overlay) != 1 {
		t.Fatal(err, s)
	}
	if digest, ok := IntegrityDigest(s.Integrity); !ok || digest != strings.Repeat("ab", 32) {
		t.Fatal(digest)
	}
	for name, doc := range map[string]string{
		"git source":   `{"type": "git_repository", "url": "https://example.test/a", "integrity": "` + sha + `"}`,
		"sha512":       `{"url": "https://example.test/a.tar.gz", "integrity": "sha512-AAAA"}`,
		"ftp":          `{"url": "ftp://example.test/a.tar.gz", "integrity": "` + sha + `"}`,
		"patch path":   `{"url": "https://example.test/a.tar.gz", "integrity": "` + sha + `", "patches": {"../x": "` + sha + `"}}`,
		"overlay path": `{"url": "https://example.test/a.tar.gz", "integrity": "` + sha + `", "overlay": {"../BUILD": "` + sha + `"}}`,
		"prefix":       `{"url": "https://example.test/a.tar.gz", "integrity": "` + sha + `", "strip_prefix": "../a"}`,
	} {
		if _, err := ParseSource([]byte(doc)); err == nil {
			t.Fatal("accepted", name)
		}
	}
	versions, yanked, err := ParseMetadata([]byte(`{"versions": ["1.0", "1.0", "bad version", "2.0"], "yanked_versions": {"2.0": "broken", "9.9": "absent"}}`))
	if err != nil || strings.Join(versions, ",") != "1.0,2.0" || len(yanked) != 1 || yanked["2.0"] != "broken" {
		t.Fatal(err, versions, yanked)
	}
}
