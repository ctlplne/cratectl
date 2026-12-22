// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"testing"
	"time"
)

func TestNativeNPMCoordinatesAndTags(t *testing.T) {
	for _, v := range []string{"1.0.0", "1.2.3-beta.1+build.7", "0.0.0+sha.a1"} {
		if !validNPMVersion(v) {
			t.Fatalf("valid semantic version rejected: %s", v)
		}
	}
	for _, v := range []string{"1.0", "01.2.3", "1.0.0-01", "1.2.3+", "v1.2.3"} {
		if validNPMVersion(v) {
			t.Fatalf("noncanonical version accepted: %s", v)
		}
	}
	for _, tag := range []string{"latest", "_canary", "qa+build", ".preview", "next-12"} {
		if !validNPMTag(tag) {
			t.Fatalf("valid tag rejected: %s", tag)
		}
	}
	for _, tag := range []string{"1.2", "*", "^1.0", "a/b", "a b", ".", "..", "%tag"} {
		if validNPMTag(tag) {
			t.Fatalf("invalid or range-like tag accepted: %s", tag)
		}
	}
	name, selector, ok := npmCoordinate("@scope/package/1.2.3-beta+build")
	if !ok || name != "@scope/package" || selector != "1.2.3-beta+build" {
		t.Fatal("scoped version endpoint parsed incorrectly")
	}
}
func FuzzNPMCoordinate(f *testing.F) {
	for _, p := range []string{"@scope/pkg", "pkg/latest", "pkg/../secret", "@s/n/1.2.3+a"} {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, p string) {
		name, selector, ok := npmCoordinate(p)
		if ok && (!npmName.MatchString(name) || len(name) > 214 || (selector != "" && !validNPMTag(selector) && !validNPMVersion(selector))) {
			t.Fatal("invalid coordinate escaped parser")
		}
	})
}

// A packument dates each listed version in the registry's format, takes
// created and modified from the earliest and latest of them, leaves an
// undated version out, and has no time object when nothing is dated.
func TestNPMPackumentDatesListedVersions(t *testing.T) {
	versions := map[string]any{"1.0.0": map[string]any{}, "1.1.0": map[string]any{}, "2.0.0": map[string]any{}}
	first := time.Date(2026, 12, 18, 9, 30, 1, 250_000_000, time.FixedZone("IST", 19800))
	published := map[string]time.Time{"1.0.0": first, "1.1.0": first.Add(26 * time.Hour), "3.0.0": first.Add(48 * time.Hour)}
	times, ok := npmPackument("words", versions, map[string]string{"latest": "1.1.0"}, published)["time"].(map[string]string)
	if !ok {
		t.Fatal("packument has no time object")
	}
	want := map[string]string{"1.0.0": "2026-12-18T04:00:01.250Z", "1.1.0": "2026-12-19T06:00:01.250Z",
		"created": "2026-12-18T04:00:01.250Z", "modified": "2026-12-19T06:00:01.250Z"}
	if len(times) != len(want) {
		t.Fatal("time object", times)
	}
	for key, value := range want {
		if times[key] != value {
			t.Fatal("time object", key, times[key], value)
		}
	}
	if _, dated := npmPackument("words", versions, nil, nil)["time"]; dated {
		t.Fatal("a packument with no known times carries a time object")
	}
}

// Every request a selector can admit names one package, and its path begins
// with that package's name; everything else carries no path and stays denied.
func TestNPMRequestPathNamesOnePackage(t *testing.T) {
	for p, want := range map[string]string{
		"words": "words/", "words/1.0.0": "words/1.0.0", "words/latest": "words/latest", "@acme/words": "@acme/words/", "@acme/words/1.0.0": "@acme/words/1.0.0",
		"@acme/words/-/words-1.0.0.tgz": "@acme/words/-/words-1.0.0.tgz", "words/-/cratectl/first/hosted/1.0.0.tgz": "words/-/cratectl/first/hosted/1.0.0.tgz",
		"-/package/@acme/words/dist-tags": "@acme/words/", "-/package/words/dist-tags/beta": "words/",
		"": "", "-/v1/search": "", "-/ping": "", "-/npm/v1/keys": "", "-/npm/v1/attestations/@acme/words@1.0.0": "", "-/npm/v1/security/advisories/bulk": "",
		"@acme": "", "@acme/": "", "@acme/words/-/../../../secret/-/secret-1.0.0.tgz": "", "@acme/../secret": "", "@acme/words/../../secret": "", "-/package/@acme/words/../../secret/dist-tags": "",
		"-/package/words": "", "@acme/words/-/": "", "/words": "", "@acme//words": "", "@acme/words/-rev/1": "",
	} {
		if got := npmRequestPath(p); got != want {
			t.Errorf("%q: %q, want %q", p, got, want)
		}
	}
}
