// SPDX-License-Identifier: BUSL-1.1
package pubpkg

import (
	"strings"
	"testing"
)

func TestParseListingKeepsOnlyBoundVersions(t *testing.T) {
	digest := strings.Repeat("a", 64)
	version := func(v, pubspec, url, sha string) string {
		return `{"version":"` + v + `","pubspec":` + pubspec + `,"archive_url":"` + url + `","archive_sha256":"` + sha + `","published":"2026-01-01T00:00:00Z"}`
	}
	good := version("1.0.0", `{"name":"words","version":"1.0.0"}`, "https://pub.example/api/archives/words-1.0.0.tar.gz", digest)
	listing := `{"name":"words","versions":[` + strings.Join([]string{
		good,
		version("1.1.0", `{"name":"words","version":"1.1.0"}`, "https://pub.example/a.tar.gz", "ABC"),      // bad digest
		version("1.2.0", `{"name":"other","version":"1.2.0"}`, "https://pub.example/a.tar.gz", digest),     // other package
		version("1.3.0", `{"name":"words","version":"1.3.1"}`, "https://pub.example/a.tar.gz", digest),     // other version
		version("1.4.0", `{"name":"words","version":"1.4.0"}`, "ftp://pub.example/a.tar.gz", digest),       // scheme
		version("01.5.0", `{"name":"words","version":"01.5.0"}`, "https://pub.example/a.tar.gz", digest),   // not canonical
		version("1.0.0", `{"name":"words","version":"1.0.0"}`, "https://pub.example/again.tar.gz", digest), // duplicate
		`{"version":"2.0.0-beta.1","pubspec":{"name":"words","version":"2.0.0-beta.1"},"archive_url":"http://pub.example/b.tar.gz","archive_sha256":"` + digest + `","retracted":true}`,
	}, ",") + `]}`
	versions, err := ParseListing([]byte(listing), "words", 100)
	if err != nil || len(versions) != 2 || versions[0].Version != "1.0.0" || versions[0].ArchiveURL != "https://pub.example/api/archives/words-1.0.0.tar.gz" ||
		versions[1].Version != "2.0.0-beta.1" || !versions[1].Retracted || versions[0].Retracted {
		t.Fatal(versions, err)
	}
	for _, bad := range []string{
		``, `[]`, `{"name":"other","versions":[]}`, `{"name":"words","versions":[` + good + `,` + good + `,` + good + `]}`, `{"name":"words","name":"words","versions":[]}`,
	} {
		if _, err := ParseListing([]byte(bad), "words", 2); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	if _, err := ParseListing([]byte(listing), "Words", 100); err == nil {
		t.Fatal("accepted an invalid name")
	}
}

func TestPinnedPathRoundTrips(t *testing.T) {
	digest := strings.Repeat("b", 64)
	p := PinnedPath("words", "2.0.0-beta.1+build", digest)
	if p != "sha256/"+digest+"/words-2.0.0-beta.1+build.tar.gz" {
		t.Fatal(p)
	}
	name, version, got, ok := ParsePinnedPath(p)
	if !ok || name != "words" || version != "2.0.0-beta.1+build" || got != digest {
		t.Fatal(name, version, got, ok)
	}
	for _, bad := range []string{
		"sha256/" + digest + "/words.tar.gz", "sha256/" + digest[:63] + "/words-1.0.0.tar.gz", "sha512/" + digest + "/words-1.0.0.tar.gz",
		"sha256/" + digest + "/words-1.0.tar.gz", "sha256/" + digest + "/class-1.0.0.tar.gz", "sha256/" + digest + "/words-1.0.0.tgz",
		"x/sha256/" + digest + "/words-1.0.0.tar.gz", ArchivePath("words", "1.0.0"),
	} {
		if _, _, _, ok := ParsePinnedPath(bad); ok {
			t.Fatal("parsed", bad)
		}
	}
}
