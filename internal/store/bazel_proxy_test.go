// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/bazelreg"
)

func TestBazelProxyPaths(t *testing.T) {
	digest := strings.Repeat("c", 64)
	c := bazelreg.Coordinate{Name: "greet", Version: "1.0.0"}
	archive := BazelProxyArchivePath(c, digest, "greet-1.0.0.tar.gz")
	for p, want := range map[string]string{
		"modules/greet/metadata.json":           "metadata",
		"modules/greet/1.0.0/MODULE.bazel":      "module",
		"modules/greet/1.0.0/source.json":       "source",
		"modules/greet/1.0.0/patches/a.patch":   "patch",
		"modules/greet/1.0.0/overlay/sub/BUILD": "overlay",
		archive:                                 "archive",
	} {
		if kind, _, _, ok := ParseBazelProxyPath(p); !ok || kind != want {
			t.Fatal(p, kind, ok)
		}
	}
	for _, p := range []string{"modules/greet/1.0.0/patches/sub/a.patch", "modules/greet/1.0.0/overlay/../BUILD", "archives/greet/1.0.0/sha256/" + digest,
		"archives/greet/1.0.0/sha256/" + digest + "/../x.tar.gz", "modules/Greet/metadata.json"} {
		if _, _, _, ok := ParseBazelProxyPath(p); ok {
			t.Fatal("accepted", p)
		}
	}
	if ValidateBazelProxyArtifact(Artifact{Path: BazelProxyPrefix + archive, Digest: digest, Size: 10, MediaType: BazelProxyFileMedia}) != nil {
		t.Fatal("refused a pinned archive")
	}
	if ValidateBazelProxyArtifact(Artifact{Path: BazelProxyPrefix + archive, Digest: strings.Repeat("d", 64), Size: 10, MediaType: BazelProxyFileMedia}) == nil {
		t.Fatal("accepted an archive whose digest differs from its locator")
	}
	if name, ok := BazelArchiveFileName("https://example.test/a/b/rules_x-1.0.tar.gz?x=1"); !ok || name != "rules_x-1.0.tar.gz" {
		t.Fatal(name, ok)
	}
}
