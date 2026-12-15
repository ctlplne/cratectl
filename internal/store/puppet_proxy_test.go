// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/puppetmod"
)

func TestPuppetProxyPaths(t *testing.T) {
	digest := strings.Repeat("e", 64)
	c := puppetmod.Coordinate{Owner: "acme", Name: "motd", Version: "1.2.0"}
	p := PuppetProxyFilePath(c, digest)
	if got, d, ok := ParsePuppetProxyFilePath(p); !ok || got != c || d != digest {
		t.Fatal(got, d, ok)
	}
	for _, bad := range []string{"v3/files/sha256/" + digest + "/acme-motd-1.2.tar.gz", "v3/files/sha256/abc/acme-motd-1.2.0.tar.gz", "v3/files/acme-motd-1.2.0.tar.gz"} {
		if _, _, ok := ParsePuppetProxyFilePath(bad); ok {
			t.Fatal("accepted", bad)
		}
	}
	if ValidatePuppetProxyArtifact(Artifact{Path: p, Digest: digest, Size: 1, MediaType: PuppetArchiveMedia}) != nil ||
		ValidatePuppetProxyArtifact(Artifact{Path: PuppetProxyCatalogPath("acme", "motd"), Digest: digest, Size: 1, MediaType: PuppetProxyCatalogMedia}) != nil {
		t.Fatal("refused proxy artifacts")
	}
	if ValidatePuppetProxyArtifact(Artifact{Path: p, Digest: strings.Repeat("f", 64), Size: 1, MediaType: PuppetArchiveMedia}) == nil {
		t.Fatal("accepted an archive whose digest differs from its locator")
	}
}
