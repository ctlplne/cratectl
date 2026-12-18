// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"testing"
)

func TestReleasePackagesAcceptOnlyIndexablePackages(t *testing.T) {
	for _, format := range []string{HelmFormat, RubyGemsFormat, "composer", "conda", "cargo", "nuget", "go", PubFormat, AnsibleFormat, LuaRocksFormat, TerraformFormat, SwiftFormat, "cran", CocoaPodsFormat, BazelFormat, ChefFormat, ConanFormat, PuppetFormat} {
		if !releaseFormat(format) {
			t.Fatal("not a release format", format)
		}
	}
	if releaseFormat("apt") {
		t.Fatal("release formats")
	}
	for _, c := range []struct {
		format string
		a      Artifact
	}{
		{RubyGemsFormat, Artifact{Path: "specs.4.8.gz", MediaType: "application/gzip", Metadata: []byte(`{}`)}},
		{RubyGemsFormat, Artifact{Path: "gems/words-1.0.0.gem", MediaType: RubyGemsMedia, Size: 4096, Metadata: []byte(`{"validated":false}`)}},
		{HelmFormat, Artifact{Path: "charts/web-1.0.0.tgz", MediaType: "application/gzip", Metadata: []byte(`{}`)}},
		{HelmFormat, Artifact{Path: "charts/web-1.0.0.tgz.prov", MediaType: "application/octet-stream", Metadata: []byte(`{}`)}},
		{"composer", Artifact{Path: "packages.json", MediaType: ComposerMedia, Metadata: []byte(`{}`)}},
		{"composer", Artifact{Path: "dist/cratectl/lib/1.0.0.zip", MediaType: ComposerMedia, Size: 10, Metadata: []byte(`{"archive_validated":false}`)}},
		{"conda", Artifact{Path: "linux-64/repodata.json", MediaType: "application/json", Metadata: []byte(`{}`)}},
		// A crate whose recorded checksum is not its digest.
		{"cargo", Artifact{Path: "crates/words/1.0.0.crate", MediaType: "application/x-tar", Size: 10, Digest: "aa", Metadata: []byte(`{"name":"words","vers":"1.0.0","cksum":"bb","deps":[],"features":{}}`)}},
		// A package never inspected, and a path outside the package layout.
		{"nuget", Artifact{Path: "nuget-packages/words/1.0.0.nupkg", MediaType: "application/octet-stream", Size: 10, Metadata: []byte(`{"archive_validated":false}`)}},
		{"nuget", Artifact{Path: "index.json", MediaType: "application/json", Metadata: []byte(`{}`)}},
		// A version list is not a module version, nor is an unvalidated ZIP.
		{"go", Artifact{Path: "example.com/words/@v/list", MediaType: "text/plain; charset=utf-8", Metadata: []byte(`{}`)}},
		{"go", Artifact{Path: "example.com/words/@v/v1.0.0.zip", MediaType: "application/zip", Metadata: []byte(`{"go_module_profile":"other"}`)}},
		// Uninspected archives and index files.
		{PubFormat, Artifact{Path: "api/packages/words", MediaType: "application/json", Metadata: []byte(`{}`)}},
		{AnsibleFormat, Artifact{Path: "api/v3/collections/", MediaType: "application/json", Metadata: []byte(`{}`)}},
		{LuaRocksFormat, Artifact{Path: "manifest", MediaType: "text/x-lua", Metadata: []byte(`{}`)}},
		{LuaRocksFormat, Artifact{Path: "words-1.0-1.src.rock", MediaType: LuaSourceRockMedia, Size: 10, Metadata: []byte(`{"validated":false}`)}},
		// A provider version's file is not a module archive.
		{TerraformFormat, Artifact{Path: "providers/example/words/1.0.0/SHA256SUMS", MediaType: "text/plain; charset=utf-8", Metadata: []byte(`{}`)}},
		{SwiftFormat, Artifact{Path: "releases/example.words/1.0.0.zip", MediaType: SwiftMedia, Size: 100, Metadata: []byte(`{"validated":false}`)}},
		{"cran", Artifact{Path: "src/contrib/PACKAGES", MediaType: "text/plain", Metadata: []byte(`{}`)}},
		{CocoaPodsFormat, Artifact{Path: "pods/Acme/1.0.0/Acme.podspec.json", MediaType: PodSpecMedia, Size: 10, Metadata: []byte(`{"pod_validated":false}`)}},
		{BazelFormat, Artifact{Path: "modules/greet/metadata.json", MediaType: "application/json", Metadata: []byte(`{}`)}},
		{ChefFormat, Artifact{Path: "universe", MediaType: "application/json", Metadata: []byte(`{}`)}},
		{ConanFormat, Artifact{Path: "v2/conans/search", MediaType: "application/json", Metadata: []byte(`{}`)}},
		{PuppetFormat, Artifact{Path: "v3/modules/acme-motd", MediaType: "application/json", Metadata: []byte(`{}`)}},
	} {
		if err := checkReleasePackage(context.Background(), c.format, c.a); !errors.Is(err, ErrConflict) {
			t.Fatal("accepted", c.format, c.a.Path, err)
		}
	}
	if err := checkReleasePackage(context.Background(), "generic", Artifact{Path: "anything"}); err != nil {
		t.Fatal("generic files are released as stored", err)
	}
}
