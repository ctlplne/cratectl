// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"errors"
	"testing"
)

func TestReleasePackagesAcceptOnlyIndexablePackages(t *testing.T) {
	if !releaseFormat(HelmFormat) || !releaseFormat(RubyGemsFormat) || !releaseFormat("composer") || !releaseFormat("conda") || releaseFormat("apt") {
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
	} {
		if err := checkReleasePackage(c.format, c.a); !errors.Is(err, ErrConflict) {
			t.Fatal("accepted", c.format, c.a.Path, err)
		}
	}
	if err := checkReleasePackage("generic", Artifact{Path: "anything"}); err != nil {
		t.Fatal("generic files are released as stored", err)
	}
}
