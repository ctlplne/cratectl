// SPDX-License-Identifier: BUSL-1.1
package conda

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func proxyRepodataFixture() string {
	return `{"info":{"subdir":"linux-64"},"packages":{` +
		`"cratectl-conda-app-1.4.0-fixture_3.tar.bz2":{` +
		`"name":"cratectl-conda-app","version":"1.4.0","build":"fixture_3","build_number":3,` +
		`"depends":["cratectl-conda-data >=1.0,<2"],"size":128,"sha256":"` + strings.Repeat("A", 64) +
		`","md5":"` + strings.Repeat("B", 32) + `"}},"packages.conda":{` +
		`"cratectl-conda-app-1.4.0-fixture_3.conda":{` +
		`"name":"cratectl-conda-app","version":"1.4.0","build":"fixture_3","build_number":3,` +
		`"subdir":"linux-64","depends":["cratectl-conda-data >=1.0,<2"],` +
		`"size":256,"sha256":"` + strings.Repeat("c", 64) +
		`","md5":"` + strings.Repeat("d", 32) + `"}},` +
		`"removed":["cratectl-old-1.0-h_0.tar.bz2"],"signatures":{"ignored":{}}}`
}

func TestParseProxyRepodataBindsNativeArchivesAndIgnoresExtensions(t *testing.T) {
	raw := []byte(proxyRepodataFixture())
	records, err := ParseProxyRepodata(context.Background(), raw, "linux-64", 3, int64(len(raw)))
	if err != nil || len(records) != 2 {
		t.Fatalf("valid bounded repodata: %v, %+v", err, records)
	}
	if records[0].Path != "linux-64/cratectl-conda-app-1.4.0-fixture_3.conda" ||
		records[0].Package.Subdir != "linux-64" || records[0].SHA256 != strings.Repeat("c", 64) ||
		records[1].Path != "linux-64/cratectl-conda-app-1.4.0-fixture_3.tar.bz2" ||
		records[1].Package.Subdir != "linux-64" || records[1].SHA256 != strings.Repeat("a", 64) ||
		records[1].MD5 != strings.Repeat("b", 32) ||
		len(records[1].Package.Depends) != 1 || records[1].Package.Depends[0] != "cratectl-conda-data >=1.0,<2" {
		t.Fatalf("repodata lost canonical archive identity or dependency: %+v", records)
	}
	if _, err := ParseProxyRepodata(context.Background(), []byte("  \n"), "noarch", 1, 3); err != nil {
		t.Fatal("empty upstream index should be an empty view", err)
	}
}

func TestParseProxyRepodataRejectsUnsafeSourceAndUntrustedAuthority(t *testing.T) {
	base := proxyRepodataFixture()
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"wrong subdirectory", strings.Replace(base, `"subdir":"linux-64"`, `"subdir":"noarch"`, 1)},
		{"origin download override", strings.Replace(base, `"subdir":"linux-64"`, `"subdir":"linux-64","base_url":"https://other.example/"`, 1)},
		{"wrong archive bucket", strings.Replace(base, `.tar.bz2":{`, `.conda":{`, 1)},
		{"path traversal", strings.Replace(base, `cratectl-old-1.0-h_0.tar.bz2`, `../cratectl-old-1.0-h_0.tar.bz2`, 1)},
		{"missing digest", strings.Replace(base, strings.Repeat("A", 64), ``, 1)},
		{"oversized archive", strings.Replace(base, `"size":128`, `"size":67108865`, 1)},
		{"removed live archive", strings.Replace(base, `cratectl-old-1.0-h_0.tar.bz2`, `cratectl-conda-app-1.4.0-fixture_3.tar.bz2`, 1)},
		{"duplicate package key", strings.Replace(base, `"packages":{`, `"packages":{},"packages":{`, 1)},
		{"null root", `null`},
		{"unsupported repodata version", strings.Replace(base, `"removed":`, `"repodata_version":2,"removed":`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseProxyRepodata(context.Background(), []byte(tc.raw), "linux-64", 3, int64(len(tc.raw))); !errors.Is(err, ErrRepodata) {
				t.Fatalf("unsafe upstream repodata accepted: %v", err)
			}
		})
	}
	if _, err := ParseProxyRepodata(context.Background(), []byte(base), "linux-64", 2, int64(len(base))); !errors.Is(err, ErrRepodata) {
		t.Fatal("record budget was not enforced", err)
	}
	if _, err := ParseProxyRepodata(context.Background(), []byte(base), "linux-64", 3, int64(len(base)-1)); !errors.Is(err, ErrRepodata) {
		t.Fatal("metadata byte budget was not enforced", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ParseProxyRepodata(ctx, []byte(base), "linux-64", 3, int64(len(base))); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation was not enforced", err)
	}
}
