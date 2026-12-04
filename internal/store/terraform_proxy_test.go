// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"encoding/json/v2"
	"testing"

	"ctlplne.dev/cratectl/internal/tfmodule"
	"ctlplne.dev/cratectl/internal/tfprovider"
)

// Each Terraform proxy catalog path names one document and round-trips;
// anything else is not a catalog.
func TestTerraformProxyCatalogPathsRoundTrip(t *testing.T) {
	module, _ := tfmodule.ParseAddress("Example", "Words", "null")
	provider, _ := tfprovider.ParseAddress("team", "widget")
	if p := TerraformProxyModuleCatalogPath(module); p != "terraform-catalog/modules/example/words/null/versions" {
		t.Fatal(p)
	}
	if p := TerraformProxyProviderCatalogPath(provider); p != "terraform-catalog/providers/team/widget/versions" {
		t.Fatal(p)
	}
	for p, want := range map[string]TerraformProxyCatalogKind{
		TerraformProxyDiscoveryPath:                             TerraformDiscovery,
		"terraform-catalog/modules/example/words/null/versions": TerraformModuleVersions,
		"terraform-catalog/providers/team/widget/versions":      TerraformProviderVersions,
	} {
		if kind, _, _, ok := ParseTerraformProxyCatalogPath(p); !ok || kind != want {
			t.Fatal("parse", p, kind, ok)
		}
	}
	for _, p := range []string{
		"terraform-catalog/modules/Example/words/null/versions",
		"terraform-catalog/modules/example/words/null/1.0.0",
		"terraform-catalog/providers/team/terraform-widget/versions",
		"terraform-catalog/providers/Team/widget/versions",
		"terraform-catalog/discovery/x",
		"modules/example/words/null/1.0.0.tar.gz",
	} {
		if _, _, _, ok := ParseTerraformProxyCatalogPath(p); ok {
			t.Fatal("accepted", p)
		}
	}
}

// A stored catalog must match its path's kind: discovery with absolute
// bases, unique strict versions for a module, and unique versions with
// valid protocols and platforms for a provider.
func TestDecodeTerraformProxyCatalogChecksKindAndEntries(t *testing.T) {
	module := "terraform-catalog/modules/example/words/null/versions"
	provider := "terraform-catalog/providers/team/widget/versions"
	decode := func(path string, c TerraformProxyCatalog) error {
		data, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		_, err = DecodeTerraformProxyCatalog(Artifact{Path: path, MediaType: TerraformProxyCatalogMedia, Metadata: data}, 2)
		return err
	}
	linux := TerraformProxyPlatform{OS: "linux", Arch: "amd64"}
	valid := map[string]struct {
		path string
		c    TerraformProxyCatalog
	}{
		"discovery": {TerraformProxyDiscoveryPath, TerraformProxyCatalog{Discovery: &TerraformProxyDiscovery{Modules: "https://registry.example/v1/modules/"}}},
		"modules":   {module, TerraformProxyCatalog{Versions: []TerraformProxyVersion{{Version: "1.0.0"}, {Version: "1.1.0-rc.1"}}}},
		"providers": {provider, TerraformProxyCatalog{Versions: []TerraformProxyVersion{{Version: "1.0.0", Protocols: []string{"6.0"}, Platforms: []TerraformProxyPlatform{linux}}}}},
	}
	for label, ok := range valid {
		if err := decode(ok.path, ok.c); err != nil {
			t.Fatal(label, err)
		}
	}
	for label, bad := range map[string]struct {
		path string
		c    TerraformProxyCatalog
	}{
		"empty discovery":           {TerraformProxyDiscoveryPath, TerraformProxyCatalog{Discovery: &TerraformProxyDiscovery{}}},
		"relative base":             {TerraformProxyDiscoveryPath, TerraformProxyCatalog{Discovery: &TerraformProxyDiscovery{Modules: "/v1/modules/"}}},
		"base with a query":         {TerraformProxyDiscoveryPath, TerraformProxyCatalog{Discovery: &TerraformProxyDiscovery{Providers: "https://r.example/v1/?x=1"}}},
		"base with credentials":     {TerraformProxyDiscoveryPath, TerraformProxyCatalog{Discovery: &TerraformProxyDiscovery{Modules: "https://u:p@r.example/v1/"}}},
		"versions in discovery":     {TerraformProxyDiscoveryPath, TerraformProxyCatalog{Discovery: &TerraformProxyDiscovery{Modules: "https://r.example/"}, Versions: []TerraformProxyVersion{{Version: "1.0.0"}}}},
		"discovery in a list":       {module, TerraformProxyCatalog{Discovery: &TerraformProxyDiscovery{Modules: "https://r.example/"}}},
		"leading v":                 {module, TerraformProxyCatalog{Versions: []TerraformProxyVersion{{Version: "v1.0.0"}}}},
		"duplicate version":         {module, TerraformProxyCatalog{Versions: []TerraformProxyVersion{{Version: "1.0.0"}, {Version: "1.0.0"}}}},
		"over the limit":            {module, TerraformProxyCatalog{Versions: []TerraformProxyVersion{{Version: "1.0.0"}, {Version: "1.0.1"}, {Version: "1.0.2"}}}},
		"module with platforms":     {module, TerraformProxyCatalog{Versions: []TerraformProxyVersion{{Version: "1.0.0", Platforms: []TerraformProxyPlatform{linux}}}}},
		"provider without protocol": {provider, TerraformProxyCatalog{Versions: []TerraformProxyVersion{{Version: "1.0.0", Platforms: []TerraformProxyPlatform{linux}}}}},
		"provider bad protocol":     {provider, TerraformProxyCatalog{Versions: []TerraformProxyVersion{{Version: "1.0.0", Protocols: []string{"six"}, Platforms: []TerraformProxyPlatform{linux}}}}},
		"provider without platform": {provider, TerraformProxyCatalog{Versions: []TerraformProxyVersion{{Version: "1.0.0", Protocols: []string{"6.0"}}}}},
		"duplicate platform":        {provider, TerraformProxyCatalog{Versions: []TerraformProxyVersion{{Version: "1.0.0", Protocols: []string{"6.0"}, Platforms: []TerraformProxyPlatform{linux, linux}}}}},
		"invalid platform":          {provider, TerraformProxyCatalog{Versions: []TerraformProxyVersion{{Version: "1.0.0", Protocols: []string{"6.0"}, Platforms: []TerraformProxyPlatform{{OS: "Linux", Arch: "amd64"}}}}}},
	} {
		if decode(bad.path, bad.c) == nil {
			t.Error("accepted", label)
		}
	}
	data, _ := json.Marshal(valid["modules"].c)
	if _, err := DecodeTerraformProxyCatalog(Artifact{Path: module, MediaType: "application/json", Metadata: data}, 2); err == nil {
		t.Fatal("accepted a catalog with another media type")
	}
}

// A proxy's SHA256SUMS records only platform zips of its own release; no
// other provider file may carry entries.
func TestTerraformProviderSumsMetadataIsBounded(t *testing.T) {
	address, _ := tfprovider.ParseAddress("team", "widget")
	digest := "ab0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd"
	artifact := func(file string, f TerraformProviderFile) Artifact {
		role, os, arch, _ := tfprovider.Role(address, "1.0.0", file)
		f.Namespace, f.Type, f.Version, f.File, f.Role, f.OS, f.Arch = "team", "widget", "1.0.0", file, role, os, arch
		f.Protocols, f.KeyID, f.Verified = []string{"6.0"}, "0123456789ABCDEF", true
		data, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		return Artifact{Path: tfprovider.FilePath(address, "1.0.0", file), Digest: digest, Size: 10, MediaType: TerraformProviderMedia(role), Metadata: data}
	}
	sums := tfprovider.SumsName(address, "1.0.0")
	zip := tfprovider.ZipName(address, "1.0.0", "linux", "amd64")
	if _, err := ValidateTerraformProviderArtifact(artifact(sums, TerraformProviderFile{Sums: map[string]string{zip: digest}})); err != nil {
		t.Fatal("valid sums", err)
	}
	for label, a := range map[string]Artifact{
		"sums on a signature": artifact(tfprovider.SignatureName(address, "1.0.0"), TerraformProviderFile{Sums: map[string]string{zip: digest}}),
		"manifest entry":      artifact(sums, TerraformProviderFile{Sums: map[string]string{tfprovider.ManifestName(address, "1.0.0"): digest}}),
		"bad digest":          artifact(sums, TerraformProviderFile{Sums: map[string]string{zip: "abc"}}),
	} {
		if _, err := ValidateTerraformProviderArtifact(a); err == nil {
			t.Error("accepted", label)
		}
	}
}
