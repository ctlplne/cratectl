// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"ctlplne.dev/cratectl/internal/upstream"
	"testing"
)

func TestSignedDeliveryPermissionIsOCIOnly(t *testing.T) {
	for _, format := range []string{"oci", "npm", "pypi", "generic"} {
		for _, where := range []string{"origin", "download", "realm"} {
			t.Run(format+"-"+where, func(t *testing.T) {
				config := upstream.Config{URL: "https://registry.example/v2/", Networks: []string{"0.0.0.0/0"}}
				repo := Repository{Name: "proof", Format: format, Mode: "proxy", Settings: RepositorySettings{Upstream: &config}}
				source := upstream.Config{URL: "https://cdn.example/objects/", Networks: []string{"0.0.0.0/0"}, AllowSignedQuery: true}
				switch where {
				case "origin":
					repo.Settings.Upstream.AllowSignedQuery = true
				case "download":
					repo.Settings.DownloadSources = []upstream.Config{source}
				case "realm":
					repo.Settings.OCITokenEndpoint = &source
					repo.Settings.OCITokenService = "owned"
				}
				e := ValidateRepository(&repo)
				if want := format == "oci" && where != "realm"; (e == nil) != want {
					t.Fatalf("signed delivery authority acceptance=%v wanted=%v", e == nil, want)
				}
			})
		}
	}
}

func TestPodGitArchivesRequireACoveredLowercaseHTTPSPrefixOnACocoaPodsProxy(t *testing.T) {
	public := []string{"0.0.0.0/0"}
	repo := func(format, mode string, archives ...string) Repository {
		r := Repository{Name: "pods", Format: format, Mode: mode, Settings: RepositorySettings{PodGitArchives: archives,
			Cache: CacheSettings{FreshSeconds: 60, StaleSeconds: 60, NegativeSeconds: 60}}}
		if mode == "proxy" {
			r.Settings.Upstream = &upstream.Config{URL: "https://cdn.example.test/", Networks: public}
			if format == CocoaPodsFormat {
				r.Settings.DownloadSources = []upstream.Config{{URL: "https://github.example.test/", Networks: public}, {URL: "https://git.example.test/mobile/", Networks: public}}
			}
		}
		return r
	}
	for _, c := range []struct {
		r  Repository
		ok bool
	}{
		{repo(CocoaPodsFormat, "proxy", "https://github.example.test/"), true},
		{repo(CocoaPodsFormat, "proxy", "https://github.example.test/Alamofire/"), true},
		{repo(CocoaPodsFormat, "proxy", "https://git.example.test/mobile/"), true},
		{repo(CocoaPodsFormat, "proxy"), true},
		// Outside every configured source, a narrower source than the prefix,
		// uppercase hosts, http, queries, no trailing slash, unsafe paths.
		{repo(CocoaPodsFormat, "proxy", "https://gitlab.example.test/"), false},
		{repo(CocoaPodsFormat, "proxy", "https://git.example.test/"), false},
		{repo(CocoaPodsFormat, "proxy", "https://GitHub.example.test/"), false},
		{repo(CocoaPodsFormat, "proxy", "http://github.example.test/"), false},
		{repo(CocoaPodsFormat, "proxy", "https://github.example.test/?x=1"), false},
		{repo(CocoaPodsFormat, "proxy", "https://github.example.test/owner"), false},
		{repo(CocoaPodsFormat, "proxy", "https://github.example.test/../"), false},
		// Only CocoaPods proxies archive git sources.
		{repo(CocoaPodsFormat, "hosted", "https://github.example.test/"), false},
		{repo("npm", "proxy", "https://cdn.example.test/"), false},
	} {
		err := validateRepository(&c.r, false)
		if (err == nil) != c.ok {
			t.Fatal(c.r.Format, c.r.Mode, c.r.Settings.PodGitArchives, err)
		}
	}
}

func TestModuleGitArchivesRequireACoveredLowercaseHTTPSPrefixOnATerraformProxy(t *testing.T) {
	public := []string{"0.0.0.0/0"}
	repo := func(format, mode string, archives ...string) Repository {
		r := Repository{Name: "modules", Format: format, Mode: mode, Settings: RepositorySettings{ModuleGitArchives: archives,
			Cache: CacheSettings{FreshSeconds: 60, StaleSeconds: 60, NegativeSeconds: 60}}}
		if mode == "proxy" {
			r.Settings.Upstream = &upstream.Config{URL: "https://registry.example.test/", Networks: public}
			r.Settings.DownloadSources = []upstream.Config{{URL: "https://github.example.test/", Networks: public}, {URL: "https://codeload.example.test/", Networks: public}}
		}
		return r
	}
	for _, c := range []struct {
		r  Repository
		ok bool
	}{
		{repo(TerraformFormat, "proxy", "https://github.example.test/"), true},
		{repo(TerraformFormat, "proxy", "https://github.example.test/terraform-aws-modules/"), true},
		{repo(TerraformFormat, "proxy"), true},
		{repo(TerraformFormat, "proxy", "https://gitlab.example.test/"), false},
		{repo(TerraformFormat, "proxy", "https://GitHub.example.test/"), false},
		{repo(TerraformFormat, "proxy", "http://github.example.test/"), false},
		{repo(TerraformFormat, "proxy", "https://github.example.test/owner"), false},
		// Only Terraform proxies archive module git sources, and CocoaPods
		// proxies keep their own setting.
		{repo(TerraformFormat, "hosted", "https://github.example.test/"), false},
		{repo(CocoaPodsFormat, "proxy", "https://github.example.test/"), false},
		{repo("npm", "proxy", "https://github.example.test/"), false},
	} {
		err := validateRepository(&c.r, false)
		if (err == nil) != c.ok {
			t.Fatal(c.r.Format, c.r.Mode, c.r.Settings.ModuleGitArchives, err)
		}
	}
	pods := repo(TerraformFormat, "proxy")
	pods.Settings.PodGitArchives = []string{"https://github.example.test/"}
	if validateRepository(&pods, false) == nil {
		t.Fatal("a Terraform proxy accepted pod git archives")
	}
}
