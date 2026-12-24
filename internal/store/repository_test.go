// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/upstream"
)

func TestJetBrainsProxyAuthority(t *testing.T) { checkEditorProxyAuthority(t, JetBrainsFormat) }
func TestVSIXProxyAuthority(t *testing.T)      { checkEditorProxyAuthority(t, VSIXFormat) }
func checkEditorProxyAuthority(t *testing.T, format string) {
	t.Helper()
	config := upstream.Config{URL: "https://gallery.example/updates/", Networks: []string{"0.0.0.0/0"}}
	r := Repository{Name: "gallery", Format: format, Mode: "proxy", Settings: RepositorySettings{Upstream: &config}}
	if err := ValidateRepository(&r); err != nil || !r.Settings.Cache.RequireChecksum {
		t.Fatal("digest verification required", err)
	}
	config.RedirectSources = []string{"https://cdn.example/"}
	if err := ValidateRepository(&r); err == nil {
		t.Fatal("accepted redirect authority")
	}
	config.RedirectSources = nil
	config.URL = "http://127.0.0.1:38443/updates/"
	if err := ValidateRepository(&r); err == nil {
		t.Fatal("accepted insecure gallery")
	}
}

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

func TestGitLFSFailoverRequiresAGitLFSGroup(t *testing.T) {
	public := []string{"0.0.0.0/0"}
	for _, c := range []struct {
		r  Repository
		ok bool
	}{
		{Repository{Name: "assets", Format: GitLFSFormat, Mode: "group", Settings: RepositorySettings{Members: []string{"a", "b"}, GitLFSFailover: true}}, true},
		{Repository{Name: "assets", Format: GitLFSFormat, Mode: "group", Settings: RepositorySettings{Members: []string{"a", "b"}}}, true},
		{Repository{Name: "assets", Format: GitLFSFormat, Mode: "hosted", Settings: RepositorySettings{GitLFSFailover: true}}, false},
		{Repository{Name: "assets", Format: GitLFSFormat, Mode: "proxy", Settings: RepositorySettings{GitLFSFailover: true,
			Upstream: &upstream.Config{URL: "https://git.example.test/assets.git/info/lfs/", Networks: public},
			Cache:    CacheSettings{FreshSeconds: 60, StaleSeconds: 60, NegativeSeconds: 60}}}, false},
		{Repository{Name: "files", Format: "generic", Mode: "group", Settings: RepositorySettings{Members: []string{"a", "b"}, GitLFSFailover: true}}, false},
	} {
		err := validateRepository(&c.r, false)
		if (err == nil) != c.ok {
			t.Fatal(c.r.Format, c.r.Mode, c.r.Settings.GitLFSFailover, err)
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

func TestCargoSearchAddressBelongsToACargoProxy(t *testing.T) {
	index := upstream.Config{URL: "https://index.example/", Networks: []string{"0.0.0.0/0"}}
	search := upstream.Config{URL: "https://registry.example/", Networks: []string{"0.0.0.0/0"}, Authentication: "cargo-token", CredentialRef: "search"}
	with := func(change func(*upstream.Config)) *upstream.Config {
		c := search
		change(&c)
		return &c
	}
	for name, c := range map[string]struct {
		format, mode string
		search       *upstream.Config
		ok           bool
	}{
		"proxy":              {"cargo", "proxy", &search, true},
		"hosted":             {"cargo", "hosted", &search, false},
		"group":              {"cargo", "group", &search, false},
		"another format":     {"npm", "proxy", &search, false},
		"query":              {"cargo", "proxy", with(func(c *upstream.Config) { c.URL += "?q=x" }), false},
		"plain http":         {"cargo", "proxy", with(func(c *upstream.Config) { c.URL = "http://registry.example/" }), false},
		"no networks":        {"cargo", "proxy", with(func(c *upstream.Config) { c.Networks = nil }), false},
		"credential value":   {"cargo", "proxy", with(func(c *upstream.Config) { c.CredentialRef = "Not A Name" }), false},
		"signed query names": {"cargo", "proxy", with(func(c *upstream.Config) { c.AllowSignedQuery = true }), false},
	} {
		t.Run(name, func(t *testing.T) {
			repo := Repository{Name: "crates", Format: c.format, Mode: c.mode, Settings: RepositorySettings{CargoSearch: c.search}}
			if c.mode == "proxy" {
				repo.Settings.Upstream = &index
			}
			if c.mode == "group" {
				repo.Settings.Members = []string{"member"}
			}
			if err := ValidateRepository(&repo); (err == nil) != c.ok {
				t.Fatalf("accepted=%v wanted=%v: %v", err == nil, c.ok, err)
			}
		})
	}
}

func TestNuGetRegistrationAndSearchResourcesRequireANuGetProxy(t *testing.T) {
	public := []string{"0.0.0.0/0"}
	flat := upstream.Config{URL: "https://api.nuget.example/v3-flatcontainer/", Networks: public}
	for _, c := range []struct {
		name         string
		format, mode string
		resource     upstream.Config
		ok           bool
	}{
		{"proxy", "nuget", "proxy", upstream.Config{URL: "https://search.nuget.example/query", Networks: public}, true},
		{"credential reference", "nuget", "proxy", upstream.Config{URL: "https://search.nuget.example/query", Networks: public, CredentialRef: "nuget-search"}, true},
		{"group", "nuget", "group", upstream.Config{URL: "https://search.nuget.example/query", Networks: public}, false},
		{"hosted", "nuget", "hosted", upstream.Config{URL: "https://search.nuget.example/query", Networks: public}, false},
		{"another format", "npm", "proxy", upstream.Config{URL: "https://search.nuget.example/query", Networks: public}, false},
		{"query in the URL", "nuget", "proxy", upstream.Config{URL: "https://search.nuget.example/query?q=x", Networks: public}, false},
		{"plain http off loopback", "nuget", "proxy", upstream.Config{URL: "http://search.nuget.example/query", Networks: public}, false},
		{"invalid credential reference", "nuget", "proxy", upstream.Config{URL: "https://search.nuget.example/query", Networks: public, CredentialRef: "Not A Name"}, false},
	} {
		for _, setting := range []string{"nuget_registration", "nuget_search"} {
			t.Run(setting+" "+c.name, func(t *testing.T) {
				repo := Repository{Name: "proof", Format: c.format, Mode: c.mode}
				if c.mode == "proxy" {
					upstreamConfig := flat
					repo.Settings.Upstream = &upstreamConfig
				}
				if c.mode == "group" {
					repo.Settings.Members = []string{"member"}
				}
				resource := c.resource
				if setting == "nuget_registration" {
					repo.Settings.NuGetRegistration = &resource
				} else {
					repo.Settings.NuGetSearch = &resource
				}
				err := ValidateRepository(&repo)
				if (err == nil) != c.ok {
					t.Fatalf("accepted=%v wanted=%v: %v", err == nil, c.ok, err)
				}
				if placement := c.mode != "proxy" || c.format != "nuget"; placement && !strings.Contains(err.Error(), "requires a NuGet proxy") {
					t.Fatal("refused for another reason", err)
				}
			})
		}
	}
}
