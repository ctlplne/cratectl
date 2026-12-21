//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock dotnet package search finds packages through a NuGet proxy of a
// hosted repository, which forwards searches to that repository's search
// (ADR 0216), and through a group over a second hosted repository and the
// proxy, which lists Shared.Words from the member that owns it. An exact
// match lists a package's versions through the proxy's registrations
// (ADR 0215). A denied version leaves the proxy's and the group's results,
// another tenant finds nothing, and while the origin's search answers 503
// the proxy's search fails, then recovers.
func TestNuGetSearchThroughProxiesAndGroupsWithStockDotnet(t *testing.T) {
	p, done := newReplicationPair(t, "nuget-search-other")
	defer done()
	const origin, local, proxy, group = "search-origin", "search-local", "search-proxy", "search-group"
	packages := map[string][]byte{}
	publish := func(repo, id, version, payload string) {
		t.Helper()
		data := nugetPackage(t, id, version, "", payload)
		packages[strings.ToLower(id)+"/"+version] = data
		body, contentType := nugetMultipart(t, data, 0)
		if w := nugetHTTP(t, p.s, p.sourceOwner, "PUT", "/nuget/"+repo+"/api/v2/package", body, contentType); w.Code != 201 {
			t.Fatal("publish", repo, id, version, w.Code, w.Body.String())
		}
	}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: origin, Format: "nuget", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: local, Format: "nuget", Mode: "hosted", Access: "tenant"})
	publish(origin, "Fixture.Words", "1.0.0", "words one\n")
	publish(origin, "Fixture.Words", "2.0.0", "words two\n")
	publish(origin, "Shared.Words", "1.0.0", "origin shared\n")
	publish(local, "Shared.Words", "9.0.0", "local shared\n")
	publish(local, "Local.Words", "1.0.0", "local words\n")
	feed := p.base + "/nuget/" + origin + "/"
	p.s.UpstreamCredentials[p.source.Tenant+"/search-origin"] = UpstreamCredential{Value: p.sourceOwner, AllowedURL: feed}
	networks := p.s.PrivateUpstreamNetworks
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: proxy, Format: "nuget", Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
			Upstream:          &upstream.Config{URL: feed + "flat/", Networks: networks, CredentialRef: "search-origin"},
			NuGetRegistration: &upstream.Config{URL: feed + "registration/", Networks: networks, CredentialRef: "search-origin"},
			NuGetSearch:       &upstream.Config{URL: feed + "query", Networks: networks, CredentialRef: "search-origin"},
			Cache:             store.CacheSettings{FreshSeconds: 600, StaleSeconds: 600, NegativeSeconds: 1, AllowNoStore: true}}},
		store.Repository{Name: group, Format: "nuget", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{local, proxy}}})
	reader := provisionReader(t, p, "search-reader")

	search := newDotnetPackageSearch(t, p.base)
	expect := func(repo, token, want string, args ...string) {
		t.Helper()
		found, err := search(repo, token, args...)
		if err != nil || strings.Join(found, " ") != want {
			t.Fatalf("dotnet package search %v through %s found %v (%v), want %s", args, repo, found, err, want)
		}
	}
	expect(origin, reader, "Fixture.Words@2.0.0 Shared.Words@1.0.0", "words")
	expect(proxy, reader, "Fixture.Words@2.0.0 Shared.Words@1.0.0", "words")
	expect(group, reader, "Fixture.Words@2.0.0 Local.Words@1.0.0 Shared.Words@9.0.0", "words")
	expect(proxy, reader, "Fixture.Words@1.0.0 Fixture.Words@2.0.0", "Fixture.Words", "--exact-match")
	// Both packages are still remote. New clients should be able to list
	// them through either repository while the registration service is down.
	var missed atomic.Int64
	down := func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasPrefix(r.URL.Path, "/nuget/"+origin+"/registration/") {
			return false
		}
		missed.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	p.intercept.Store(&down)
	expect(group, reader, "Fixture.Words@1.0.0 Fixture.Words@2.0.0", "Fixture.Words", "--exact-match")
	expect(proxy, reader, "Fixture.Words@1.0.0 Fixture.Words@2.0.0", "Fixture.Words", "--exact-match")
	if missed.Load() != 0 {
		t.Fatal("a fresh registration contacted the unavailable origin")
	}
	p.intercept.Store(nil)

	// Policy: denying Fixture.Words 2.0.0 in the proxy.
	if w := nugetHTTP(t, p.s, reader, "GET", "/nuget/"+proxy+"/flat/fixture.words/2.0.0/fixture.words.2.0.0.nupkg", nil, ""); w.Code != 200 ||
		!bytes.Equal(w.Body.Bytes(), packages["fixture.words/2.0.0"]) {
		t.Fatal("package bytes through the proxy", w.Code)
	}
	ctx := context.Background()
	if err := p.s.DB.Tx(ctx, p.source, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.source, proxy, store.NuGetPath("fixture.words", "2.0.0"), crypt.Digest(packages["fixture.words/2.0.0"]), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	expect(proxy, reader, "Fixture.Words@1.0.0 Shared.Words@1.0.0", "words")
	expect(group, reader, "Fixture.Words@1.0.0 Local.Words@1.0.0 Shared.Words@9.0.0", "words")
	p.intercept.Store(&down)
	expect(proxy, reader, "Fixture.Words@1.0.0", "Fixture.Words", "--exact-match")
	expect(group, reader, "Fixture.Words@1.0.0", "Fixture.Words", "--exact-match")
	p.intercept.Store(nil)
	if missed.Load() != 0 {
		t.Fatal("the filtered registration contacted the unavailable origin")
	}

	// Tenancy: another tenant's credential finds nothing here.
	if found, err := search(proxy, p.replicaReader, "words"); err == nil || len(found) != 0 {
		t.Fatal("another tenant searched this tenant's proxy", found, err)
	}
	if found, err := search(group, p.replicaReader, "words"); err == nil || len(found) != 0 {
		t.Fatal("another tenant searched this tenant's group", found, err)
	}

	// Failure and recovery: the origin's search answers 503.
	failing := func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/nuget/"+origin+"/query" {
			return false
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	p.intercept.Store(&failing)
	if found, err := search(proxy, reader, "words"); err == nil || len(found) != 0 {
		t.Fatal("the proxy's search succeeded while its origin's failed", found)
	}
	p.intercept.Store(nil)
	expect(proxy, reader, "Fixture.Words@1.0.0 Shared.Words@1.0.0", "words")
}

func newDotnetPackageSearch(t *testing.T, base string) func(string, string, ...string) ([]string, error) {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	// The project's pinned SDK locally; the runner's stock SDK on CI.
	dotnet := filepath.Join(root, ".cache/cratectl-dotnet-sdk-10.0.403/install/dotnet")
	if _, err := os.Stat(dotnet); err != nil {
		if dotnet, err = exec.LookPath("dotnet"); err != nil {
			t.Fatal("stock dotnet is required; integration never silently skips", err)
		}
	}
	version, _ := exec.Command(dotnet, "--version").Output()
	t.Log("stock dotnet", strings.TrimSpace(string(version)))

	private := t.TempDir()
	env := []string{"PATH=" + filepath.Dir(dotnet) + ":/usr/bin:/bin", "HOME=" + private, "TMPDIR=" + private, "DOTNET_CLI_HOME=" + filepath.Join(private, "home"),
		"DOTNET_CLI_TELEMETRY_OPTOUT=1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1", "DOTNET_NOLOGO=1", "NO_PROXY=*", "no_proxy=*"}
	runs := 0
	// search runs stock dotnet package search against one repository and
	// returns each package it found as ID@version, sorted.
	search := func(repo, token string, args ...string) ([]string, error) {
		t.Helper()
		runs++
		config := filepath.Join(private, "NuGet."+strconv.Itoa(runs)+".Config")
		if err := os.WriteFile(config, []byte(`<?xml version="1.0" encoding="utf-8"?><configuration><packageSources><clear /><add key="cratectl" value="`+
			base+`/nuget/`+repo+`/index.json" allowInsecureConnections="true" /></packageSources><packageSourceCredentials><cratectl><add key="Username" value="token" />`+
			`<add key="ClearTextPassword" value="`+token+`" /></cratectl></packageSourceCredentials></configuration>`), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(dotnet, append([]string{"package", "search"}, append(args, "--source", "cratectl", "--configfile", config, "--format", "json")...)...)
		// Each search has its own HTTP cache, so every run reads current
		// metadata.
		cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = private, append(append([]string{}, env...), "NUGET_HTTP_CACHE_PATH="+filepath.Join(private, "http-cache-"+strconv.Itoa(runs))), &out, &out
		runErr := cmd.Run()
		var parsed struct {
			Problems     []any `json:"problems"`
			SearchResult []struct {
				Problems []any `json:"problems"`
				Packages []struct {
					ID            string `json:"id"`
					LatestVersion string `json:"latestVersion"`
					Version       string `json:"version"`
				} `json:"packages"`
			} `json:"searchResult"`
		}
		if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
			t.Fatal("dotnet package search output", runErr, out.String())
		}
		found := []string{}
		problems := len(parsed.Problems)
		for _, source := range parsed.SearchResult {
			problems += len(source.Problems)
			for _, pkg := range source.Packages {
				found = append(found, pkg.ID+"@"+pkg.LatestVersion+pkg.Version)
			}
		}
		sort.Strings(found)
		if runErr != nil || problems != 0 {
			return found, &searchFailure{out.String()}
		}
		return found, nil
	}
	return search
}

type searchFailure struct{ output string }

func (f *searchFailure) Error() string { return "dotnet package search failed: " + f.output }
