//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/conda"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// A hosted noarch package depends on a native package that only the proxy
// member's upstream supplies. The group serves the mixed graph through one
// pinned platform channel and decides package ownership over that platform
// and noarch together.
func TestCondaGroupComposesProxyMemberUnderPlatformOwnership(t *testing.T) {
	s, database, token, owner := schemaServer(t)
	blobs, err := blob.New(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	s.Blobs = blobs
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	ctx := context.Background()
	const hosted = "cratectl-conda-gp-hosted"
	const proxy = "cratectl-conda-gp-proxy"
	const group = "cratectl-conda-gp-group"
	const override = "cratectl-conda-gp-override"
	const review = "cratectl-conda-gp-review"
	const actor = "cratectl-conda-gp-reader"
	const originBase = "/cratectl-conda-gp-origin/"
	fixture := func(name string) []byte {
		t.Helper()
		body, err := os.ReadFile("../conda/testdata/cratectl-conda-" + name)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	upstreamBytes, hostedBytes := fixture("linux-dependency.tar.bz2"), fixture("linux-dependency-other.tar.bz2")
	portableBytes, dataBytes := fixture("valid.tar.bz2"), fixture("modern-data.conda")
	upstreamDigest, hostedDigest := crypt.Digest(upstreamBytes), crypt.Digest(hostedBytes)
	portableDigest, dataDigest := crypt.Digest(portableBytes), crypt.Digest(dataBytes)
	parse := func(path string) conda.Coordinate {
		t.Helper()
		c, ok := conda.ParsePath(path)
		if !ok {
			t.Fatal("fixture coordinate invalid", path)
		}
		return c
	}
	dependency := parse("linux-64/cratectl-conda-dependency-1.0.0-hfixture_0.tar.bz2")
	portable := parse("noarch/cratectl-conda-archive-1.2.0-hfixture_1.tar.bz2")
	data := parse("noarch/cratectl-conda-data-1.3.0-fixture_1.conda")
	catalog := func(c conda.Coordinate, archive []byte) []byte {
		t.Helper()
		info, err := conda.Inspect(ctx, bytes.NewReader(archive), int64(len(archive)), c)
		if err != nil {
			t.Fatal(err)
		}
		md5 := crypt.CompatibilityHash("md5")
		_, _ = md5.Write(archive)
		record := struct {
			conda.Package `json:",inline"`
			Size          int64  `json:"size"`
			SHA256        string `json:"sha256"`
			MD5           string `json:"md5"`
		}{info, int64(len(archive)), crypt.Digest(archive), hex.EncodeToString(md5.Sum(nil))}
		legacy, modern := map[string]any{}, map[string]any{}
		if c.Modern {
			modern[c.FileName()] = record
		} else {
			legacy[c.FileName()] = record
		}
		body, err := json.Marshal(map[string]any{"info": map[string]string{"subdir": c.Subdir}, "packages": legacy,
			"packages.conda": modern, "removed": []string{}, "repodata_version": 1}, json.Deterministic(true))
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	credential, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	var archiveCalls atomic.Int64
	requests := make(chan string, 64)
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/conda/") {
			select {
			case requests <- r.URL.Path:
			default:
			}
			s.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+credential {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Cache-Control", "max-age=180")
		switch r.URL.Path {
		case originBase + "linux-64/repodata.json":
			_, _ = w.Write(catalog(dependency, upstreamBytes))
		case originBase + "noarch/repodata.json":
			_, _ = w.Write(catalog(data, dataBytes))
		case originBase + dependency.Path():
			archiveCalls.Add(1)
			_, _ = w.Write(upstreamBytes)
		case originBase + data.Path():
			_, _ = w.Write(dataBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}}
	origin.Start()
	defer origin.Close()
	s.PublicURL = origin.URL
	config := upstream.Config{URL: origin.URL + originBase, Networks: s.PrivateUpstreamNetworks, CredentialRef: "cratectl-conda-gp-origin"}
	s.UpstreamCredentials[owner.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	members := []string{hosted, proxy}
	mavenRepositories(t, s, owner,
		store.Repository{Name: hosted, Format: "conda", Access: "restricted"},
		store.Repository{Name: proxy, Format: "conda", Mode: "proxy", Access: "restricted",
			Settings: store.RepositorySettings{Upstream: &config, Cache: store.CacheSettings{FreshSeconds: 180, StaleSeconds: 120, NegativeSeconds: 20}}},
		store.Repository{Name: group, Format: "conda", Mode: "group", Access: "restricted", Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: override, Format: "conda", Mode: "group", Access: "restricted",
			Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{dependency.Name + "/": proxy}}},
		store.Repository{Name: review, Format: "conda", Mode: "group", Access: "restricted", RequireReview: true,
			Settings: store.RepositorySettings{Members: []string{proxy}}})
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, owner.Tenant, actor, "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	identity, err := s.DB.Authenticate(ctx, reader)
	if err != nil {
		t.Fatal(err)
	}
	api := lifecycleHTTP(t, s, token)
	grant := func(repo string, allowed bool) {
		t.Helper()
		key := "cratectl-conda-gp-grant-" + repo
		if !allowed {
			key += "-revoke"
		}
		if w := api("PUT", "/api/v1/repositories/"+repo+"/grants", map[string]any{"actor": actor, "read": allowed}, key); w.Code != 200 {
			t.Fatal("grant", repo, w.Code, w.Body.String())
		}
	}
	for _, repo := range []string{hosted, proxy, group, override, review} {
		grant(repo, true)
	}
	request := func(repo, cred, method, path string, body []byte, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := nugetHTTP(t, s, cred, method, "/conda/"+repo+"/"+path, body, "")
		if w.Code != status {
			t.Fatalf("Conda %s %s/%s returned %d, expected %d: %.300s", method, repo, path, w.Code, status, w.Body.String())
		}
		return w
	}
	decide := func(repo, path, digest, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, owner, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, owner, repo, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	platform := func(repo string) (string, string) {
		t.Helper()
		var snapshot struct {
			Channel string `json:"channel"`
			Digest  string `json:"sha256"`
		}
		w := request(repo, reader, "GET", "snapshot.json?subdir=linux-64", nil, 200)
		if err := json.Unmarshal(w.Body.Bytes(), &snapshot); err != nil || len(snapshot.Digest) != 64 ||
			snapshot.Channel != s.PublicURL+"/conda/"+repo+"/snapshots/platform-linux-64/"+snapshot.Digest+"/" {
			t.Fatal("platform snapshot discovery did not return a pinned platform channel", err, w.Body.String())
		}
		return "snapshots/platform-linux-64/" + snapshot.Digest + "/", snapshot.Digest
	}
	records := func(repo, path string) map[string]string {
		t.Helper()
		var index struct {
			Version  int `json:"repodata_version"`
			Packages map[string]struct {
				SHA256 string `json:"sha256"`
			} `json:"packages"`
			Modern map[string]struct {
				SHA256 string `json:"sha256"`
			} `json:"packages.conda"`
		}
		w := request(repo, reader, "GET", path, nil, 200)
		if err := json.Unmarshal(w.Body.Bytes(), &index); err != nil || index.Version != 1 {
			t.Fatal("pinned platform channel did not return a standard index", err, w.Body.String())
		}
		found := map[string]string{}
		for name, record := range index.Packages {
			found[name] = record.SHA256
		}
		for name, record := range index.Modern {
			found[name] = record.SHA256
		}
		return found
	}
	same := func(got, want map[string]string) bool {
		if len(got) != len(want) {
			return false
		}
		for name, digest := range want {
			if got[name] != digest {
				return false
			}
		}
		return true
	}
	proxyCatalog := func(subdir string) string {
		t.Helper()
		var index struct {
			Info struct {
				BaseURL string `json:"base_url"`
			} `json:"info"`
		}
		w := request(proxy, reader, "GET", subdir+"/repodata.json", nil, 200)
		if err := json.Unmarshal(w.Body.Bytes(), &index); err != nil {
			t.Fatal(err)
		}
		digest, ok := strings.CutPrefix(index.Info.BaseURL, s.PublicURL+"/conda/"+proxy+"/snapshots/")
		if digest, ok = strings.CutSuffix(digest, "/"+subdir+"/"); !ok || len(digest) != 64 {
			t.Fatal("proxy index did not advertise its pinned catalog", index.Info.BaseURL)
		}
		return digest
	}

	request(hosted, token, "PUT", portable.Path(), portableBytes, 201)
	// Independent per-subdirectory or entire-channel views could let one
	// package name come from two sources, so they are refused with guidance.
	for _, path := range []string{"linux-64/repodata.json", "noarch/repodata.json.zst", "snapshot.json"} {
		if w := request(group, reader, "GET", path, nil, 409); !strings.Contains(w.Body.String(), "conda_group_platform_channel") {
			t.Fatal("proxy group view did not explain the platform channel requirement", path, w.Body.String())
		}
	}
	request(group, reader, "GET", "snapshot.json?subdir=noarch", nil, 404)
	pinned, digest := platform(group)
	if got := records(group, pinned+"linux-64/repodata.json"); !same(got, map[string]string{dependency.FileName(): upstreamDigest}) {
		t.Fatal("platform view did not expose the exact proxy native record", got)
	}
	if got := records(group, pinned+"noarch/repodata.json"); !same(got, map[string]string{portable.FileName(): portableDigest, data.FileName(): dataDigest}) {
		t.Fatal("platform view did not merge hosted and proxy noarch records", got)
	}
	if compressed := decodedCondaIndex(t, request(group, reader, "GET", pinned+"noarch/repodata.json.zst", nil, 200)); compressed != request(group, reader, "GET", pinned+"noarch/repodata.json", nil, 200).Body.String() {
		t.Fatal("compressed platform view diverged from its JSON snapshot")
	}
	if archiveCalls.Load() != 0 {
		t.Fatal("metadata discovery fetched an upstream archive")
	}
	for range 2 {
		w := request(group, reader, "GET", pinned+dependency.Path(), nil, 200)
		if !bytes.Equal(w.Body.Bytes(), upstreamBytes) || w.Header().Get("X-Cratectl-Repository") != proxy ||
			w.Header().Get("X-Checksum-Sha256") != upstreamDigest {
			t.Fatal("group did not serve the exact proxy-owned archive")
		}
	}
	if archiveCalls.Load() != 1 {
		t.Fatal("repeat group download did not reuse the verified proxy cache", archiveCalls.Load())
	}
	if w := request(group, reader, "GET", pinned+portable.Path(), nil, 200); !bytes.Equal(w.Body.Bytes(), portableBytes) ||
		w.Header().Get("X-Cratectl-Repository") != hosted {
		t.Fatal("group did not serve the exact hosted noarch archive")
	}
	request(group, token, "PUT", pinned+dependency.Path(), upstreamBytes, 405)
	if client := os.Getenv("CRATECTL_CONDA_MICROMAMBA"); client != "" {
		// Installing the hosted noarch package requires its native dependency
		// from the proxy member through the same pinned group channel.
		stockCondaProxySearch(t, client, reader, s.PublicURL+"/conda/"+group+"/"+pinned, dependency, upstreamDigest, portable,
			map[string]string{dependency.FileName(): upstreamDigest, portable.FileName(): portableDigest}, requests)
		if archiveCalls.Load() != 1 {
			t.Fatal("stock client caused another upstream archive fetch", archiveCalls.Load())
		}
		t.Logf("stock micromamba cached the mixed hosted/proxy graph through %s with %d upstream archive fetch", pinned, archiveCalls.Load())
	}

	// Post-hash admission rechecks the same group view, catalogs and bytes.
	endpoint, err := s.DB.Repository(ctx, identity, group)
	if err != nil {
		t.Fatal(err)
	}
	view := store.CondaSnapshot{Digest: digest, EntireChannel: true, Platform: "linux-64", Catalogs: map[string]map[string]store.CondaGroupProxyCatalog{
		proxy: {"linux-64": {Digest: proxyCatalog("linux-64")}, "noarch": {Digest: proxyCatalog("noarch")}}}}
	selected, err := s.DB.CondaGroupSelect(ctx, identity, group, dependency.Path(), view, endpoint.SourceRevision, s.NativeVersionLimit, nil, true)
	if err != nil || selected.Proxy == nil || selected.Source.Name != proxy || selected.Artifact.Digest != upstreamDigest {
		t.Fatal("group selection did not bind the cached proxy archive", err)
	}
	prior := resolvedArtifact{artifact: selected.Artifact, source: selected.Source, groups: []string{group},
		groupRevisions: map[string]int64{group: endpoint.SourceRevision}, condaGroupView: view, condaProxy: selected.Proxy}
	if current, err := s.guardResolved(ctx, identity, prior); err != nil || current.Digest != upstreamDigest {
		t.Fatal("post-hash admission rejected the current proxy selection", err)
	}
	pinnedProxyPath := "snapshots/" + view.Catalogs[proxy]["linux-64"].Digest + "/" + dependency.Path()

	// Review: an unapproved proxy archive is hidden until it is cached and allowed.
	reviewPinned, _ := platform(review)
	if got := records(review, reviewPinned+"linux-64/repodata.json"); len(got) != 0 {
		t.Fatal("review group exposed an unapproved proxy archive", got)
	}
	request(review, reader, "GET", reviewPinned+dependency.Path(), nil, 404)
	decide(proxy, pinnedProxyPath, upstreamDigest, "allowed")
	reviewPinned, _ = platform(review)
	if got := records(review, reviewPinned+"linux-64/repodata.json"); !same(got, map[string]string{dependency.FileName(): upstreamDigest}) {
		t.Fatal("review group did not expose the approved proxy archive", got)
	}
	if w := request(review, reader, "GET", reviewPinned+dependency.Path(), nil, 200); !bytes.Equal(w.Body.Bytes(), upstreamBytes) {
		t.Fatal("review group did not serve the approved exact proxy bytes")
	}

	// An earlier member that publishes the same package name takes ownership.
	request(hosted, token, "PUT", dependency.Path(), hostedBytes, 201)
	request(group, reader, "GET", pinned+"linux-64/repodata.json", nil, 409)
	request(group, reader, "GET", pinned+dependency.Path(), nil, 409)
	if _, err := s.guardResolved(ctx, identity, prior); !errors.Is(err, store.ErrCondaSnapshotChanged) {
		t.Fatal("post-hash admission did not fence the prior proxy owner", err)
	}
	shadowed, _ := platform(group)
	if got := records(group, shadowed+"linux-64/repodata.json"); !same(got, map[string]string{dependency.FileName(): hostedDigest}) {
		t.Fatal("earlier hosted member did not own the package name", got)
	}
	if w := request(group, reader, "GET", shadowed+dependency.Path(), nil, 200); !bytes.Equal(w.Body.Bytes(), hostedBytes) ||
		w.Header().Get("X-Cratectl-Repository") != hosted {
		t.Fatal("group served bytes from a member that no longer owns the package")
	}

	// An explicit owner keeps the proxy source and never falls back to hosted.
	explicit, _ := platform(override)
	if got := records(override, explicit+"linux-64/repodata.json"); !same(got, map[string]string{dependency.FileName(): upstreamDigest}) {
		t.Fatal("explicit proxy ownership failed", got)
	}
	if w := request(override, reader, "GET", explicit+dependency.Path(), nil, 200); !bytes.Equal(w.Body.Bytes(), upstreamBytes) ||
		w.Header().Get("X-Cratectl-Repository") != proxy {
		t.Fatal("explicit owner did not serve the exact proxy bytes")
	}
	if archiveCalls.Load() != 1 {
		t.Fatal("cached proxy archive was fetched again", archiveCalls.Load())
	}
	decide(proxy, pinnedProxyPath, upstreamDigest, "denied")
	request(override, reader, "GET", explicit+dependency.Path(), nil, 409)
	denied, _ := platform(override)
	if got := records(override, denied+"linux-64/repodata.json"); len(got) != 0 {
		t.Fatal("denied proxy archive remained visible or ownership fell back to hosted", got)
	}

	grant(proxy, false)
	request(group, reader, "GET", "snapshot.json?subdir=linux-64", nil, 403)
	request(group, reader, "GET", shadowed+"linux-64/repodata.json", nil, 403)
}
