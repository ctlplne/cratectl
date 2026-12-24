//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/helmchart"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/Masterminds/semver/v3"
	"github.com/jackc/pgx/v5"
)

// Stock helm pulls a public chart from the prometheus-community repository,
// whose index lives on GitHub Pages and whose archives are GitHub release
// assets that redirect to signed storage, through a cratectl proxy with the
// release path and that storage as download sources. The pulled chart is
// exactly GitHub's release asset at the index's digest; a proxy without the
// download sources lists none of the repository's charts, and a local denial
// stops a fresh pull until it is lifted.
func TestHelmHTTPProxyOfAPublicGitHubReleaseRepositoryWithStockHelm(t *testing.T) {
	if publicJourney(t) {
		return
	}
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Fatal("stock helm is required; integration never silently skips", err)
	}
	s, _, owner, admin := schemaServer(t)
	ctx := context.Background()
	// The public index is about 7 MB; the harness's store keeps at most 1 MiB.
	if s.Blobs, err = blob.New(t.TempDir(), 64<<20); err != nil {
		t.Fatal(err)
	}
	public := []string{"0.0.0.0/0", "::/0"}
	settings := func(sources ...upstream.Config) store.RepositorySettings {
		return store.RepositorySettings{Upstream: &upstream.Config{URL: "https://prometheus-community.github.io/helm-charts/", Networks: public},
			DownloadSources: sources, Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}
	}
	const repo = "prometheus-community"
	mavenRepositories(t, s, admin,
		store.Repository{Name: repo, Format: store.HelmFormat, Mode: "proxy", Access: "restricted", Settings: settings(
			upstream.Config{URL: "https://github.com/prometheus-community/helm-charts/releases/download/", Networks: public},
			upstream.Config{URL: "https://release-assets.githubusercontent.com/", Networks: public, AllowSignedQuery: true})},
		store.Repository{Name: "prometheus-unsourced", Format: store.HelmFormat, Mode: "proxy", Access: "restricted", Settings: settings()})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()

	private := t.TempDir()
	runHelm := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(helm, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(helm), "HOME=" + private, "HELM_CONFIG_HOME=" + filepath.Join(private, "config"),
			"HELM_CACHE_HOME=" + filepath.Join(private, "cache"), "HELM_DATA_HOME=" + filepath.Join(private, "data"), "NO_PROXY=*", "no_proxy=*"}
		cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.Stdin = private, &out, &out, strings.NewReader(owner)
		err := cmd.Run()
		return out.String(), err
	}
	if out, err := runHelm("repo", "add", "proxied", server.URL+"/helm/"+repo, "--username", "token", "--password-stdin"); err != nil {
		w := nugetHTTP(t, s, owner, http.MethodGet, "/helm/"+repo+"/index.yaml", nil, "")
		lease, _ := s.DB.Retrieval(ctx, admin, repo, store.HelmProxyCatalogPath)
		t.Fatal("helm repo add through the proxy", err, out, w.Code, w.Body.String(), lease.State, lease.LastStatus, lease.LastError)
	}
	// The chart's newest version and digest, as the public index lists them.
	raw := publicRead(t, "https://prometheus-community.github.io/helm-charts/index.yaml", "")
	entries, _, err := helmchart.ParseIndex(ctx, raw, 50000)
	if err != nil {
		t.Fatal("public index", err)
	}
	const chart = "prometheus-node-exporter"
	var version, digest, assetURL string
	for _, entry := range entries {
		candidate, err := semver.StrictNewVersion(entry.Chart.Version)
		if err != nil || candidate.Prerelease() != "" {
			continue
		}
		if entry.Chart.Name == chart && (version == "" || candidate.GreaterThan(semver.MustParse(version))) {
			version, digest, assetURL = entry.Chart.Version, entry.Digest, entry.URLs[0]
		}
	}
	if version == "" || !strings.HasPrefix(assetURL, "https://github.com/prometheus-community/helm-charts/releases/download/") {
		t.Fatal("the public index does not list the chart as a release asset", version, assetURL)
	}
	pulls := filepath.Join(private, "pulls")
	pull := func() ([]byte, string, error) {
		t.Helper()
		if err := os.RemoveAll(pulls); err != nil || os.MkdirAll(pulls, 0700) != nil {
			t.Fatal(err)
		}
		if out, err := runHelm("repo", "update", "proxied"); err != nil {
			return nil, out, err
		}
		out, err := runHelm("pull", "proxied/"+chart, "--version", version, "--destination", pulls)
		if err != nil {
			return nil, out, err
		}
		data, err := os.ReadFile(filepath.Join(pulls, chart+"-"+version+".tgz"))
		return data, out, err
	}
	pulled, out, err := pull()
	if err != nil {
		t.Fatal("stock helm pull through the proxy", err, out)
	}
	if asset := publicRead(t, assetURL, ""); !bytes.Equal(pulled, asset) || crypt.Digest(asset) != digest {
		t.Fatal("the pulled chart differs from GitHub's release asset at the index digest")
	}
	// Without the download sources, release-asset versions are not listed;
	// old versions published on GitHub Pages itself still are.
	var unsourced helmIndexFile
	if w := nugetHTTP(t, s, owner, http.MethodGet, "/helm/prometheus-unsourced/index.yaml", nil, ""); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &unsourced) != nil {
		t.Fatal("index of the proxy without download sources", w.Code)
	}
	for _, listed := range unsourced.Entries[chart] {
		if listed.Version == version {
			t.Fatal("a proxy without the download sources listed the release-asset version", version)
		}
	}

	// A local denial stops a fresh pull until it is lifted.
	pinned := helmchart.Coordinate{Name: chart, Version: version}.PinnedPath(digest)
	decide := func(decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, repo, pinned, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	if _, out, err := pull(); err == nil {
		t.Fatal("stock helm pulled a denied chart", out)
	}
	decide("allowed")
	if again, out, err := pull(); err != nil || !bytes.Equal(again, pulled) {
		t.Fatal("stock helm pull after the denial was lifted", err, out)
	}
}

// Stock helm pulls cert-manager from the public charts.jetstack.io repository,
// whose chart versions carry a leading v and whose archives have provenance
// files signed by the cert-manager maintainers, through a cratectl proxy and
// a group with the proxy as its member, and verifies each pull with
// helm pull --verify against the maintainers' published keyring, fetched here
// and pinned by its fingerprint. The proxy serves the public archive at the
// index's digest and the public provenance file unchanged.
func TestHelmHTTPProxyOfSignedPublicChartsWithStockHelm(t *testing.T) {
	if publicJourney(t) {
		return
	}
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Fatal("stock helm is required; integration never silently skips", err)
	}
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Fatal("stock gpg is required; integration never silently skips", err)
	}
	s, _, owner, admin := schemaServer(t)
	ctx := context.Background()
	if s.Blobs, err = blob.New(t.TempDir(), 64<<20); err != nil {
		t.Fatal(err)
	}
	public := []string{"0.0.0.0/0", "::/0"}
	const repo, group, chart, version = "jetstack", "jetstack-group", "cert-manager", "v1.19.6"
	mavenRepositories(t, s, admin,
		store.Repository{Name: repo, Format: store.HelmFormat, Mode: "proxy", Access: "restricted", Settings: store.RepositorySettings{
			Upstream: &upstream.Config{URL: "https://charts.jetstack.io/", Networks: public},
			Cache:    store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}},
		store.Repository{Name: group, Format: store.HelmFormat, Mode: "group", Access: "restricted", Settings: store.RepositorySettings{Members: []string{repo}}})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()

	// The maintainers' keyring, accepted only with the published fingerprint.
	private := t.TempDir()
	const fingerprint = "1020CF3C033D4F35BAE1C19E1226061C665DF13E"
	keyring := filepath.Join(private, "cert-manager.gpg")
	if err := os.WriteFile(keyring, publicRead(t, "https://cert-manager.io/public-keys/cert-manager-keyring-2021-09-20-"+fingerprint+".gpg", ""), 0600); err != nil {
		t.Fatal(err)
	}
	home, err := os.MkdirTemp("", "gpg")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(home)
	if err := os.Chmod(home, 0700); err != nil {
		t.Fatal(err)
	}
	show := exec.Command(gpg, "--batch", "--show-keys", "--with-colons", "--with-fingerprint", keyring)
	show.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(gpg), "GNUPGHOME=" + home, "HOME=" + home}
	listing, err := show.Output()
	if err != nil || !bytes.Contains(listing, []byte("fpr:::::::::"+fingerprint+":")) {
		t.Fatal("the published cert-manager keyring does not carry the pinned fingerprint", err, string(listing))
	}

	// The version and digest the public index advertises.
	entries, _, err := helmchart.ParseIndex(ctx, publicRead(t, "https://charts.jetstack.io/index.yaml", ""), 50000)
	if err != nil {
		t.Fatal("public index", err)
	}
	var digest, archiveURL string
	for _, entry := range entries {
		if entry.Chart.Name == chart && entry.Chart.Version == version {
			digest, archiveURL = entry.Digest, entry.URLs[0]
		}
	}
	if digest == "" {
		t.Fatal("the public index does not list", chart, version)
	}
	archiveURL = "https://charts.jetstack.io/" + strings.TrimPrefix(archiveURL, "https://charts.jetstack.io/")
	provenance := publicRead(t, archiveURL+".prov", "")

	runHelm := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(helm, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(helm), "HOME=" + private, "HELM_CONFIG_HOME=" + filepath.Join(private, "config"),
			"HELM_CACHE_HOME=" + filepath.Join(private, "cache"), "HELM_DATA_HOME=" + filepath.Join(private, "data"), "NO_PROXY=*", "no_proxy=*"}
		cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.Stdin = private, &out, &out, strings.NewReader(owner)
		err := cmd.Run()
		return out.String(), err
	}
	for _, alias := range []string{repo, group} {
		if out, err := runHelm("repo", "add", alias, server.URL+"/helm/"+alias, "--username", "token", "--password-stdin"); err != nil {
			w := nugetHTTP(t, s, owner, http.MethodGet, "/helm/"+alias+"/index.yaml", nil, "")
			lease, _ := s.DB.Retrieval(ctx, admin, repo, store.HelmProxyCatalogPath)
			t.Fatal("helm repo add", alias, err, out, w.Code, lease.State, lease.LastStatus, lease.LastError)
		}
		destination := filepath.Join(private, "pulls", alias)
		if err := os.MkdirAll(destination, 0700); err != nil {
			t.Fatal(err)
		}
		if out, err := runHelm("pull", alias+"/"+chart, "--version", version, "--verify", "--keyring", keyring, "--destination", destination); err != nil {
			pinned := helmchart.Coordinate{Name: chart, Version: version}.PinnedPath(digest)
			lease, _ := s.DB.Retrieval(ctx, admin, repo, pinned+helmchart.ProvenanceSuffix)
			t.Fatal("helm pull --verify of a signed public chart", alias, err, out, lease.State, lease.LastStatus, lease.LastError)
		}
		archive := mustRead(t, filepath.Join(destination, chart+"-"+version+".tgz"))
		if crypt.Digest(archive) != digest || !bytes.Equal(mustRead(t, filepath.Join(destination, chart+"-"+version+".tgz.prov")), provenance) {
			t.Fatal("the verified pull differs from the public archive or provenance file", alias)
		}
	}
}
