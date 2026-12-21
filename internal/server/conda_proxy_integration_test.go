//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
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

func TestCondaProxyPinsOriginalBytesAndFencesCatalogReplacement(t *testing.T) {
	s, database, owner, admin := schemaServer(t)
	blobRoot := t.TempDir()
	blobs, blobErr := blob.New(blobRoot, 1<<20)
	if blobErr != nil {
		t.Fatal(blobErr)
	}
	s.Blobs = blobs
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	const repo = "cratectl-conda-proxy"
	const reviewRepo = "cratectl-conda-proxy-review"
	const native = "linux-64/cratectl-conda-dependency-1.0.0-hfixture_0.tar.bz2"
	const route = "/conda/" + repo + "/"
	const reviewRoute = "/conda/" + reviewRepo + "/"
	const originBase = "/cratectl-conda-origin/"
	const tenantOriginBase = "/cratectl-conda-tenant-origin/"
	first, err := os.ReadFile("../conda/testdata/cratectl-conda-linux-dependency.tar.bz2")
	if err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile("../conda/testdata/cratectl-conda-linux-dependency-other.tar.bz2")
	if err != nil {
		t.Fatal(err)
	}
	noarchArchive, err := os.ReadFile("../conda/testdata/cratectl-conda-valid.tar.bz2")
	if err != nil {
		t.Fatal(err)
	}
	modernApp, err := os.ReadFile("../conda/testdata/cratectl-conda-modern-app.conda")
	if err != nil {
		t.Fatal(err)
	}
	modernData, err := os.ReadFile("../conda/testdata/cratectl-conda-modern-data.conda")
	if err != nil {
		t.Fatal(err)
	}
	osxApp, err := os.ReadFile("../conda/testdata/cratectl-conda-osx-arm64-modern-app.conda")
	if err != nil {
		t.Fatal(err)
	}
	// These inert fixtures contain index, file lists and text payloads only.
	// Pin both before the stock native client is allowed to link them.
	if crypt.Digest(osxApp) != "47ba65887ac77745143143d0f9be3f6929cbf649e61764652645251de1b55a2c" ||
		crypt.Digest(modernData) != "1e64472ef846bce252db25abe81726246adddcfdc90175e778722f33d76f3a40" {
		t.Fatal("native link fixtures changed without script-free review")
	}
	osxAppCoordinate, ok := conda.ParsePath("osx-arm64/cratectl-conda-app-1.4.0-fixture_3.conda")
	if !ok {
		t.Fatal("macOS ARM64 app fixture coordinate invalid")
	}
	osxAppMetadata, err := conda.Inspect(context.Background(), bytes.NewReader(osxApp), int64(len(osxApp)), osxAppCoordinate)
	if err != nil {
		t.Fatal(err)
	}
	modernAppCoordinate, ok := conda.ParsePath("linux-64/cratectl-conda-app-1.4.0-fixture_3.conda")
	if !ok {
		t.Fatal("modern app fixture coordinate invalid")
	}
	modernDataCoordinate, ok := conda.ParsePath("noarch/cratectl-conda-data-1.3.0-fixture_1.conda")
	if !ok {
		t.Fatal("modern data fixture coordinate invalid")
	}
	modernAppMetadata, err := conda.Inspect(context.Background(), bytes.NewReader(modernApp), int64(len(modernApp)), modernAppCoordinate)
	if err != nil {
		t.Fatal(err)
	}
	modernDataMetadata, err := conda.Inspect(context.Background(), bytes.NewReader(modernData), int64(len(modernData)), modernDataCoordinate)
	if err != nil {
		t.Fatal(err)
	}
	noarchCoordinate, ok := conda.ParsePath("noarch/cratectl-conda-archive-1.2.0-hfixture_1.tar.bz2")
	if !ok {
		t.Fatal("noarch fixture coordinate invalid")
	}
	noarchMetadata, err := conda.Inspect(context.Background(), bytes.NewReader(noarchArchive), int64(len(noarchArchive)), noarchCoordinate)
	if err != nil {
		t.Fatal(err)
	}
	coordinate, ok := conda.ParsePath(native)
	if !ok {
		t.Fatal("fixture coordinate invalid")
	}
	metadata, err := conda.Inspect(context.Background(), bytes.NewReader(first), int64(len(first)), coordinate)
	if err != nil {
		t.Fatal(err)
	}
	secondMetadata, err := conda.Inspect(context.Background(), bytes.NewReader(second), int64(len(second)), coordinate)
	if err != nil {
		t.Fatal(err)
	}
	indexFor := func(c conda.Coordinate, packageInfo conda.Package, archive []byte) []byte {
		t.Helper()
		md5 := crypt.CompatibilityHash("md5")
		_, _ = md5.Write(archive)
		record := struct {
			conda.Package `json:",inline"`
			Size          int64  `json:"size"`
			SHA256        string `json:"sha256"`
			MD5           string `json:"md5"`
		}{packageInfo, int64(len(archive)), crypt.Digest(archive), hex.EncodeToString(md5.Sum(nil))}
		legacy, modern := map[string]any{}, map[string]any{}
		if c.Modern {
			modern[c.FileName()] = record
		} else {
			legacy[c.FileName()] = record
		}
		body, err := json.Marshal(map[string]any{"info": map[string]string{"subdir": c.Subdir},
			"packages": legacy, "packages.conda": modern,
			"removed": []string{}, "repodata_version": 1}, json.Deterministic(true))
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	credential, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	tenantCredential, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	var revised, noarchRevised, modernEnabled, concurrentModern, offlineOrigin, conditionalRevalidation atomic.Bool
	var catalogCalls, archiveCalls, offlineCalls, conditionalRequests, notModifiedCalls atomic.Int64
	writeCatalog := func(w http.ResponseWriter, r *http.Request, body []byte) {
		tag := `"` + crypt.Digest(body) + `"`
		w.Header().Set("ETag", tag)
		if conditionalRevalidation.Load() && r.Header.Get("If-None-Match") != "" {
			conditionalRequests.Add(1)
		}
		if conditionalRevalidation.Load() && r.Header.Get("If-None-Match") == tag {
			notModifiedCalls.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = w.Write(body)
	}
	nativeRequests := make(chan string, 64)
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, route) || strings.HasPrefix(r.URL.Path, reviewRoute) {
			select {
			case nativeRequests <- r.URL.Path:
			default:
			}
			s.ServeHTTP(w, r)
			return
		}
		if offlineOrigin.Load() {
			offlineCalls.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		expectedCredential := credential
		if strings.HasPrefix(r.URL.Path, tenantOriginBase) {
			expectedCredential = tenantCredential
		}
		if r.Header.Get("Authorization") != "Bearer "+expectedCredential {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		archive := first
		if revised.Load() {
			archive = second
		}
		w.Header().Set("Cache-Control", "max-age=180")
		switch r.URL.Path {
		case originBase + "noarch/repodata.json":
			if modernEnabled.Load() {
				writeCatalog(w, r, indexFor(modernDataCoordinate, modernDataMetadata, modernData))
			} else if noarchRevised.Load() {
				writeCatalog(w, r, []byte(`{"info":{"subdir":"noarch"},"packages":{},"packages.conda":{},"removed":[],"repodata_version":1}`))
			} else {
				writeCatalog(w, r, indexFor(noarchCoordinate, noarchMetadata, noarchArchive))
			}
		case originBase + "linux-64/repodata.json":
			catalogCalls.Add(1)
			if modernEnabled.Load() {
				writeCatalog(w, r, indexFor(modernAppCoordinate, modernAppMetadata, modernApp))
			} else {
				writeCatalog(w, r, indexFor(coordinate, metadata, archive))
			}
		case originBase + "osx-arm64/repodata.json":
			_, _ = w.Write(indexFor(osxAppCoordinate, osxAppMetadata, osxApp))
		case originBase + native:
			archiveCalls.Add(1)
			_, _ = w.Write(archive)
		case originBase + noarchCoordinate.Path():
			_, _ = w.Write(noarchArchive)
		case originBase + modernAppCoordinate.Path():
			archiveCalls.Add(1)
			if concurrentModern.Load() {
				time.Sleep(80 * time.Millisecond)
			}
			_, _ = w.Write(modernApp)
		case originBase + modernDataCoordinate.Path():
			_, _ = w.Write(modernData)
		case originBase + osxAppCoordinate.Path():
			_, _ = w.Write(osxApp)
		case tenantOriginBase + "linux-64/repodata.json":
			_, _ = w.Write(indexFor(coordinate, secondMetadata, second))
		case tenantOriginBase + "noarch/repodata.json":
			_, _ = w.Write(indexFor(noarchCoordinate, noarchMetadata, noarchArchive))
		case tenantOriginBase + native:
			_, _ = w.Write(second)
		case tenantOriginBase + noarchCoordinate.Path():
			_, _ = w.Write(noarchArchive)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}}
	origin.Start()
	defer origin.Close()
	s.PublicURL = origin.URL
	config := upstream.Config{URL: origin.URL + originBase, Networks: s.PrivateUpstreamNetworks, CredentialRef: "cratectl-conda-origin"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: "conda", Mode: "proxy", Access: "restricted",
		Settings: store.RepositorySettings{Upstream: &config, Cache: store.CacheSettings{FreshSeconds: 180, StaleSeconds: 120, NegativeSeconds: 20}}})
	get := func(path string, want int, headers ...string) *httptest.ResponseRecorder {
		t.Helper()
		w := nugetHTTP(t, s, owner, http.MethodGet, route+path, nil, "", headers...)
		if w.Code != want {
			if state, err := s.DB.Retrieval(context.Background(), admin, repo, store.CondaProxyCatalogPath("linux-64")); err == nil {
				t.Logf("catalog retrieval state=%s failure=%s status=%d", state.State, state.LastError, state.LastStatus)
			}
			t.Fatalf("Conda proxy %s: got %d, want %d: %.300s", path, w.Code, want, w.Body.String())
		}
		return w
	}
	readIndex := func(headers ...string) (string, string) {
		t.Helper()
		var data struct {
			Info struct {
				Subdir  string `json:"subdir"`
				BaseURL string `json:"base_url"`
			} `json:"info"`
			Packages map[string]struct {
				SHA256 string `json:"sha256"`
			} `json:"packages"`
			Version int `json:"repodata_version"`
		}
		w := get("linux-64/repodata.json", 200, headers...)
		if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil || data.Version != 2 || data.Info.Subdir != "linux-64" ||
			len(data.Packages) != 1 || !strings.HasPrefix(data.Info.BaseURL, s.PublicURL+route+"snapshots/") {
			t.Fatalf("invalid proxy index: %v, %.300s", err, w.Body.String())
		}
		return strings.TrimPrefix(data.Info.BaseURL, s.PublicURL+route) + coordinate.FileName(), data.Packages[coordinate.FileName()].SHA256
	}
	oldPath, advertised := readIndex()
	if advertised != crypt.Digest(first) {
		t.Fatal("catalog changed the original archive identity")
	}
	if w := get(oldPath, 200); !bytes.Equal(w.Body.Bytes(), first) || w.Header().Get("X-Checksum-Sha256") != advertised {
		t.Fatal("proxy did not serve the exact checksum-bound original archive")
	}
	if catalogCalls.Load() != 1 || archiveCalls.Load() != 1 {
		t.Fatal("unexpected origin requests on first indexed download")
	}
	if client := os.Getenv("CRATECTL_CONDA_MICROMAMBA"); client != "" {
		var snapshot struct {
			Channel string `json:"channel"`
		}
		if err := json.Unmarshal(get("snapshot.json?subdir=linux-64", 200).Body.Bytes(), &snapshot); err != nil ||
			!strings.HasPrefix(snapshot.Channel, origin.URL+route+"snapshots/channel/") {
			t.Fatal("Conda proxy did not return a pinned native channel", err)
		}
		snapshotPath := strings.TrimPrefix(snapshot.Channel, origin.URL+route)
		if w := get(snapshotPath+"linux-64/repodata.json", 200); !strings.Contains(w.Body.String(), coordinate.FileName()) {
			t.Fatal("pinned native channel omitted the original archive")
		}
		stockCondaProxySearch(t, client, owner, snapshot.Channel, coordinate, advertised,
			noarchCoordinate, map[string]string{coordinate.FileName(): advertised,
				noarchCoordinate.FileName(): crypt.Digest(noarchArchive)}, nativeRequests)
		noarchRevised.Store(true)
		get("noarch/repodata.json", 200, "Cache-Control", "no-cache")
		get(snapshotPath+"linux-64/repodata.json", 409)
		get(snapshotPath+native, 409)
	}
	if err := s.DB.Tx(context.Background(), admin, true, func(tx pgx.Tx) error {
		_, err := store.Decide(context.Background(), tx, admin, repo, oldPath, advertised, "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	get(oldPath, 403)
	if w := get("linux-64/repodata.json", 200); strings.Contains(w.Body.String(), coordinate.FileName()) {
		t.Fatal("current denial did not remove the archive from metadata")
	}
	revised.Store(true)
	newPath, secondDigest := readIndex("Cache-Control", "no-cache")
	if newPath == oldPath || secondDigest != crypt.Digest(second) {
		t.Fatal("catalog replacement did not pin the new archive identity")
	}
	get(oldPath, 503)
	if w := get(newPath, 200); !bytes.Equal(w.Body.Bytes(), second) {
		t.Fatal("replacement catalog did not serve exact new archive bytes")
	}
	modernEnabled.Store(true)
	get("linux-64/repodata.json", 200, "Cache-Control", "no-cache")
	get("noarch/repodata.json", 200, "Cache-Control", "no-cache")
	var modernIndex struct {
		Info struct {
			BaseURL string `json:"base_url"`
		} `json:"info"`
		Modern map[string]struct {
			SHA256 string `json:"sha256"`
		} `json:"packages.conda"`
	}
	if err := json.Unmarshal(get("linux-64/repodata.json", 200).Body.Bytes(), &modernIndex); err != nil ||
		modernIndex.Modern[modernAppCoordinate.FileName()].SHA256 != crypt.Digest(modernApp) {
		t.Fatal("modern proxy index omitted the exact original app", err)
	}
	modernPinned := strings.TrimPrefix(modernIndex.Info.BaseURL, s.PublicURL+route) + modernAppCoordinate.FileName()
	beforeModern := archiveCalls.Load()
	concurrentModern.Store(true)
	const readers = 8
	start := make(chan struct{})
	responses := make(chan *httptest.ResponseRecorder, readers)
	var waiting sync.WaitGroup
	for range readers {
		waiting.Add(1)
		go func() {
			defer waiting.Done()
			<-start
			r := httptest.NewRequest(http.MethodGet, route+modernPinned, nil)
			r.Header.Set("Authorization", "Bearer "+owner)
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			responses <- w
		}()
	}
	close(start)
	waiting.Wait()
	close(responses)
	for w := range responses {
		if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), modernApp) {
			t.Fatalf("concurrent proxy reader got %d or changed original bytes: %.200s", w.Code, w.Body.String())
		}
	}
	concurrentModern.Store(false)
	if archiveCalls.Load() != beforeModern+1 {
		t.Fatalf("concurrent readers fetched the modern archive %d times", archiveCalls.Load()-beforeModern)
	}
	if w := get(modernPinned, 200); !bytes.Equal(w.Body.Bytes(), modernApp) ||
		w.Header().Get("Content-Type") != conda.ModernMedia {
		t.Fatal("modern proxy did not serve the exact archive and media type")
	}
	get(newPath, 503)
	if client := os.Getenv("CRATECTL_CONDA_MICROMAMBA"); client != "" {
		var snapshot struct {
			Channel string `json:"channel"`
		}
		if err := json.Unmarshal(get("snapshot.json?subdir=linux-64", 200).Body.Bytes(), &snapshot); err != nil {
			t.Fatal(err)
		}
		stockCondaProxySearch(t, client, owner, snapshot.Channel, modernAppCoordinate, crypt.Digest(modernApp),
			modernAppCoordinate, map[string]string{modernAppCoordinate.FileName(): crypt.Digest(modernApp),
				modernDataCoordinate.FileName(): crypt.Digest(modernData)}, nativeRequests)
		if err := json.Unmarshal(get("snapshot.json?subdir=osx-arm64", 200).Body.Bytes(), &snapshot); err != nil {
			t.Fatal(err)
		}
		root := stockCondaProxySearch(t, client, owner, snapshot.Channel, osxAppCoordinate, crypt.Digest(osxApp),
			osxAppCoordinate, map[string]string{osxAppCoordinate.FileName(): crypt.Digest(osxApp),
				modernDataCoordinate.FileName(): crypt.Digest(modernData)}, nativeRequests)
		if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
			stockCondaProxyLink(t, client, owner, root, snapshot.Channel, osxAppCoordinate)
		}
	}
	mavenRepositories(t, s, admin, store.Repository{Name: reviewRepo, Format: "conda", Mode: "proxy", Access: "restricted",
		RequireReview: true, Settings: store.RepositorySettings{Upstream: &config,
			Cache: store.CacheSettings{FreshSeconds: 180, NegativeSeconds: 20}}})
	getReview := func(path string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := nugetHTTP(t, s, owner, http.MethodGet, reviewRoute+path, nil, "")
		if w.Code != want {
			t.Fatalf("reviewed Conda proxy %s: got %d, want %d: %.300s", path, w.Code, want, w.Body.String())
		}
		return w
	}
	for _, scope := range []struct{ subdir, file string }{{"linux-64", modernAppCoordinate.FileName()},
		{"noarch", modernDataCoordinate.FileName()}} {
		if strings.Contains(getReview(scope.subdir+"/repodata.json", 200).Body.String(), scope.file) {
			t.Fatal("review-required proxy advertised an unreviewed archive", scope.file)
		}
	}
	var reviewed struct {
		Channel      string `json:"channel"`
		NativeSHA256 string `json:"native_sha256"`
		NoarchSHA256 string `json:"noarch_sha256"`
	}
	if err := json.Unmarshal(getReview("snapshot.json?subdir=linux-64", 200).Body.Bytes(), &reviewed); err != nil ||
		!strings.HasPrefix(reviewed.Channel, origin.URL+reviewRoute+"snapshots/channel/") {
		t.Fatal("reviewed proxy did not provide a pinned channel", err)
	}
	nativeReviewPath := "snapshots/" + reviewed.NativeSHA256 + "/" + modernAppCoordinate.Path()
	noarchReviewPath := "snapshots/" + reviewed.NoarchSHA256 + "/" + modernDataCoordinate.Path()
	getReview(nativeReviewPath, 403)
	getReview(noarchReviewPath, 403)
	for _, item := range []struct{ path, digest string }{{nativeReviewPath, crypt.Digest(modernApp)},
		{noarchReviewPath, crypt.Digest(modernData)}} {
		if err := s.DB.Tx(context.Background(), admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(context.Background(), tx, admin, reviewRepo, item.path, item.digest, "allowed")
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, scope := range []struct{ subdir, file string }{{"linux-64", modernAppCoordinate.FileName()},
		{"noarch", modernDataCoordinate.FileName()}} {
		if !strings.Contains(getReview(scope.subdir+"/repodata.json", 200).Body.String(), scope.file) {
			t.Fatal("reviewed archive remained hidden after approval", scope.file)
		}
	}
	if !bytes.Equal(getReview(nativeReviewPath, 200).Body.Bytes(), modernApp) ||
		!bytes.Equal(getReview(noarchReviewPath, 200).Body.Bytes(), modernData) {
		t.Fatal("approved proxy archives did not retain the original bytes")
	}
	if client := os.Getenv("CRATECTL_CONDA_MICROMAMBA"); client != "" {
		stockCondaProxySearch(t, client, owner, reviewed.Channel, modernAppCoordinate, crypt.Digest(modernApp),
			modernAppCoordinate, map[string]string{modernAppCoordinate.FileName(): crypt.Digest(modernApp),
				modernDataCoordinate.FileName(): crypt.Digest(modernData)}, nativeRequests)
	}
	if err := s.DB.Tx(context.Background(), admin, true, func(tx pgx.Tx) error {
		_, err := store.Decide(context.Background(), tx, admin, reviewRepo, nativeReviewPath, crypt.Digest(modernApp), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	getReview(nativeReviewPath, 403)
	if strings.Contains(getReview("linux-64/repodata.json", 200).Body.String(), modernAppCoordinate.FileName()) {
		t.Fatal("reviewed proxy still advertised an archive after current denial")
	}
	tenantToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), database.OwnerDSN, "cratectl-conda-tenant-two", "operator", "admin",
		tenantToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	tenantIdentity, err := s.DB.Authenticate(context.Background(), tenantToken)
	if err != nil {
		t.Fatal(err)
	}
	tenantConfig := upstream.Config{URL: origin.URL + tenantOriginBase, Networks: s.PrivateUpstreamNetworks,
		CredentialRef: "cratectl-conda-tenant-origin"}
	s.UpstreamCredentials[tenantIdentity.Tenant+"/"+tenantConfig.CredentialRef] = UpstreamCredential{
		Value: tenantCredential, AllowedURL: tenantConfig.URL}
	mavenRepositories(t, s, tenantIdentity, store.Repository{Name: repo, Format: "conda", Mode: "proxy", Access: "restricted",
		Settings: store.RepositorySettings{Upstream: &tenantConfig, Cache: store.CacheSettings{FreshSeconds: 180, NegativeSeconds: 20}}})
	getTenant := func(path string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := nugetHTTP(t, s, tenantToken, http.MethodGet, route+path, nil, "")
		if w.Code != want {
			t.Fatalf("second tenant Conda proxy %s: got %d, want %d: %.300s", path, w.Code, want, w.Body.String())
		}
		return w
	}
	var tenantIndex struct {
		Info struct {
			BaseURL string `json:"base_url"`
		} `json:"info"`
		Packages map[string]struct {
			SHA256 string `json:"sha256"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(getTenant("linux-64/repodata.json", 200).Body.Bytes(), &tenantIndex); err != nil ||
		tenantIndex.Packages[coordinate.FileName()].SHA256 != crypt.Digest(second) {
		t.Fatal("second tenant received another tenant's catalog", err)
	}
	tenantPinned := strings.TrimPrefix(tenantIndex.Info.BaseURL, origin.URL+route) + coordinate.FileName()
	if !bytes.Equal(getTenant(tenantPinned, 200).Body.Bytes(), second) {
		t.Fatal("second tenant received another tenant's archive bytes")
	}
	if w := nugetHTTP(t, s, tenantToken, http.MethodGet, route+modernPinned, nil, ""); w.Code == 200 ||
		bytes.Equal(w.Body.Bytes(), modernApp) {
		t.Fatal("second tenant read the first tenant's pinned archive")
	}
	if !bytes.Equal(get(modernPinned, 200).Body.Bytes(), modernApp) {
		t.Fatal("second tenant's catalog changed the first tenant's archive")
	}
	if client := os.Getenv("CRATECTL_CONDA_MICROMAMBA"); client != "" {
		var tenantSnapshot struct {
			Channel string `json:"channel"`
		}
		if err := json.Unmarshal(getTenant("snapshot.json?subdir=linux-64", 200).Body.Bytes(), &tenantSnapshot); err != nil {
			t.Fatal(err)
		}
		stockCondaProxySearch(t, client, tenantToken, tenantSnapshot.Channel, coordinate, crypt.Digest(second),
			noarchCoordinate, map[string]string{coordinate.FileName(): crypt.Digest(second),
				noarchCoordinate.FileName(): crypt.Digest(noarchArchive)}, nativeRequests)
	}
	// The offline replay reads the modern noarch archive from the cache. Stock
	// micromamba fills it when configured; fill it directly so the replay
	// proves the same cache without a stock client.
	var onlineSnapshot struct {
		NoarchSHA256 string `json:"noarch_sha256"`
	}
	if err := json.Unmarshal(get("snapshot.json?subdir=linux-64", 200).Body.Bytes(), &onlineSnapshot); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(get("snapshots/"+onlineSnapshot.NoarchSHA256+"/"+modernDataCoordinate.Path(), 200).Body.Bytes(), modernData) {
		t.Fatal("online proxy changed the modern noarch archive")
	}
	offlineOrigin.Store(true)
	db, blobs := s.DB, s.Blobs
	s = New(db, blobs, origin.URL)
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	var offlineSnapshot struct {
		Channel      string `json:"channel"`
		NoarchSHA256 string `json:"noarch_sha256"`
	}
	if err := json.Unmarshal(get("snapshot.json?subdir=linux-64", 200).Body.Bytes(), &offlineSnapshot); err != nil ||
		!strings.HasPrefix(offlineSnapshot.Channel, origin.URL+route+"snapshots/channel/") {
		t.Fatal("restarted proxy lost its cached pinned channel", err)
	}
	if !bytes.Equal(get(modernPinned, 200).Body.Bytes(), modernApp) ||
		!bytes.Equal(get("snapshots/"+offlineSnapshot.NoarchSHA256+"/"+modernDataCoordinate.Path(), 200).Body.Bytes(), modernData) {
		t.Fatal("restarted proxy lost cached original archives")
	}
	if client := os.Getenv("CRATECTL_CONDA_MICROMAMBA"); client != "" {
		stockCondaProxySearch(t, client, owner, offlineSnapshot.Channel, modernAppCoordinate, crypt.Digest(modernApp),
			modernAppCoordinate, map[string]string{modernAppCoordinate.FileName(): crypt.Digest(modernApp),
				modernDataCoordinate.FileName(): crypt.Digest(modernData)}, nativeRequests)
	}
	readerToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	const readerActor = "cratectl-conda-reader"
	if err := store.Provision(context.Background(), database.OwnerDSN, admin.Tenant, readerActor, "reader",
		readerToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	readAsReader := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		return nugetHTTP(t, s, readerToken, http.MethodGet, route+path, nil, "")
	}
	if w := readAsReader(modernPinned); w.Code == 200 || bytes.Equal(w.Body.Bytes(), modernApp) {
		t.Fatal("ungranted reader obtained a cached proxy archive")
	}
	if err := s.DB.Tx(context.Background(), admin, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO cratectl.repository_grants(tenant,repository,actor,can_read,can_write)
VALUES($1,$2,$3,true,false)`, admin.Tenant, repo, readerActor)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if w := readAsReader("snapshot.json?subdir=linux-64"); w.Code != 200 {
		t.Fatal("granted reader could not resolve the pinned channel", w.Code)
	}
	if w := readAsReader(modernPinned); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), modernApp) {
		t.Fatal("granted reader could not read the exact cached archive", w.Code)
	}
	if client := os.Getenv("CRATECTL_CONDA_MICROMAMBA"); client != "" {
		stockCondaProxySearch(t, client, readerToken, offlineSnapshot.Channel, modernAppCoordinate, crypt.Digest(modernApp),
			modernAppCoordinate, map[string]string{modernAppCoordinate.FileName(): crypt.Digest(modernApp),
				modernDataCoordinate.FileName(): crypt.Digest(modernData)}, nativeRequests)
	}
	if err := s.DB.Tx(context.Background(), admin, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE cratectl.repository_grants SET can_read=false
WHERE tenant=$1 AND repository=$2 AND actor=$3`, admin.Tenant, repo, readerActor)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"snapshot.json?subdir=linux-64", modernPinned} {
		if w := readAsReader(path); w.Code == 200 || bytes.Equal(w.Body.Bytes(), modernApp) {
			t.Fatal("revoked reader retained access to the cached proxy", path)
		}
	}
	if !bytes.Equal(get(modernPinned, 200).Body.Bytes(), modernApp) {
		t.Fatal("revoking one reader changed the administrator's cached archive")
	}
	if offlineCalls.Load() != 0 {
		t.Fatal("restarted proxy contacted the unavailable upstream for a fresh cached graph", offlineCalls.Load())
	}
	// Even a configured stale interval must not authorize a Conda solver graph
	// after its catalog freshness expires. The upstream may have changed package
	// ownership, and the old cached bytes cannot prove the current selection.
	if err := s.DB.Tx(context.Background(), admin, true, func(tx pgx.Tx) error {
		paths := []string{store.CondaProxyCatalogPath("linux-64"), store.CondaProxyCatalogPath("noarch")}
		tag, err := tx.Exec(context.Background(), `UPDATE cratectl.retrievals
SET fresh_until=clock_timestamp()-interval '1 second', stale_until=clock_timestamp()+interval '60 seconds'
WHERE repository=$1 AND path=ANY($2::text[]) AND state='ready'`, repo, paths)
		if err == nil && tag.RowsAffected() != int64(len(paths)) {
			return errors.New("expected both proxy catalogs to have a ready cached generation")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if w := get("snapshot.json?subdir=linux-64", 502); !strings.Contains(w.Body.String(), `"code":"upstream_unavailable"`) {
		t.Fatal("expired Conda snapshot did not explain the unavailable upstream", w.Body.String())
	}
	for _, path := range []string{modernPinned, "snapshots/" + offlineSnapshot.NoarchSHA256 + "/" + modernDataCoordinate.Path()} {
		w := get(path, 502)
		if !strings.Contains(w.Body.String(), `"code":"upstream_unavailable"`) ||
			bytes.Equal(w.Body.Bytes(), modernApp) || bytes.Equal(w.Body.Bytes(), modernData) {
			t.Fatal("expired Conda proxy catalog served cached archive bytes", path)
		}
	}
	for _, subdir := range []string{"linux-64", "noarch"} {
		state, err := s.DB.Retrieval(context.Background(), admin, repo, store.CondaProxyCatalogPath(subdir))
		if err != nil || state.State != "failed" || !state.StalePermitted() {
			t.Fatal("outage did not retain the explicitly configured stale window", subdir, state.State, err)
		}
	}
	if offlineCalls.Load() < 2 {
		t.Fatal("expired Conda catalogs did not attempt upstream revalidation", offlineCalls.Load())
	}
	offlineOrigin.Store(false)
	conditionalRevalidation.Store(true)
	var recovered struct {
		Channel string `json:"channel"`
	}
	if err := json.Unmarshal(get("snapshot.json?subdir=linux-64", 200, "Cache-Control", "no-cache").Body.Bytes(), &recovered); err != nil ||
		recovered.Channel != offlineSnapshot.Channel || notModifiedCalls.Load() != 2 {
		t.Fatal("unchanged upstream catalogs did not restore the original pinned channel through conditional revalidation", err,
			"conditional requests", conditionalRequests.Load(), "not modified", notModifiedCalls.Load(),
			"same channel", recovered.Channel == offlineSnapshot.Channel)
	}
	for _, subdir := range []string{"linux-64", "noarch"} {
		state, err := s.DB.Retrieval(context.Background(), admin, repo, store.CondaProxyCatalogPath(subdir))
		if err != nil || state.State != "ready" || state.LastStatus != http.StatusNotModified || !state.Fresh() {
			t.Fatal("conditional revalidation did not restore fresh catalog authority", subdir, state.State, state.LastStatus, err)
		}
	}
	proxy, err := s.DB.Repository(context.Background(), admin, repo)
	if err != nil {
		t.Fatal(err)
	}
	nativeDigest, _, valid := store.ParseCondaProxyPinnedPath(modernPinned)
	if !valid {
		t.Fatal("cached modern archive lost its catalog binding")
	}
	channel := store.CondaProxyChannel{Platform: "linux-64", NativeDigest: nativeDigest,
		NoarchDigest: offlineSnapshot.NoarchSHA256, SourceRevision: proxy.SourceRevision}
	plan := store.CondaProxyAdmission{CatalogDigest: nativeDigest}
	if archive, err := s.DB.CondaProxyArtifact(context.Background(), admin, proxy, modernPinned, plan, nil, &channel); err != nil ||
		archive.Digest != crypt.Digest(modernApp) {
		t.Fatal("atomic channel and archive admission rejected unchanged cached bytes", err)
	}
	channel.NoarchDigest = strings.Repeat("0", 64)
	if _, err := s.DB.CondaProxyArtifact(context.Background(), admin, proxy, modernPinned, plan, nil, &channel); !errors.Is(err, store.ErrCondaSnapshotChanged) {
		t.Fatal("archive admission ignored a changed noarch catalog", err)
	}
	if !bytes.Equal(get(modernPinned, 200).Body.Bytes(), modernApp) ||
		!bytes.Equal(get("snapshots/"+offlineSnapshot.NoarchSHA256+"/"+modernDataCoordinate.Path(), 200).Body.Bytes(), modernData) {
		t.Fatal("conditional revalidation changed cached original archive bytes")
	}
	if client := os.Getenv("CRATECTL_CONDA_MICROMAMBA"); client != "" {
		stockCondaProxySearch(t, client, owner, recovered.Channel, modernAppCoordinate, crypt.Digest(modernApp),
			modernAppCoordinate, map[string]string{modernAppCoordinate.FileName(): crypt.Digest(modernApp),
				modernDataCoordinate.FileName(): crypt.Digest(modernData)}, nativeRequests)
	}
	// A changed source must produce a different channel after the outage. The
	// recovered old channel cannot silently switch to the replacement graph.
	modernEnabled.Store(false)
	noarchRevised.Store(false)
	var changed struct {
		Channel string `json:"channel"`
	}
	if err := json.Unmarshal(get("snapshot.json?subdir=linux-64", 200, "Cache-Control", "no-cache").Body.Bytes(), &changed); err != nil ||
		changed.Channel == recovered.Channel || !strings.HasPrefix(changed.Channel, origin.URL+route+"snapshots/channel/") {
		t.Fatal("changed upstream catalogs did not advance the pinned channel", err)
	}
	oldChannelPath := strings.TrimPrefix(recovered.Channel, origin.URL+route)
	get(oldChannelPath+"linux-64/repodata.json", 409)
	get(oldChannelPath+"noarch/repodata.json", 409)
	get(oldChannelPath+modernAppCoordinate.Path(), 409)
	get(oldChannelPath+modernDataCoordinate.Path(), 409)
	get(modernPinned, 503)
	for _, subdir := range []string{"linux-64", "noarch"} {
		state, err := s.DB.Retrieval(context.Background(), admin, repo, store.CondaProxyCatalogPath(subdir))
		if err != nil || state.State != "ready" || state.LastStatus != http.StatusOK || !state.Fresh() {
			t.Fatal("changed upstream catalog did not retain fresh replacement authority", subdir, state.State, state.LastStatus, err)
		}
	}
	if client := os.Getenv("CRATECTL_CONDA_MICROMAMBA"); client != "" {
		stockCondaProxySearch(t, client, owner, changed.Channel, coordinate, crypt.Digest(second),
			noarchCoordinate, map[string]string{coordinate.FileName(): crypt.Digest(second),
				noarchCoordinate.FileName(): crypt.Digest(noarchArchive)}, nativeRequests)
	}
	if daemon := os.Getenv("CRATECTL_CONDA_DAEMON"); daemon != "" {
		client := os.Getenv("CRATECTL_CONDA_MICROMAMBA")
		if client == "" {
			t.Fatal("full-process Conda replay requires the pinned stock client")
		}
		// The origin owns the same project loopback port used by cratectld. Shut
		// it down before the daemon binds, leaving only durable PostgreSQL and
		// blob state available to each new process.
		origin.Close()
		stockCondaProxyProcessRestart(t, daemon, client, database.RuntimeDSN, blobRoot, admin.Tenant, config.URL,
			credential, owner, changed.Channel, coordinate, second, noarchCoordinate, noarchArchive, nativeRequests)
	}
}

// The optional stock-client branch is run by a dedicated native qualification
// command with an explicitly pinned micromamba binary. A default integration
// pass makes no stock-client claim.
func checkMicromamba(t *testing.T, client string) {
	t.Helper()
	pins := map[string]string{
		"darwin/arm64": "ec2a072f028e1a7cf20f3e2e74d5a8127cf5a5f27636375b5359811565f4e5be",
		"linux/amd64":  "366cd9cd8be14df1ab8ed50352a82111082a36686b2d389fdb79a92c3fafb3e3",
		"linux/arm64":  "9f93b974adcb4d166996af969b6cd371287d1a3e52733704727884d9b74cb7a7",
	}
	binary, err := os.ReadFile(client)
	if err != nil || crypt.Digest(binary) != pins[runtime.GOOS+"/"+runtime.GOARCH] {
		t.Fatal("stock micromamba binary does not match the native release pin", err)
	}
}

func loginMicromamba(t *testing.T, ctx context.Context, client, token, channel string) (string, []string) {
	t.Helper()
	root := t.TempDir()
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + root, "MAMBA_ROOT_PREFIX=" + root + "/root",
		"XDG_CONFIG_HOME=" + root + "/config", "XDG_CACHE_HOME=" + root + "/cache", "LC_ALL=C"}
	version := exec.CommandContext(ctx, client, "--no-rc", "--version")
	version.Env, version.Dir = env, root
	if value, err := version.Output(); err != nil || strings.TrimSpace(string(value)) != "2.9.0" {
		t.Fatal("stock micromamba version does not match the native release pin", err)
	}
	login := exec.CommandContext(ctx, client, "--no-rc", "auth", "login", strings.TrimSuffix(channel, "/"),
		"--username", "token", "--password-stdin")
	login.Env, login.Dir, login.Stdin = env, root, strings.NewReader(token+"\n")
	if err := login.Run(); err != nil {
		t.Fatalf("stock micromamba authentication failed: %v", err)
	}
	return root, env
}

func checkCondaDownloads(t *testing.T, root string, expected map[string]string) {
	t.Helper()
	seen := map[string]bool{}
	if err := filepath.WalkDir(root+"/root/pkgs", func(path string, item os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if item.IsDir() || expected[filepath.Base(path)] == "" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if crypt.Digest(data) != expected[filepath.Base(path)] {
			return errors.New("stock micromamba cached different archive bytes")
		}
		seen[filepath.Base(path)] = true
		return nil
	}); err != nil || len(seen) != len(expected) {
		t.Fatalf("stock micromamba did not cache the exact dependency graph: %v, %d", err, len(seen))
	}
}

func stockCondaProxySearch(t *testing.T, client, token, channel string, coordinate conda.Coordinate, expectedSHA string,
	app conda.Coordinate, expected map[string]string, requests <-chan string) string {
	t.Helper()
	checkMicromamba(t, client)
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	root, env := loginMicromamba(t, ctx, client, token, channel)
	search := exec.CommandContext(ctx, client, "--no-rc", "search", "--override-channels", "--channel",
		strings.TrimSuffix(channel, "/"), "--platform", coordinate.Subdir, "--repodata-ttl", "0", "--json", coordinate.Name)
	search.Env, search.Dir = env, root
	output, err := search.Output()
	if err != nil {
		t.Fatalf("stock micromamba proxy search failed: %v", err)
	}
	if len(output) > 1<<20 {
		t.Fatal("stock micromamba search output exceeded its fixture budget")
	}
	var found struct {
		Result struct {
			Status string `json:"status"`
			Pkgs   []struct {
				Name   string `json:"name"`
				Subdir string `json:"subdir"`
				SHA256 string `json:"sha256"`
				File   string `json:"fn"`
			} `json:"pkgs"`
		} `json:"result"`
	}
	if err := json.Unmarshal(output, &found); err != nil || found.Result.Status != "OK" || len(found.Result.Pkgs) != 1 ||
		found.Result.Pkgs[0].Name != coordinate.Name || found.Result.Pkgs[0].Subdir != coordinate.Subdir ||
		found.Result.Pkgs[0].File != coordinate.FileName() || found.Result.Pkgs[0].SHA256 != expectedSHA {
		paths := make([]string, 0, len(requests))
		for len(requests) > 0 {
			paths = append(paths, <-requests)
		}
		t.Fatalf("stock micromamba search did not bind the advertised proxy archive: decode=%v status=%s count=%d rows=%+v requests=%v",
			err, found.Result.Status, len(found.Result.Pkgs), found.Result.Pkgs, paths)
	}
	download := exec.CommandContext(ctx, client, "--no-rc", "create", "--prefix", root+"/environment",
		"--download-only", "--override-channels", "--channel", strings.TrimSuffix(channel, "/"),
		"--platform", coordinate.Subdir, "--repodata-ttl", "0", "--json", "--yes", app.Name+"="+app.Version)
	download.Env, download.Dir = env, root
	diagnostic, err := download.CombinedOutput()
	if err != nil {
		message := strings.ReplaceAll(string(diagnostic), token, "[redacted]")
		if len(message) > 1000 {
			message = message[len(message)-1000:]
		}
		t.Fatalf("stock micromamba proxy download failed: %v, %s", err, message)
	}
	checkCondaDownloads(t, root, expected)
	return root
}

func stockCondaProxyLink(t *testing.T, client, token, root, channel string, app conda.Coordinate) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + root, "MAMBA_ROOT_PREFIX=" + root + "/root",
		"XDG_CONFIG_HOME=" + root + "/config", "XDG_CACHE_HOME=" + root + "/cache", "LC_ALL=C"}
	linked := exec.CommandContext(ctx, client, "--no-rc", "create", "--prefix", root+"/linked",
		"--override-channels", "--channel", strings.TrimSuffix(channel, "/"), "--platform", app.Subdir,
		"--repodata-ttl", "0", "--json", "--yes", app.Name+"="+app.Version)
	linked.Env, linked.Dir = env, root
	if output, err := linked.CombinedOutput(); err != nil {
		message := strings.ReplaceAll(string(output), token, "[redacted]")
		if len(message) > 1000 {
			message = message[len(message)-1000:]
		}
		t.Fatalf("stock micromamba did not link the inert native proxy graph: %v, %s", err, message)
	}
	for path, want := range map[string]string{
		"cratectl-conda-app.txt":  "Owned per-platform application bytes.\n",
		"cratectl-conda-data.txt": "Owned selected portable dependency bytes.\n",
	} {
		actual, err := os.ReadFile(root + "/linked/share/cratectl/" + path)
		if err != nil || string(actual) != want {
			t.Fatal("native proxy graph linked different payload bytes", path, err)
		}
	}
}

func stockCondaProxyProcessRestart(t *testing.T, daemon, client, runtimeDSN, blobRoot, tenant, upstreamURL,
	upstreamToken, readerToken, channel string, native conda.Coordinate, nativeBytes []byte,
	noarch conda.Coordinate, noarchBytes []byte, requests <-chan string) {
	t.Helper()
	private := t.TempDir()
	credentials, err := json.Marshal(map[string]UpstreamCredential{
		tenant + "/cratectl-conda-origin": {Value: upstreamToken, AllowedURL: upstreamURL},
	})
	if err != nil {
		t.Fatal(err)
	}
	credentialPath := filepath.Join(private, "upstream-credentials.json")
	if err := os.WriteFile(credentialPath, credentials, 0600); err != nil {
		t.Fatal(err)
	}
	clear(credentials)
	publicURL := "http://127.0.0.1:38443"
	for restart := 1; restart <= 2; restart++ {
		func() {
			ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
			defer cancel()
			log, err := os.OpenFile(filepath.Join(private, "cratectl-daemon-"+[]string{"first", "second"}[restart-1]+".log"),
				os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				t.Fatal(err)
			}
			defer log.Close()
			cmd := exec.CommandContext(ctx, daemon, "serve", "--dev-loopback-http",
				"--listen", "127.0.0.1:38443", "--public-url", publicURL,
				"--objects", blobRoot, "--upstream-credentials", credentialPath,
				"--pagination-key-file", filepath.Join(private, "pagination.key"),
				"--allow-private-upstreams", "127.0.0.1/32")
			cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + private, "CRATECTL_DSN=" + runtimeDSN}
			cmd.Dir, cmd.Stdout, cmd.Stderr = private, log, log
			if err := cmd.Start(); err != nil {
				t.Fatal("start owned cratectld process", err)
			}
			defer func() {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}()
			probe := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
			ready := false
			for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
				response, err := probe.Get(publicURL + "/health/ready")
				if err == nil {
					response.Body.Close()
					if response.StatusCode == http.StatusOK {
						ready = true
						break
					}
				}
				time.Sleep(50 * time.Millisecond)
			}
			if !ready {
				t.Fatal("owned cratectld process did not become ready; inspect the private fixture log", restart)
			}
			request, err := http.NewRequestWithContext(ctx, http.MethodGet,
				publicURL+"/conda/cratectl-conda-proxy/snapshot.json?subdir="+native.Subdir, nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Authorization", "Bearer "+readerToken)
			response, err := probe.Do(request)
			if err != nil {
				t.Fatal("restarted daemon could not resolve cached Conda channel", err)
			}
			var snapshot struct {
				Channel string `json:"channel"`
			}
			body, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
			decodeErr := json.Unmarshal(body, &snapshot)
			response.Body.Close()
			if response.StatusCode != http.StatusOK || readErr != nil || len(body) > 4096 || decodeErr != nil || snapshot.Channel != channel {
				t.Fatal("restarted daemon changed or lost the pinned Conda channel", restart, response.StatusCode, readErr, decodeErr)
			}
			stockCondaProxySearch(t, client, readerToken, channel, native, crypt.Digest(nativeBytes),
				noarch, map[string]string{native.FileName(): crypt.Digest(nativeBytes),
					noarch.FileName(): crypt.Digest(noarchBytes)}, requests)
			t.Logf("stock micromamba replayed the pinned Conda graph after daemon process %d", restart)
		}()
	}
}
