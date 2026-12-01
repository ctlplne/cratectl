//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"ctlplne.dev/cratectl/internal/conda"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

func TestCondaProxyPinsOriginalBytesAndFencesCatalogReplacement(t *testing.T) {
	s, _, owner, admin := schemaServer(t)
	s.PublicURL = "https://cratectl.example"
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	const repo = "cratectl-conda-proxy"
	const native = "linux-64/cratectl-conda-dependency-1.0.0-hfixture_0.tar.bz2"
	const route = "/conda/" + repo + "/"
	const originBase = "/cratectl-conda-origin/"
	first, err := os.ReadFile("../conda/testdata/cratectl-conda-linux-dependency.tar.bz2")
	if err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile("../conda/testdata/cratectl-conda-linux-dependency-other.tar.bz2")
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
	indexFor := func(archive []byte) []byte {
		t.Helper()
		md5 := crypt.CompatibilityHash("md5")
		_, _ = md5.Write(archive)
		record := struct {
			conda.Package `json:",inline"`
			Size          int64  `json:"size"`
			SHA256        string `json:"sha256"`
			MD5           string `json:"md5"`
		}{metadata, int64(len(archive)), crypt.Digest(archive), hex.EncodeToString(md5.Sum(nil))}
		body, err := json.Marshal(map[string]any{"info": map[string]string{"subdir": coordinate.Subdir},
			"packages": map[string]any{coordinate.FileName(): record}, "packages.conda": map[string]any{},
			"removed": []string{}, "repodata_version": 1})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	credential, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	var revised atomic.Bool
	var catalogCalls, archiveCalls atomic.Int64
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+credential {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		archive := first
		if revised.Load() {
			archive = second
		}
		w.Header().Set("Cache-Control", "max-age=180")
		switch r.URL.Path {
		case originBase + "linux-64/repodata.json":
			catalogCalls.Add(1)
			_, _ = w.Write(indexFor(archive))
		case originBase + native:
			archiveCalls.Add(1)
			_, _ = w.Write(archive)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}}
	origin.Start()
	defer origin.Close()
	config := upstream.Config{URL: origin.URL + originBase, Networks: s.PrivateUpstreamNetworks, CredentialRef: "cratectl-conda-origin"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: "conda", Mode: "proxy", Access: "restricted",
		Settings: store.RepositorySettings{Upstream: &config, Cache: store.CacheSettings{FreshSeconds: 180, NegativeSeconds: 20}}})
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
}
