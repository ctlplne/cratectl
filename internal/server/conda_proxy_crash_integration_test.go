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
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/conda"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// A real cratectld process is killed while an upstream archive is half
// transferred. Nothing may be published from the partial bytes; a fresh
// process must recover the fill after the dead lease expires and serve the
// exact catalog-bound archive.
func TestCondaProxyDaemonCrashMidFillPublishesNothingAndRecovers(t *testing.T) {
	runCondaProxyDaemonCrash(t, false)
}

// The same crash while the native platform catalog is half transferred. The
// catalog is buffered in memory before staging, so nothing may be staged or
// published, and the restarted process must pin a freshly fetched catalog.
func TestCondaProxyDaemonCrashMidCatalogPublishesNothingAndRecovers(t *testing.T) {
	runCondaProxyDaemonCrash(t, true)
}

// cratectld listens on the project's 127.0.0.1:38443. The origin uses the same
// project port on the IPv6 loopback address, so both run at once without a
// second port.
func runCondaProxyDaemonCrash(t *testing.T, catalogCrash bool) {
	t.Helper()
	daemon := os.Getenv("CRATECTL_CONDA_DAEMON")
	if daemon == "" {
		binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
		if binaries == "" {
			t.Fatal("actual candidate cratectld required: set CRATECTL_QUALIFICATION_BIN_DIR or CRATECTL_CONDA_DAEMON")
		}
		daemon = filepath.Join(binaries, "cratectld")
	}
	if !filepath.IsAbs(daemon) {
		root, err := filepath.Abs("../..")
		if err != nil {
			t.Fatal(err)
		}
		daemon = filepath.Join(root, daemon)
	}
	s, database, token, admin := schemaServer(t)
	ctx := context.Background()
	const repo = "cratectl-conda-crash-proxy"
	const actor = "cratectl-conda-crash-reader"
	const originBase = "/cratectl-conda-crash-origin/"
	archive, err := os.ReadFile("../conda/testdata/cratectl-conda-linux-dependency.tar.bz2")
	if err != nil {
		t.Fatal(err)
	}
	coordinate, ok := conda.ParsePath("linux-64/cratectl-conda-dependency-1.0.0-hfixture_0.tar.bz2")
	if !ok {
		t.Fatal("fixture coordinate invalid")
	}
	metadata, err := conda.Inspect(ctx, bytes.NewReader(archive), int64(len(archive)), coordinate)
	if err != nil {
		t.Fatal(err)
	}
	md5 := crypt.CompatibilityHash("md5")
	_, _ = md5.Write(archive)
	nativeCatalog, err := json.Marshal(map[string]any{"info": map[string]string{"subdir": "linux-64"},
		"packages": map[string]any{coordinate.FileName(): struct {
			conda.Package `json:",inline"`
			Size          int64  `json:"size"`
			SHA256        string `json:"sha256"`
			MD5           string `json:"md5"`
		}{metadata, int64(len(archive)), crypt.Digest(archive), hex.EncodeToString(md5.Sum(nil))}},
		"packages.conda": map[string]any{}, "removed": []string{}, "repodata_version": 1}, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	noarchCatalog := []byte(`{"info":{"subdir":"noarch"},"packages":{},"packages.conda":{},"removed":[],"repodata_version":1}`)
	upstreamToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	split := len(archive) / 2
	if catalogCrash {
		split = len(nativeCatalog) / 2
	}
	var archiveCalls, catalogCalls atomic.Int64
	halfSent := make(chan struct{})
	release := make(chan struct{})
	// stall sends half of a body, then holds the response open like a slow
	// upstream so the daemon is killed with a live fill.
	stall := func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body[:split])
		w.(http.Flusher).Flush()
		close(halfSent)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}
	listener, err := net.Listen("tcp6", "[::1]:38443")
	if err != nil {
		t.Fatal("owned IPv6 loopback origin listener:", err)
	}
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+upstreamToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Cache-Control", "max-age=600")
		switch r.URL.Path {
		case originBase + "linux-64/repodata.json":
			if catalogCalls.Add(1) == 1 && catalogCrash {
				stall(w, r, nativeCatalog)
				return
			}
			_, _ = w.Write(nativeCatalog)
		case originBase + "noarch/repodata.json":
			_, _ = w.Write(noarchCatalog)
		case originBase + coordinate.Path():
			if archiveCalls.Add(1) == 1 && !catalogCrash {
				stall(w, r, archive)
				return
			}
			_, _ = w.Write(archive)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}}
	origin.Start()
	defer origin.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	upstreamURL := "http://[::1]:38443" + originBase
	config := upstream.Config{URL: upstreamURL, Networks: []string{"::1/128"}, CredentialRef: "cratectl-conda-crash-origin"}
	s.PrivateUpstreamNetworks = []string{"::1/128"}
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: "conda", Mode: "proxy", Access: "restricted",
		Settings: store.RepositorySettings{Upstream: &config, Cache: store.CacheSettings{FreshSeconds: 600, StaleSeconds: 0, NegativeSeconds: 20}}})
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, actor, "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	api := lifecycleHTTP(t, s, token)
	if w := api("PUT", "/api/v1/repositories/"+repo+"/grants", map[string]any{"actor": actor, "read": true}, "cratectl-conda-crash-grant"); w.Code != 200 {
		t.Fatal("grant", w.Code, w.Body.String())
	}

	private := t.TempDir()
	blobRoot := filepath.Join(private, "objects")
	credentials, err := json.Marshal(map[string]UpstreamCredential{admin.Tenant + "/" + config.CredentialRef: {Value: upstreamToken, AllowedURL: upstreamURL}})
	if err != nil {
		t.Fatal(err)
	}
	credentialPath := filepath.Join(private, "upstream-credentials.json")
	if err := os.WriteFile(credentialPath, credentials, 0600); err != nil {
		t.Fatal(err)
	}
	clear(credentials)
	const publicURL = "http://127.0.0.1:38443"
	start := func(label string) *exec.Cmd {
		t.Helper()
		log, err := os.OpenFile(filepath.Join(private, "cratectld-"+label+".log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(daemon, "serve", "--dev-loopback-http", "--listen", "127.0.0.1:38443", "--public-url", publicURL,
			"--objects", blobRoot, "--upstream-credentials", credentialPath,
			"--pagination-key-file", filepath.Join(private, "pagination.key"),
			"--allow-private-upstreams", "::1/128", "--proxy-lease", "2s")
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + private, "CRATECTL_DSN=" + database.RuntimeDSN}
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, log, log
		if err := cmd.Start(); err != nil {
			t.Fatal("start owned cratectld process", err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			log.Close()
		})
		probe := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if response, err := probe.Get(publicURL + "/health/ready"); err == nil {
				response.Body.Close()
				if response.StatusCode == http.StatusOK {
					return cmd
				}
			}
		}
		t.Fatal("owned cratectld process did not become ready; inspect its private log", label)
		return nil
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	get := func(path string) (*http.Response, error) {
		request, err := http.NewRequest(http.MethodGet, publicURL+"/conda/"+repo+"/"+path, nil)
		if err != nil {
			return nil, err
		}
		request.Header.Set("Authorization", "Bearer "+reader)
		return client.Do(request)
	}

	staged := func() []int64 {
		t.Helper()
		entries, err := os.ReadDir(filepath.Join(blobRoot, admin.Tenant, "staged"))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		sizes := []int64{}
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil {
				t.Fatal(err)
			}
			sizes = append(sizes, info.Size())
		}
		return sizes
	}
	var snapshot struct {
		Channel string `json:"channel"`
		Native  string `json:"native_sha256"`
	}
	discover := func() {
		t.Helper()
		response, err := get("snapshot.json?subdir=linux-64")
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		response.Body.Close()
		if response.StatusCode != 200 || readErr != nil || json.Unmarshal(body, &snapshot) != nil ||
			!strings.HasPrefix(snapshot.Channel, publicURL+"/conda/"+repo+"/snapshots/channel/") {
			t.Fatal("daemon did not pin the Conda proxy channel", response.StatusCode, string(body))
		}
	}
	interrupt := func(path string) <-chan error {
		interrupted := make(chan error, 1)
		go func() {
			response, err := get(path)
			if err == nil {
				_, err = io.Copy(io.Discard, response.Body)
				response.Body.Close()
				if err == nil {
					err = errors.New("unexpected complete response " + response.Status)
				}
			}
			interrupted <- err
		}()
		return interrupted
	}

	first := start("first")
	// target is the durable path whose fill the crash interrupts.
	target := store.CondaProxyCatalogPath("linux-64")
	var interrupted <-chan error
	if catalogCrash {
		interrupted = interrupt("snapshot.json?subdir=linux-64")
	} else {
		discover()
		pinned, ok := store.CondaProxyPinnedPath(snapshot.Native, coordinate.Path())
		if !ok {
			t.Fatal("snapshot did not name a pinned native catalog")
		}
		target = pinned
		interrupted = interrupt(strings.TrimPrefix(snapshot.Channel, publicURL+"/conda/"+repo+"/") + coordinate.Path())
	}
	select {
	case <-halfSent:
	case <-time.After(20 * time.Second):
		t.Fatal("origin never received the interrupted fill")
	}
	// An archive streams into a staging file; a catalog is buffered in memory.
	wantStaged := []int64{int64(split)}
	if catalogCrash {
		wantStaged = []int64{}
	}
	sameSizes := func(got []int64) bool {
		return len(got) == len(wantStaged) && (len(got) == 0 || got[0] == wantStaged[0])
	}
	for deadline := time.Now().Add(10 * time.Second); !catalogCrash; time.Sleep(20 * time.Millisecond) {
		if sameSizes(staged()) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the daemon did not stage exactly the delivered half before the crash", staged())
		}
	}
	if err := first.Process.Signal(os.Kill); err != nil {
		t.Fatal(err)
	}
	_ = first.Wait()
	if err := <-interrupted; err == nil {
		t.Fatal("client received a response from a killed daemon")
	}

	crashed, err := s.DB.Retrieval(ctx, admin, repo, target)
	if err != nil || crashed.State != "fetching" || !crashed.LeaseUntil.After(crashed.Now) {
		t.Fatal("the killed fill should leave only its unexpired fetching lease", err, crashed.State)
	}
	if _, err := s.DB.Artifact(ctx, admin, repo, target); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("partial upstream bytes became a published reference", err)
	}
	if sizes := staged(); !sameSizes(sizes) {
		t.Fatal("unexpected staging files after the crash", sizes)
	}
	close(release)

	start("second")
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		current, err := s.DB.Retrieval(ctx, admin, repo, target)
		if err != nil {
			t.Fatal(err)
		}
		if current.State != "fetching" || !current.LeaseUntil.After(current.Now) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("dead process lease did not expire")
		}
	}
	if catalogCrash {
		discover()
	}
	archivePath := strings.TrimPrefix(snapshot.Channel, publicURL+"/conda/"+repo+"/") + coordinate.Path()
	response, err := get(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	recovered, readErr := io.ReadAll(io.LimitReader(response.Body, conda.MaxArchiveBytes+1))
	response.Body.Close()
	if response.StatusCode != 200 || readErr != nil || !bytes.Equal(recovered, archive) ||
		response.Header.Get("X-Checksum-Sha256") != crypt.Digest(archive) {
		t.Fatal("restarted daemon did not recover the exact catalog-bound archive", response.StatusCode, readErr)
	}
	ready, err := s.DB.Retrieval(ctx, admin, repo, target)
	if err != nil || ready.State != "ready" || ready.Generation != crashed.Generation+1 {
		t.Fatal("recovery did not commit a new retrieval generation", err, ready.State, ready.Generation, crashed.Generation)
	}
	stored, err := s.DB.Artifact(ctx, admin, repo, target)
	if err != nil {
		t.Fatal("recovered reference is missing", err)
	}
	if !catalogCrash && (stored.Digest != crypt.Digest(archive) || stored.Size != int64(len(archive))) {
		t.Fatal("recovered reference does not bind the exact archive")
	}
	if catalogCrash && stored.Digest != snapshot.Native {
		t.Fatal("recovered catalog reference differs from the pinned channel")
	}
	wantArchiveFetches, wantCatalogFetches := int64(2), int64(1)
	if catalogCrash {
		wantArchiveFetches, wantCatalogFetches = 1, 2
	}
	if archiveCalls.Load() != wantArchiveFetches || catalogCalls.Load() != wantCatalogFetches {
		t.Fatal("recovery should refetch only the interrupted object exactly once", archiveCalls.Load(), catalogCalls.Load())
	}
	if micromamba := os.Getenv("CRATECTL_CONDA_MICROMAMBA"); micromamba != "" {
		stockCondaProxySearch(t, micromamba, reader, snapshot.Channel, coordinate, crypt.Digest(archive), coordinate,
			map[string]string{coordinate.FileName(): crypt.Digest(archive)}, make(chan string))
		if archiveCalls.Load() != wantArchiveFetches {
			t.Fatal("stock client caused another upstream archive fetch", archiveCalls.Load())
		}
		t.Log("stock micromamba downloaded the exact recovered archive from the restarted daemon")
	}
	// A crash bypasses the deferred staging cleanup. An archive leftover is not
	// a reference; it stays visible to the storage inventory as a temporary file.
	if sizes := staged(); !sameSizes(sizes) {
		t.Fatal("recovery changed the abandoned staging file set", sizes)
	}
	t.Logf("killed cratectld after %d bytes of the interrupted %s; restart recovered generation %d with %d archive and %d native catalog origin fetches",
		split, map[bool]string{false: "archive", true: "native catalog"}[catalogCrash], ready.Generation, archiveCalls.Load(), catalogCalls.Load())
}
