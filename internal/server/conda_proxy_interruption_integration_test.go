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
	"path/filepath"
	"strconv"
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
)

type condaCutResponse struct {
	http.ResponseWriter
	request context.Context
	first   int
	done    chan<- struct{}
}

type condaDroppedResponse struct {
	http.ResponseWriter
	first   int
	written *atomic.Int64
}

func (w condaDroppedResponse) Write(body []byte) (int, error) {
	n, err := w.ResponseWriter.Write(body[:min(len(body), w.first)])
	w.written.Store(int64(n))
	if flush, ok := w.ResponseWriter.(http.Flusher); ok {
		flush.Flush()
	}
	if err != nil {
		return n, err
	}
	return n, io.ErrUnexpectedEOF
}

func (w condaCutResponse) Write(body []byte) (int, error) {
	n, err := w.ResponseWriter.Write(body[:min(len(body), w.first)])
	if flush, ok := w.ResponseWriter.(http.Flusher); ok {
		flush.Flush()
	}
	if err != nil {
		return n, err
	}
	<-w.request.Done()
	w.done <- struct{}{}
	return n, w.request.Err()
}

// An interrupted Conda proxy archive transfer publishes nothing partial. An
// origin that stops mid-archive fails the fill and nothing is kept. A client
// that stops waiting does not end the fill it started (ADR 0198): the fill
// completes when the origin finishes and serves later requests without
// another origin transfer. Range requests and a dropped downstream response
// resume from the cached bytes.
func TestCondaProxyInterruptedArchiveDoesNotPublishPartialBytes(t *testing.T) {
	s, _, owner, admin := schemaServer(t)
	root := t.TempDir()
	blobs, err := blob.New(root, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	s.Blobs = blobs
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	const repo = "cratectl-conda-interrupted"
	const originBase = "/cratectl-conda-interrupted-origin/"
	coordinate, ok := conda.ParsePath("linux-64/cratectl-conda-dependency-1.0.0-hfixture_0.tar.bz2")
	if !ok {
		t.Fatal("invalid inert Conda archive coordinate")
	}
	archive, err := os.ReadFile("../conda/testdata/cratectl-conda-linux-dependency.tar.bz2")
	if err != nil || crypt.Digest(archive) != "970d28e08aba6c058d092bdc06618248aad849c5296e6d95518c68cf8442c943" {
		t.Fatal("inert Conda archive fixture changed", err)
	}
	metadata, err := conda.Inspect(context.Background(), bytes.NewReader(archive), int64(len(archive)), coordinate)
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
	}{metadata, int64(len(archive)), crypt.Digest(archive), hex.EncodeToString(md5.Sum(nil))}
	index, err := json.Marshal(map[string]any{
		"info":           map[string]string{"subdir": coordinate.Subdir},
		"packages":       map[string]any{coordinate.FileName(): record},
		"packages.conda": map[string]any{}, "removed": []string{}, "repodata_version": 1,
	}, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	emptyNoarch := []byte(`{"info":{"subdir":"noarch"},"packages":{},"packages.conda":{},"removed":[],"repodata_version":1}`)
	credential, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{}, 1)
	// interrupt is how the origin sends the archive: abort ends the response
	// after half of it, hold pauses after half until released, and complete
	// sends it all.
	const (
		complete int32 = iota
		abort
		hold
	)
	var interrupt atomic.Int32
	interrupt.Store(abort)
	releaseArchive := make(chan struct{})
	var archiveCalls atomic.Int64
	var cutDownstream atomic.Bool
	var cutStockDownstream atomic.Bool
	var recordStockRequests atomic.Bool
	var droppedStockBytes atomic.Int64
	var stockRequests atomic.Int64
	var stockRangeRequests atomic.Int64
	downstreamDone := make(chan struct{}, 1)
	requests := make(chan string, 16)
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/conda/"+repo+"/") {
			if strings.HasSuffix(r.URL.Path, "/"+coordinate.Path()) && r.Method == http.MethodGet && recordStockRequests.Load() {
				stockRequests.Add(1)
				if r.Header.Get("Range") != "" {
					stockRangeRequests.Add(1)
				}
			}
			select {
			case requests <- r.URL.Path:
			default:
			}
			if strings.HasSuffix(r.URL.Path, "/"+coordinate.Path()) && cutStockDownstream.CompareAndSwap(true, false) {
				s.ServeHTTP(condaDroppedResponse{ResponseWriter: w, first: len(archive) / 2, written: &droppedStockBytes}, r)
			} else if strings.HasSuffix(r.URL.Path, "/"+coordinate.Path()) && cutDownstream.CompareAndSwap(true, false) {
				s.ServeHTTP(condaCutResponse{ResponseWriter: w, request: r.Context(), first: len(archive) / 2, done: downstreamDone}, r)
			} else {
				s.ServeHTTP(w, r)
			}
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+credential {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Cache-Control", "max-age=180")
		switch r.URL.Path {
		case originBase + "linux-64/repodata.json":
			_, _ = w.Write(index)
		case originBase + "noarch/repodata.json":
			_, _ = w.Write(emptyNoarch)
		case originBase + coordinate.Path():
			archiveCalls.Add(1)
			w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
			switch interrupt.Load() {
			case abort:
				_, _ = w.Write(archive[:len(archive)/2])
				w.(http.Flusher).Flush()
				panic(http.ErrAbortHandler)
			case hold:
				_, _ = w.Write(archive[:len(archive)/2])
				w.(http.Flusher).Flush()
				started <- struct{}{}
				select {
				case <-releaseArchive:
				case <-r.Context().Done():
					return
				}
				_, _ = w.Write(archive[len(archive)/2:])
				return
			}
			_, _ = w.Write(archive)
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
		w := nugetHTTP(t, s, owner, http.MethodGet, "/conda/"+repo+"/"+path, nil, "", headers...)
		if w.Code != want {
			t.Fatalf("Conda proxy %s: got %d, want %d: %.200s", path, w.Code, want, w.Body.String())
		}
		return w
	}
	var snapshot struct {
		Channel      string `json:"channel"`
		NativeSHA256 string `json:"native_sha256"`
	}
	if err := json.Unmarshal(get("snapshot.json?subdir=linux-64", 200).Body.Bytes(), &snapshot); err != nil ||
		!strings.HasPrefix(snapshot.Channel, origin.URL+"/conda/"+repo+"/snapshots/channel/") {
		t.Fatal("Conda proxy did not advertise a pinned channel", err)
	}
	path := strings.TrimPrefix(snapshot.Channel, origin.URL+"/conda/"+repo+"/") + coordinate.Path()
	pinned, valid := store.CondaProxyPinnedPath(snapshot.NativeSHA256, coordinate.Path())
	if !valid {
		t.Fatal("invalid pinned Conda path")
	}
	// An origin that stops mid-archive fails the fill, which publishes and
	// keeps nothing partial.
	if w := nugetHTTP(t, s, owner, http.MethodGet, "/conda/"+repo+"/"+path, nil, ""); w.Code < 500 || bytes.Equal(w.Body.Bytes(), archive) {
		t.Fatal("an interrupted origin transfer was served", w.Code)
	}
	state, err := s.DB.Retrieval(context.Background(), admin, repo, pinned)
	if err != nil || state.State != "failed" || state.LastError == "" {
		t.Fatal("an interrupted origin transfer retained a live or successful retrieval", state.State, state.LastError, err)
	}
	if _, err := s.DB.Artifact(context.Background(), admin, repo, pinned); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("an interrupted origin transfer published an archive reference", err)
	}
	staged, err := os.ReadDir(filepath.Join(root, admin.Tenant, "staged"))
	if err != nil || len(staged) != 0 {
		t.Fatal("an interrupted origin transfer retained partial staged bytes", len(staged), err)
	}
	// A client that stops waiting does not end the fill it started (ADR
	// 0198). Its request returns at once while the fill keeps going, and once
	// the origin finishes, the archive is ready for the next request without
	// another origin transfer.
	interrupt.Store(hold)
	ctx, cancel := context.WithCancel(context.Background())
	request := httptest.NewRequest(http.MethodGet, "/conda/"+repo+"/"+path, nil).WithContext(ctx)
	request.Header.Set("Authorization", "Bearer "+owner)
	request.Header.Set("Cache-Control", "no-cache")
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, request)
		done <- w
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatal("Conda proxy did not begin the held upstream archive transfer")
	}
	cancel()
	select {
	case w := <-done:
		if bytes.Equal(w.Body.Bytes(), archive) {
			t.Fatal("a cancelled Conda request received complete archive bytes")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a cancelled Conda request was held until its fill ended")
	}
	if held, err := s.DB.Retrieval(context.Background(), admin, repo, pinned); err != nil || held.State != "fetching" {
		t.Fatal("the fill ended with its client", held.State, held.LastError, err)
	}
	if _, err := s.DB.Artifact(context.Background(), admin, repo, pinned); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("a held fill published an archive reference before it completed", err)
	}
	interrupt.Store(complete)
	close(releaseArchive)
	var retried store.Retrieval
	for deadline := time.Now().Add(10 * time.Second); ; {
		retried, err = s.DB.Retrieval(context.Background(), admin, repo, pinned)
		if err == nil && retried.State == "ready" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the fill did not complete after its client left", retried.State, retried.LastError, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if retried.Generation <= state.Generation || retried.LastStatus != http.StatusOK || archiveCalls.Load() != 2 {
		t.Fatal("the outliving fill did not commit a fresh complete archive", retried.Generation, retried.LastStatus, archiveCalls.Load())
	}
	if w := get(path, 200); !bytes.Equal(w.Body.Bytes(), archive) || archiveCalls.Load() != 2 {
		t.Fatal("the completed fill did not serve the exact Conda archive without the origin", archiveCalls.Load())
	}
	// A consumer that kept only the first part of a completed download can
	// resume from the next byte. Neither request may fetch the origin again,
	// and their concatenation must be the exact checksum-bound archive.
	split := len(archive) / 2
	first := get(path, http.StatusPartialContent, "Range", "bytes=0-"+strconv.Itoa(split-1))
	last := get(path, http.StatusPartialContent, "Range", "bytes="+strconv.Itoa(split)+"-")
	if first.Header().Get("Content-Range") != "bytes 0-"+strconv.Itoa(split-1)+"/"+strconv.Itoa(len(archive)) ||
		last.Header().Get("Content-Range") != "bytes "+strconv.Itoa(split)+"-"+strconv.Itoa(len(archive)-1)+"/"+strconv.Itoa(len(archive)) ||
		!bytes.Equal(append(append([]byte(nil), first.Body.Bytes()...), last.Body.Bytes()...), archive) || archiveCalls.Load() != 2 {
		t.Fatal("Conda proxy range resume changed bytes or contacted the origin")
	}
	// Close a real downstream HTTP response after receiving only its first
	// half. The server is held at that boundary until the client disconnects.
	cutDownstream.Store(true)
	request, err = http.NewRequest(http.MethodGet, origin.URL+"/conda/"+repo+"/"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+owner)
	response, err := origin.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || response.ContentLength != int64(len(archive)) {
		response.Body.Close()
		t.Fatal("Conda downstream transfer did not start with the complete archive response", response.StatusCode, response.ContentLength)
	}
	partial := make([]byte, split)
	_, err = io.ReadFull(response.Body, partial)
	response.Body.Close()
	if err != nil || !bytes.Equal(partial, archive[:split]) {
		t.Fatal("Conda downstream transfer did not deliver the exact first half", err)
	}
	select {
	case <-downstreamDone:
	case <-time.After(10 * time.Second):
		t.Fatal("Conda downstream cancellation did not release the response")
	}
	resumed := get(path, http.StatusPartialContent, "Range", "bytes="+strconv.Itoa(split)+"-")
	if resumed.Header().Get("Content-Range") != last.Header().Get("Content-Range") ||
		!bytes.Equal(append(partial, resumed.Body.Bytes()...), archive) || archiveCalls.Load() != 2 {
		t.Fatal("Conda downstream cancellation could not resume exact cached bytes")
	}
	if client := os.Getenv("CRATECTL_CONDA_MICROMAMBA"); client != "" {
		recordStockRequests.Store(true)
		cutStockDownstream.Store(true)
		stockCondaProxySearch(t, client, owner, snapshot.Channel, coordinate, crypt.Digest(archive), coordinate,
			map[string]string{coordinate.FileName(): crypt.Digest(archive)}, requests)
		recordStockRequests.Store(false)
		if cutStockDownstream.Load() || droppedStockBytes.Load() != int64(split) || stockRequests.Load() < 2 || archiveCalls.Load() != 2 {
			t.Fatal("stock micromamba did not retry the half-delivered cached archive without contacting the origin",
				droppedStockBytes.Load(), stockRequests.Load(), archiveCalls.Load())
		}
		t.Logf("stock micromamba completed after a dropped cached response: archive GETs=%d, range GETs=%d", stockRequests.Load(), stockRangeRequests.Load())
	}
}
