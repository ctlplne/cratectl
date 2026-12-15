//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Kill the actual candidate after it staged half an object. Reuse the
// original group action after lease expiry, then read through the stock LFS
// filter from an empty checkout with the remote offline after another restart.
func TestGitLFSGroupRecoversInterruptedProxyFillAcrossDaemonRestarts(t *testing.T) {
	const tenant, proxy, group = "cratectl-lfs-recovery", "assets-remote", "assets-all"
	const originURL = "http://[::1]:38443/origin/"
	const endpoint = reclaimPublicURL + "/lfs/" + group
	ctx := context.Background()
	f := newReclaimProcesses(t, tenant)
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, f.database.OwnerDSN, tenant, "asset-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, f.database.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	identity, err := db.Authenticate(ctx, reader)
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("cratectl-lfs-recovery\n"), 16384)
	oid := crypt.Digest(data)
	path := store.GitLFSObjectPath(oid)
	split := len(data) / 2
	half, release := make(chan struct{}), make(chan struct{})
	var calls, transfers atomic.Int32
	var offline atomic.Bool
	listener, err := net.Listen("tcp6", "[::1]:38443")
	if err != nil {
		t.Fatal(err)
	}
	remote := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if offline.Load() || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /origin/objects/batch":
			w.Header().Set("Content-Type", gitLFSMedia)
			_ = json.NewEncoder(w).Encode(map[string]any{"transfer": "basic", "objects": []gitLFSResult{{
				OID: oid, Size: int64(len(data)), Actions: map[string]gitLFSAction{"download": {Href: originURL + "bytes"}},
			}}})
		case "GET /origin/bytes":
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			if transfers.Add(1) == 1 {
				_, _ = w.Write(data[:split])
				w.(http.Flusher).Flush()
				close(half)
				select {
				case <-r.Context().Done():
				case <-release:
				}
				return
			}
			_, _ = w.Write(data)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}}
	remote.Start()
	defer remote.Close()
	defer close(release)
	first := f.serve("cratectl-lfs-first")
	for _, repo := range []store.Repository{
		{Name: "assets", Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"},
		{Name: proxy, Format: store.GitLFSFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
			Upstream: &upstream.Config{URL: originURL, Networks: []string{"::1/128"}}, Cache: store.CacheSettings{FreshSeconds: 600}}},
		{Name: group, Format: store.GitLFSFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{"assets", proxy}}},
	} {
		if code, _ := f.request("POST", "/api/v1/repositories", "create-"+repo.Name, repo); code != 0 {
			t.Fatal("create repository through cratectl", repo.Name)
		}
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	raw, err := json.Marshal(map[string]any{"operation": "download", "objects": []gitLFSObject{{OID: oid, Size: int64(len(data))}}})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, endpoint+"/objects/batch", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+reader)
	req.Header.Set("Content-Type", gitLFSMedia)
	req.Header.Set("Accept", gitLFSMedia)
	response, err := client.Do(req)
	if err != nil {
		t.Fatal("download batch failed")
	}
	var batch struct {
		Objects []gitLFSResult `json:"objects"`
	}
	err = json.NewDecoder(io.LimitReader(response.Body, gitLFSBatchBytes)).Decode(&batch)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || len(batch.Objects) != 1 || batch.Objects[0].OID != oid || calls.Load() != 0 {
		t.Fatal("expected one deferred download action", response.StatusCode)
	}
	href := batch.Objects[0].Actions["download"].Href
	if !strings.HasPrefix(href, reclaimPublicURL+"/lfs/_grant/g1.") {
		t.Fatal("unexpected download action")
	}
	interrupted := make(chan bool, 1)
	go func() {
		resp, err := client.Get(href)
		if resp != nil {
			resp.Body.Close()
		}
		interrupted <- err != nil
	}()
	select {
	case <-half:
	case <-time.After(15 * time.Second):
		t.Fatal("origin never received the first transfer")
	}
	staging := filepath.Join(f.objects, tenant, "staged")
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if entries, err := os.ReadDir(staging); err == nil && len(entries) == 1 {
			if info, err := entries[0].Info(); err == nil && info.Size() == int64(split) {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("daemon did not stage exactly the first half")
		}
	}
	stopProcess(t, first)
	if !<-interrupted {
		t.Fatal("an incomplete fill sent response headers")
	}
	if _, err := db.Artifact(ctx, identity, proxy, path); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("partial object became visible", err)
	}
	lease, err := db.Retrieval(ctx, identity, proxy, path)
	if err != nil || lease.State != "fetching" {
		t.Fatal("missing interrupted retrieval", lease.State, err)
	}
	second := f.serve("cratectl-lfs-second")
	for deadline := time.Now().Add(15 * time.Second); lease.LeaseUntil.After(lease.Now); {
		if time.Now().After(deadline) {
			t.Fatal("interrupted lease did not expire")
		}
		time.Sleep(100 * time.Millisecond)
		lease, err = db.Retrieval(ctx, identity, proxy, path)
		if err != nil {
			t.Fatal(err)
		}
	}
	response, err = client.Get(href)
	if err != nil {
		t.Fatal("original action failed after restart")
	}
	got, err := io.ReadAll(io.LimitReader(response.Body, int64(len(data)+1)))
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || !bytes.Equal(got, data) || response.Header.Get("X-Cratectl-Repository") != proxy {
		t.Fatal("recovered group object", response.StatusCode, len(got))
	}
	ready, err := db.Retrieval(ctx, identity, proxy, path)
	if err != nil || ready.State != "ready" || ready.Generation <= lease.Generation || transfers.Load() != 2 || calls.Load() != 4 {
		t.Fatal("expected exactly one replacement fill", ready.State, transfers.Load(), calls.Load(), err)
	}
	// Expire the binding explicitly instead of racing a short freshness
	// window while the stock client starts and the CLI inspects its result.
	if code, _ := f.request("PUT", "/api/v1/repositories/"+proxy+"/cache", "expire-lfs-object", map[string]string{"path": path}); code != 0 {
		t.Fatal("could not expire the recovered proxy binding")
	}
	stopProcess(t, second)
	offline.Store(true)
	third := f.serve("cratectl-lfs-third")
	query := "/api/v1/repositories/" + group + "/artifacts?q=" + strings.ToUpper(oid) + "&metadata=omit"
	var page struct {
		Items []store.Artifact `json:"items"`
	}
	code, raw := f.request("GET", query, "", nil)
	if code != 0 || json.Unmarshal(raw, &page) != nil || page.Items == nil || len(page.Items) != 0 || calls.Load() != 4 {
		t.Fatal("group search exposed or refreshed an expired object")
	}
	stockGitLFSSmudge(t, endpoint, reader, data)
	code, raw = f.request("GET", query, "", nil)
	if code != 0 || json.Unmarshal(raw, &page) != nil || len(page.Items) != 1 || page.Items[0].Repository != proxy ||
		page.Items[0].Path != path || page.Items[0].Digest != oid || !page.Items[0].MetadataOmitted {
		t.Fatal("cratectl search did not find the recovered group object", code, len(page.Items))
	}
	if calls.Load() != 4 {
		t.Fatal("offline replay contacted the origin")
	}
	stopProcess(t, third)
}
