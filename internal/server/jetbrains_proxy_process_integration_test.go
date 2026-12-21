//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Kill a real proxy only after observing the partial file. On the next
// process, concurrent readers must all receive the same verified archive
// through a single replacement fetch. The catalog must survive both restarts.
func TestJetBrainsProxyRestartsAndSharesOneRetry(t *testing.T) {
	const tenant = "gallery-restart"
	const source = "https://[::1]:38443/source/"
	const index = "/jetbrains/mirror/updatePlugins.xml"
	const file = "/jetbrains/mirror/plugins/dev.cratectl.editor/1.10.zip"
	f := newReclaimProcesses(t, tenant)
	archive := jetBrainsFixture(t, "dev.cratectl.editor", "1.10", "241", "", "dev.cratectl.base", true)
	digest := crypt.Digest(archive)
	catalog := `<plugins><plugin id="dev.cratectl.editor" version="1.10" url="` + source + `artifact.zip?sha256=` + digest + `"><idea-version since-build="241"/><depends>dev.cratectl.base</depends></plugin></plugins>`
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp6", "[::1]:38443")
	if err != nil {
		t.Fatal(err)
	}
	var catalogs, files, unexpected atomic.Int32
	half := len(archive) / 2
	sent := make(chan struct{})
	origin := &httptest.Server{Listener: ln, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			unexpected.Add(1)
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Cache-Control", "max-age=300")
		switch r.URL.RequestURI() {
		case "/source/updatePlugins.xml":
			catalogs.Add(1)
			io.WriteString(w, catalog)
		case "/source/artifact.zip?sha256=" + digest:
			w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
			if files.Add(1) == 1 {
				w.Write(archive[:half])
				w.(http.Flusher).Flush()
				close(sent)
				select {
				case <-r.Context().Done():
				case <-time.After(20 * time.Second):
				}
				return
			}
			w.Write(archive)
		default:
			unexpected.Add(1)
			w.WriteHeader(404)
		}
	})}}
	origin.StartTLS()
	defer origin.Close()
	ca := filepath.Join(f.private, "source.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: origin.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	credentials := filepath.Join(f.private, "upstream.json")
	data, err := json.Marshal(map[string]UpstreamCredential{tenant + "/gallery-origin": {AllowedURL: source, Value: token}})
	if err != nil || os.WriteFile(credentials, data, 0600) != nil {
		t.Fatal("private origin credential fixture")
	}
	clear(data)
	f.serveArgs = []string{"--upstream-ca-file", ca, "--upstream-credentials", credentials}
	first := f.serveTLS("cratectld-before-interruption")
	repo := store.Repository{Name: "mirror", Mode: "proxy", Access: "restricted", Format: store.JetBrainsFormat, Settings: store.RepositorySettings{
		Upstream: &upstream.Config{URL: source, Networks: []string{"::1/128"}, CredentialRef: "gallery-origin"},
		Cache:    store.CacheSettings{FreshSeconds: 300, NegativeSeconds: 20, RequireChecksum: true}}}
	if code, _ := f.request("POST", "/api/v1/repositories", "restart-gallery-create", repo); code != 0 {
		t.Fatal("create proxy", code)
	}
	reader := galleryToken(t, f.database.OwnerDSN, tenant, "installer", "reader")
	if code, _ := f.request("PUT", "/api/v1/repositories/mirror/grants", "restart-gallery-grant", map[string]any{"actor": "installer", "read": true}); code != 0 {
		t.Fatal("grant reader", code)
	}
	var feed jetBrainsIndex
	if err := xml.Unmarshal(jetBrainsRead(t, f.ca, reader, f.url()+index), &feed); err != nil || len(feed.Plugins) != 1 || feed.Plugins[0].URL != f.url()+file+"?sha256="+digest {
		t.Fatal("pinned gallery", err)
	}
	link := feed.Plugins[0].URL
	client := f.client(15 * time.Second)
	type outcome struct {
		retryAfter string
		code       int
		raw        []byte
		err        error
	}
	fetch := func() outcome {
		req, err := http.NewRequestWithContext(t.Context(), "GET", link, nil)
		if err != nil {
			return outcome{err: err}
		}
		req.Header.Set("Authorization", "Bearer "+reader)
		res, err := client.Do(req)
		if err != nil {
			return outcome{err: err}
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, int64(len(archive)+1)))
		return outcome{res.Header.Get("Retry-After"), res.StatusCode, body, err}
	}
	interrupted := make(chan outcome, 1)
	go func() { interrupted <- fetch() }()
	select {
	case <-sent:
	case res := <-interrupted:
		t.Fatal("transfer failed before staging", res.code, res.err)
	case <-time.After(10 * time.Second):
		t.Fatal("no upstream request")
	}
	staged := filepath.Join(f.objects, tenant, "staged")
	partial := false
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && !partial; time.Sleep(20 * time.Millisecond) {
		entries, _ := os.ReadDir(staged)
		if len(entries) == 1 {
			info, err := entries[0].Info()
			partial = err == nil && info.Size() == int64(half)
		}
	}
	if !partial {
		t.Fatal("partial bytes never reached staging")
	}
	stopProcess(t, first)
	if res := <-interrupted; res.err == nil || len(res.raw) != 0 {
		t.Fatal("partial transfer reached reader", res.code)
	}
	second := f.serveTLS("cratectld-recover-transfer")
	const parallel = 6
	// A reader may spend its one lease wait on the dead process
	// (ADR 0198). Honor a single explicit retry instruction in that case.
	var retries atomic.Int32
	results := make(chan outcome, parallel)
	start := make(chan struct{})
	for range parallel {
		go func() {
			<-start
			res := fetch()
			if res.err == nil && res.code == 503 && res.retryAfter == "1" && bytes.Contains(res.raw, []byte(`"retrieval_in_progress"`)) {
				retries.Add(1)
				time.Sleep(time.Second)
				res = fetch()
			}
			results <- res
		}()
	}
	close(start)
	for range parallel {
		res := <-results
		if res.err != nil || res.code != 200 || !bytes.Equal(res.raw, archive) {
			t.Errorf("shared retry code %d, explicit retry %q, busy %t, source changed %t, error %v", res.code, res.retryAfter, bytes.Contains(res.raw, []byte("retrieval_in_progress")), bytes.Contains(res.raw, []byte("source_configuration_changed")), res.err)
		}
	}
	t.Log("Readers", parallel, "explicit Retry-After responses", retries.Load())
	stopProcess(t, second)
	origin.Close()
	f.serveTLS("cratectld-read-fresh-cache")
	if !bytes.Equal(jetBrainsRead(t, f.ca, reader, link), archive) {
		t.Fatal("lost verified file")
	}
	if catalogs.Load() != 1 || files.Load() != 2 || unexpected.Load() != 0 {
		t.Fatal("unexpected origin requests", catalogs.Load(), files.Load(), unexpected.Load())
	}
	if err := store.Revoke(t.Context(), f.database.OwnerDSN, reader); err != nil {
		t.Fatal(err)
	}
	if res := fetch(); res.err != nil || res.code != 401 {
		t.Fatal("revoked reader", res.code, res.err)
	}
}
