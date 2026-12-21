//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/xml"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Real catalog and artifact reads across separate installations, with the
// origin configured to require conditional revalidation on each lookup.
func TestJetBrainsPrivateGalleryProxy(t *testing.T) {
	p, done := newReplicationPairOn(t, "gallery-mirror", true, true)
	defer done()
	const origin = "/jetbrains/team/"
	const mirror = "/jetbrains/remote/"
	const app = "dev.cratectl.editor"
	const dep = "dev.cratectl.base"
	const readerActor = "origin-reader"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "team", Access: "restricted", Format: "jetbrains"})
	reader := galleryToken(t, p.ownerDSN, p.source.Tenant, readerActor, "reader")
	galleryGrant(t, p.s, p.source, "team", readerActor, true, false)
	p.rs.UpstreamCredentials[p.replica.Tenant+"/private-gallery"] = UpstreamCredential{AllowedURL: p.base + origin, Value: reader}
	remote := store.Repository{Name: "remote", Mode: "proxy", Access: "restricted", Format: "jetbrains", Settings: store.RepositorySettings{
		Upstream: &upstream.Config{URL: p.base + origin, Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "private-gallery"},
		Cache:    store.CacheSettings{FreshSeconds: 120, NegativeSeconds: 60, StaleSeconds: 0, RequireChecksum: true}}}
	mavenRepositories(t, p.rs, p.replica, remote)
	files := map[string][]byte{}
	for _, version := range []string{"1.9", "1.10"} {
		since, until := "241.2", "241.*"
		if version == "1.10" {
			since, until = "242", ""
		}
		files["plugins/"+dep+"/"+version+".jar"] = jetBrainsFixture(t, dep, version, since, until, "", false)
		files["plugins/"+app+"/"+version+".zip"] = jetBrainsFixture(t, app, version, since, until, dep, true)
	}
	for path, b := range files {
		if w := galleryRequest(p.s, p.sourceOwner, "PUT", origin+path, b); w.Code != 201 {
			t.Fatal("upload", w.Code)
		}
	}
	var catalogs, downloads, conditional, other atomic.Int32
	watch := func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasPrefix(r.URL.Path, origin) || r.Header.Get("Authorization") != "Bearer "+reader {
			other.Add(1)
			w.WriteHeader(403)
			return true
		}
		if r.URL.Path == origin+"updatePlugins.xml" {
			catalogs.Add(1)
		} else {
			downloads.Add(1)
		}
		if r.Header.Get("If-None-Match") != "" {
			conditional.Add(1)
		}
		return false
	}
	p.intercept.Store(&watch)
	const index = mirror + "updatePlugins.xml"
	if w := galleryRequest(p.rs, p.replicaReader, "GET", index, nil); w.Code != 403 || catalogs.Load() != 0 {
		t.Fatal("ungranted catalog", w.Code)
	}
	galleryGrant(t, p.rs, p.replica, "remote", "replica-consumer", true, false)
	if w := galleryRequest(p.rs, p.replicaAdmin, "PUT", mirror+"plugins/"+app+"/1.10.zip", nil); w.Code != 405 {
		t.Fatal("proxy accepted publication", w.Code)
	}
	read := func(query, version string) string {
		t.Helper()
		var feed jetBrainsIndex
		if err := xml.Unmarshal(jetBrainsRead(t, p.caFile, p.replicaReader, p.rbase+index+query), &feed); err != nil || len(feed.Plugins) != 2 {
			t.Fatal("mirror index", err, len(feed.Plugins))
		}
		for n, entry := range feed.Plugins {
			id := []string{dep, app}[n]
			path := "plugins/" + id + "/" + version + []string{".jar", ".zip"}[n]
			if entry.ID != id || entry.Version != version || !strings.HasPrefix(entry.URL, p.rbase+mirror+path+"?sha256="+crypt.Digest(files[path])) {
				t.Fatal("mirror selection", n, entry.ID, entry.Version)
			}
			if !bytes.Equal(jetBrainsRead(t, p.caFile, p.replicaReader, entry.URL), files[path]) {
				t.Fatal("mirrored bytes", path)
			}
		}
		return strings.TrimPrefix(feed.Plugins[1].URL, p.rbase)
	}
	oldURL := read("?build=IC-241.3", "1.9")
	currentURL := read("", "1.10")
	read("", "1.10")
	if conditional.Load() == 0 || other.Load() != 0 {
		t.Fatal("upstream validation or credential scope", conditional.Load(), other.Load())
	}
	oldDownloads := downloads.Load()
	if w := galleryRequest(p.rs, p.replicaReader, "GET", mirror+"plugins/"+app+"/5.jar?sha256="+strings.Repeat("0", 64), nil); w.Code != 404 || oldDownloads != downloads.Load() {
		t.Fatal("unadvertised path filled", w.Code)
	}
	const current = "plugins/" + app + "/1.10.zip"
	galleryDecide(t, p.rs, p.replica, "remote", current, files[current], "denied")
	if w := galleryRequest(p.rs, p.replicaReader, "GET", index, nil); w.Code != 200 || bytes.Contains(w.Body.Bytes(), []byte(app)) {
		t.Fatal("local denial still indexed", w.Code)
	}
	if w := galleryRequest(p.rs, p.replicaReader, "GET", currentURL, nil); w.Code != 403 {
		t.Fatal("cached denial", w.Code)
	}
	galleryDecide(t, p.rs, p.replica, "remote", current, files[current], "allowed")
	p.deny("team", current, crypt.Digest(files[current]))
	if w := galleryRequest(p.rs, p.replicaReader, "GET", currentURL, nil); w.Code != 404 {
		t.Fatal("withdrawn upstream URL", w.Code)
	}
	if w := galleryRequest(p.rs, p.replicaReader, "GET", oldURL, nil); w.Code != 200 {
		t.Fatal("separate build catalog lost", w.Code)
	}
	galleryGrant(t, p.rs, p.replica, "remote", "replica-consumer", false, false)
	if w := galleryRequest(p.rs, p.replicaReader, "GET", oldURL, nil); w.Code != 403 {
		t.Fatal("revoked mirror read", w.Code)
	}
}

// One pinned gallery served by a controllable TLS origin. The files use
// a sha256 XML attribute so the origin must receive a query-free path.
func jetBrainsControlledMirror(t *testing.T, review bool) (*replicationPair, []byte, string, string) {
	t.Helper()
	p, done := newReplicationPairOn(t, "remote-gallery", true, true)
	t.Cleanup(done)
	remote := store.Repository{Name: "remote", Mode: "proxy", Format: "jetbrains", Access: "restricted", RequireReview: review, Settings: store.RepositorySettings{
		Upstream: &upstream.Config{URL: p.base + "/source/", Networks: p.rs.PrivateUpstreamNetworks},
		Cache:    store.CacheSettings{FreshSeconds: 120, NegativeSeconds: 60, StaleSeconds: 600, RequireChecksum: true}}}
	mavenRepositories(t, p.rs, p.replica, remote)
	galleryGrant(t, p.rs, p.replica, "remote", "replica-consumer", true, false)
	raw := jetBrainsFixture(t, "dev.example.app", "1", "241", "", "", false)
	digest := crypt.Digest(raw)
	feed := `<plugins><plugin id="dev.example.app" version="1" url="` + p.base + `/source/files/app.jar" sha256="` + digest + `"><idea-version since-build="241"/></plugin></plugins>`
	return p, raw, feed, "/jetbrains/remote/plugins/dev.example.app/1.jar?sha256=" + digest
}

func TestJetBrainsProxyCacheFailureAndRecovery(t *testing.T) {
	p, raw, feed, link := jetBrainsControlledMirror(t, false)
	const index = "/jetbrains/remote/updatePlugins.xml"
	var mode, files, indices, unexpected atomic.Int32
	watch := func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" {
			unexpected.Add(1)
			w.WriteHeader(400)
			return true
		}
		switch r.URL.Path {
		case "/source/updatePlugins.xml":
			indices.Add(1)
			if mode.Load() == 6 {
				w.WriteHeader(503)
				return true
			}
			document := feed
			switch mode.Load() {
			case 3:
				document = strings.Replace(feed, `since-build="241"`, `since-build="240"`, 1)
			case 7:
				document = strings.Replace(feed, crypt.Digest(raw), strings.Repeat("0", 64), 1)
			}
			w.Write([]byte(document))
		case "/source/files/app.jar":
			files.Add(1)
			switch mode.Load() {
			case 0:
				w.WriteHeader(404)
			case 1:
				w.Write(append(bytes.Clone(raw), 0))
			case 2:
				w.Header().Set("Content-Length", "1048576")
				w.Write(raw[:len(raw)/2])
			case 5:
				w.WriteHeader(503)
			default:
				w.Write(raw)
			}
		default:
			unexpected.Add(1)
			w.WriteHeader(404)
		}
		return true
	}
	p.intercept.Store(&watch)
	read := func(path string, force bool, code int) []byte {
		t.Helper()
		var h []string
		if force {
			h = []string{"Cache-Control", "no-cache"}
		}
		w := galleryRequest(p.rs, p.replicaReader, "GET", path, nil, h...)
		if w.Code != code || code != 200 && bytes.Equal(w.Body.Bytes(), raw) {
			t.Fatalf("mode %d: want %d, got %d", mode.Load(), code, w.Code)
		}
		return w.Body.Bytes()
	}
	read(strings.Split(link, "?")[0], false, 400)
	read(link+"&build=bad", false, 400)
	read(link+"&build=241&build=242", false, 400)
	if indices.Load() != 0 {
		t.Fatal("invalid requests reached origin")
	}
	read(index, false, 200)
	read(link, false, 404)
	read(link, false, 404)
	if files.Load() != 1 || indices.Load() != 1 {
		t.Fatal("negative or index cache missed")
	}
	read(index, false, 404)
	for _, n := range []int32{1, 2, 3} {
		mode.Store(n)
		body := read(link, true, 502)
		if n == 1 && !bytes.Contains(body, []byte("upstream_integrity_failure")) {
			t.Fatal("digest error not classified")
		}
		state, err := p.rs.DB.Retrieval(t.Context(), p.replica, "remote", "plugins/dev.example.app/1.jar")
		if err != nil || state.State != "failed" || state.LastError == "" {
			t.Fatal(n, state.State, err)
		}
	}
	mode.Store(4)
	if !bytes.Equal(read(link, true, 200), raw) || !bytes.Equal(read(link, false, 200), raw) || files.Load() != 5 {
		t.Fatal("retry and cache hit", files.Load())
	}
	mode.Store(5)
	if !bytes.Equal(read(link, true, 200), raw) {
		t.Fatal("stale verified file under a current catalog")
	}
	mode.Store(6)
	read(link, true, 502)
	read(index, false, 502)
	if files.Load() != 6 {
		t.Fatal("archive requested under failed catalog")
	}
	mode.Store(7)
	read(index, true, 404)
	read(link, false, 409)
	if files.Load() != 6 || unexpected.Load() != 0 {
		t.Fatal("immutable file replaced or unexpected origin request")
	}
	mode.Store(4)
	if !bytes.Equal(read(link, true, 200), raw) {
		t.Fatal("recovery")
	}
}

func TestJetBrainsProxyReviewAndCatalogReplacement(t *testing.T) {
	p, raw, feed, link := jetBrainsControlledMirror(t, true)
	const index = "/jetbrains/remote/updatePlugins.xml"
	const path = "plugins/dev.example.app/1.jar"
	var replacing, changed atomic.Bool
	watch := func(w http.ResponseWriter, r *http.Request) bool {
		switch r.URL.Path {
		case "/source/updatePlugins.xml":
			document := feed
			if changed.Load() {
				document = strings.ReplaceAll(document, "dev.example.app", "dev.example.new")
			}
			w.Write([]byte(document))
		case "/source/files/app.jar":
			if replacing.CompareAndSwap(true, false) {
				changed.Store(true)
				response := galleryRequest(p.rs, p.replicaReader, "GET", index, nil, "Cache-Control", "no-cache")
				if response.Code != 404 {
					t.Errorf("unexpected refreshed index %d", response.Code)
				}
			}
			w.Write(raw)
		default:
			w.WriteHeader(404)
		}
		return true
	}
	p.intercept.Store(&watch)
	read := func(url string, code int, headers ...string) {
		t.Helper()
		w := galleryRequest(p.rs, p.replicaReader, "GET", url, nil, headers...)
		if code == http.StatusServiceUnavailable && !bytes.Contains(w.Body.Bytes(), []byte("source_configuration_changed")) {
			t.Fatal("expected catalog replacement response")
		}
		if w.Code != code || url == link && (code == 200) != bytes.Equal(raw, w.Body.Bytes()) {
			t.Fatal("want", code, "got", w.Code)
		}
	}
	read(index, 404)
	replacing.Store(true)
	// The shared ErrSourceChanged response asks the client to restart discovery.
	read(link, http.StatusServiceUnavailable)
	state, err := p.rs.DB.Retrieval(t.Context(), p.replica, "remote", path)
	if err != nil || state.State != "failed" || state.LastError != "upstream_jetbrains_binding_changed" {
		t.Fatal("published file after catalog replacement", state.State, state.LastError, err)
	}
	changed.Store(false)
	read(link, 403, "Cache-Control", "no-cache")
	read(index, 404)
	galleryDecide(t, p.rs, p.replica, "remote", path, raw, "allowed")
	read(index, 200)
	read(link, 200)
	galleryDecide(t, p.rs, p.replica, "remote", path, raw, "denied")
	read(index, 404)
	read(link, 403)
}
