//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
	"bytes"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

func pluginProxy(t *testing.T, p *replicationPair, name, url, credential string, review bool, stale int) {
	t.Helper()
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: name, Mode: "proxy", Access: "restricted", Format: store.AgentPluginsFormat, RequireReview: review, Settings: store.RepositorySettings{
		Upstream: &upstream.Config{URL: url, Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: credential},
		Cache:    store.CacheSettings{FreshSeconds: 120, NegativeSeconds: 60, StaleSeconds: stale}}})
	galleryGrant(t, p.rs, p.replica, name, "replica-consumer", true, false)
}

// codexArchive holds a descriptor for Codex only, so Claude's marketplace
// keeps listing the release before it.
func codexArchive(t *testing.T, name, version string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	f, err := z.Create(".codex-plugin/plugin.json")
	if err == nil {
		_, err = f.Write([]byte(`{"name":"` + name + `","version":"` + version + `","description":"Codex only"}`))
	}
	if err != nil || z.Close() != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A proxy in one installation mirrors a restricted marketplace of another.
// It rewrites every link to itself, finds a harness's older release, carries
// only its own credential upstream, and follows local and remote denials.
func TestAgentPluginPrivateMarketplaceProxy(t *testing.T) {
	p, done := newReplicationPairOn(t, "plugin-mirror", true, true)
	defer done()
	const origin, mirror = "/artifactory/team/", "/artifactory/remote/"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "team", Access: "restricted", Format: store.AgentPluginsFormat})
	reader := galleryToken(t, p.ownerDSN, p.source.Tenant, "origin-reader", "reader")
	galleryGrant(t, p.s, p.source, "team", "origin-reader", true, false)
	p.rs.UpstreamCredentials[p.replica.Tenant+"/private-market"] = UpstreamCredential{AllowedURL: p.base + origin, Value: reader}
	files, _ := pluginFixtures(t)
	const claude, codex = "notes/1.10.0/notes-1.10.0.zip", "notes/1.11.0/notes-1.11.0.zip"
	files[codex] = codexArchive(t, "notes", "1.11.0")
	for path, data := range files {
		if w := galleryRequest(p.s, p.sourceOwner, "PUT", origin+path, data); w.Code != 201 {
			t.Fatal("upload", path, w.Code)
		}
	}
	var downloads, foreign atomic.Int32
	watch := func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasPrefix(r.URL.Path, origin) || r.Header.Get("Authorization") != "Bearer "+reader {
			foreign.Add(1)
			w.WriteHeader(403)
			return true
		}
		if strings.HasSuffix(r.URL.Path, ".zip") {
			downloads.Add(1)
		}
		return false
	}
	p.intercept.Store(&watch)
	pluginProxy(t, p, "remote", p.base+origin, "private-market", false, 0)
	galleryGrant(t, p.rs, p.replica, "remote", "replica-consumer", false, false)
	get := func(code int, path string, headers ...string) []byte {
		t.Helper()
		w := galleryRequest(p.rs, p.replicaReader, "GET", path, nil, headers...)
		if w.Code != code {
			t.Fatal("GET", path, w.Code, code, w.Body.String())
		}
		return w.Body.Bytes()
	}
	get(403, mirror+"marketplace.json")
	galleryGrant(t, p.rs, p.replica, "remote", "replica-consumer", true, false)
	if w := galleryRequest(p.rs, p.replicaAdmin, "PUT", mirror+claude, files[claude]); w.Code != 405 {
		t.Fatal("a proxy accepted a publication", w.Code)
	}
	market := func(document string, want map[string]string) {
		t.Helper()
		for _, item := range readMarket(t, get(200, mirror+document, "Cache-Control", "no-cache"), len(want)) {
			path := item.Path()
			if want[item.Name] != item.Version || item.Source.URL != p.rbase+mirror+path+"?sha256="+crypt.Digest(files[path]) {
				t.Fatal(document, item)
			}
			if got := get(200, strings.TrimPrefix(item.Source.URL, p.rbase)); !bytes.Equal(got, files[path]) {
				t.Fatal("mirrored bytes", path)
			}
		}
	}
	market("marketplace.json", map[string]string{"base": "1.10.0", "notes": "1.11.0"})
	// The unified document lists only 1.11.0; Claude's still offers 1.10.0.
	market("claude-marketplace.json", map[string]string{"base": "1.10.0", "notes": "1.10.0"})
	market("codex-marketplace.json", map[string]string{"notes": "1.11.0"})
	if folder := get(200, "/artifactory/api/storage/remote/notes"); !bytes.Contains(folder, []byte("/1.10.0")) || !bytes.Contains(folder, []byte("/1.11.0")) || bytes.Contains(folder, []byte("/1.9.0")) {
		t.Fatal("folder listing", string(folder))
	}
	before := downloads.Load()
	get(404, mirror+"notes/1.9.0/notes-1.9.0.zip")
	get(409, mirror+claude+"?sha256="+strings.Repeat("0", 64))
	if downloads.Load() != before || foreign.Load() != 0 {
		t.Fatal("an unlisted or misaddressed release reached the origin", downloads.Load(), foreign.Load())
	}
	galleryDecide(t, p.rs, p.replica, "remote", codex, files[codex], "denied")
	market("marketplace.json", map[string]string{"base": "1.10.0"})
	get(403, mirror+codex)
	galleryDecide(t, p.rs, p.replica, "remote", codex, files[codex], "allowed")
	market("marketplace.json", map[string]string{"base": "1.10.0", "notes": "1.11.0"})
	p.deny("team", codex, crypt.Digest(files[codex]))
	market("marketplace.json", map[string]string{"base": "1.10.0", "notes": "1.10.0"})
	get(404, mirror+codex, "Cache-Control", "no-cache")
	if err := store.Revoke(t.Context(), p.replicaDSN, p.replicaReader); err != nil {
		t.Fatal(err)
	}
	get(401, mirror+claude)
}

// A controlled origin interrupts, corrupts, changes and withdraws a listed
// archive. Nothing unverified is stored or served, review holds each new
// digest, and a verified copy serves an archive outage only within its stale
// window and under a current marketplace.
func TestAgentPluginProxyReviewAndRecovery(t *testing.T) {
	p, done := newReplicationPairOn(t, "plugin-recovery", true, true)
	defer done()
	raw := pluginArchive(t, "notes", "1.0.0", "Team notes")
	other := pluginArchive(t, "notes", "1.0.0", "Changed notes")
	const path = "notes/1.0.0/notes-1.0.0.zip"
	const mirror = "/artifactory/reviewed/"
	link := mirror + path + "?sha256=" + crypt.Digest(raw)
	document := func(description string, data []byte) string {
		return `{"name":"origin","plugins":[{"name":"notes","version":"1.0.0","description":"` + description + `","source":{"source":"url","url":"` + p.base + `/origin/files/notes.zip?sha256=` + crypt.Digest(data) + `"}}]}`
	}
	var feed atomic.Value
	var mode, transfers atomic.Int32
	feed.Store(document("Team notes", raw))
	watch := func(w http.ResponseWriter, r *http.Request) bool {
		switch r.URL.Path {
		case "/origin/marketplace.json":
			if mode.Load() == 9 {
				w.WriteHeader(503)
				return true
			}
			w.Write([]byte(feed.Load().(string)))
		case "/origin/files/notes.zip":
			transfers.Add(1)
			switch mode.Load() {
			case 1:
				w.Write(append(bytes.Clone(raw), 0))
			case 2:
				w.Header().Set("Content-Length", "1048576")
				w.Write(raw[:len(raw)/2])
			case 3:
				w.WriteHeader(503)
			default:
				w.Write(raw)
			}
		default:
			w.WriteHeader(404)
		}
		return true
	}
	p.intercept.Store(&watch)
	pluginProxy(t, p, "reviewed", p.base+"/origin/", "", true, 600)
	get := func(code int, url string, force bool) []byte {
		t.Helper()
		var headers []string
		if force {
			headers = []string{"Cache-Control", "no-cache"}
		}
		w := galleryRequest(p.rs, p.replicaReader, "GET", url, nil, headers...)
		if w.Code != code || code != 200 && bytes.Contains(w.Body.Bytes(), raw) {
			t.Fatalf("mode %d: GET %s: %d, want %d: %s", mode.Load(), url, w.Code, code, w.Body.String())
		}
		return w.Body.Bytes()
	}
	readMarket(t, get(200, mirror+"marketplace.json", false), 0)
	for n := int32(1); n <= 3; n++ {
		mode.Store(n)
		get(502, link, true)
		state, err := p.rs.DB.Retrieval(t.Context(), p.replica, "reviewed", path)
		if err != nil || state.State != "failed" || n == 1 && state.LastError != "upstream_integrity_failure" {
			t.Fatal("failed transfer", n, state.State, state.LastError, err)
		}
	}
	// A listing that describes the archive wrongly is refused with it.
	mode.Store(0)
	feed.Store(document("Another description", raw))
	get(200, mirror+"marketplace.json", true)
	get(502, link, true)
	if state, err := p.rs.DB.Retrieval(t.Context(), p.replica, "reviewed", path); err != nil || state.LastError != "upstream_agent_plugin_binding_changed" {
		t.Fatal("misdescribed archive", state.LastError, err)
	}
	feed.Store(document("Team notes", raw))
	get(200, mirror+"marketplace.json", true)
	get(403, link, true)
	readMarket(t, get(200, mirror+"marketplace.json", false), 0)
	galleryDecide(t, p.rs, p.replica, "reviewed", path, raw, "allowed")
	if item := readMarket(t, get(200, mirror+"marketplace.json", false), 1)[0]; item.Source.URL != p.rbase+link {
		t.Fatal("approved link", item.Source.URL)
	}
	if !bytes.Equal(get(200, link, false), raw) || !bytes.Equal(get(200, mirror+path, false), raw) {
		t.Fatal("approved bytes")
	}
	mode.Store(3)
	if !bytes.Equal(get(200, link, true), raw) {
		t.Fatal("a verified copy during an archive outage")
	}
	mode.Store(9)
	get(502, link, true)
	get(502, mirror+"marketplace.json", true)
	mode.Store(0)
	// Another digest under the same version never replaces the first.
	feed.Store(document("Changed notes", other))
	readMarket(t, get(200, mirror+"marketplace.json", true), 0)
	get(409, link, true)
	feed.Store(document("Team notes", raw))
	// The failed transfer above hides the listing until its retry window
	// ends or the archive is read again.
	readMarket(t, get(200, mirror+"marketplace.json", true), 0)
	if !bytes.Equal(get(200, link, true), raw) {
		t.Fatal("recovery")
	}
	readMarket(t, get(200, mirror+"marketplace.json", false), 1)
	feed.Store(strings.Replace(document("Team notes", raw), `"source":"url"`, `"source":"github"`, 1))
	get(502, mirror+"marketplace.json", true)
	feed.Store(`{"name":"origin","plugins":[]}`)
	readMarket(t, get(200, mirror+"marketplace.json", true), 0)
	get(404, link, false)
}
