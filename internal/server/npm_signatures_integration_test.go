//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
)

const npmPublicRegistry = "https://registry.npmjs.org/"

// npmRelay reads one document from registry.npmjs.org for a test origin,
// without failing the test from the origin's goroutine.
func npmRelay(raw, accept string) ([]byte, int, error) {
	request, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		return nil, 0, err
	}
	if accept != "" {
		request.Header.Set("Accept", accept)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 32<<20))
	return data, response.StatusCode, err
}

// forgeNPMSignature gives version target the first registry signature of
// version source: a well-formed signature over another message.
func forgeNPMSignature(data []byte, target, source string) []byte {
	var doc map[string]any
	if json.Unmarshal(data, &doc) != nil {
		return data
	}
	versions, _ := doc["versions"].(map[string]any)
	first := func(version string) map[string]any {
		pkg, _ := versions[version].(map[string]any)
		dist, _ := pkg["dist"].(map[string]any)
		signatures, _ := dist["signatures"].([]any)
		if len(signatures) == 0 {
			return nil
		}
		signature, _ := signatures[0].(map[string]any)
		return signature
	}
	forged, original := first(target), first(source)
	if forged == nil || original == nil {
		return data
	}
	forged["sig"] = original["sig"]
	encoded, err := json.Marshal(doc)
	if err != nil {
		return data
	}
	return encoded
}

// Stock npm audits registry signatures and provenance through a cratectl
// proxy of registry.npmjs.org. The proxy relays each version's registry
// signatures, serves npm's signing keys and each version's attestations
// bound to its tarball, and npm verifies them all. A proxy with the
// registry's keys pinned evaluates the signatures itself and withholds a
// version whose signature is forged. Through a group with a
// hosted member, npm reports the hosted package's missing signature, since
// cratectl does not sign. A forged signature an origin lists is relayed
// unchanged and npm reports it invalid; attestations an origin lists for
// another version are refused by cratectl, so npm cannot pass them.
func TestNPMProxyRelaysRegistrySignaturesAndProvenanceToStockNPM(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock node is required; integration never silently skips", err)
	}
	s, _, owner, admin := schemaServer(t)
	public := []string{"0.0.0.0/0", "::/0"}
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}

	// A loopback origin relays registry.npmjs.org with one change each: under
	// forged/ semver 7.8.6 lists 7.8.5's first registry signature, and under
	// misbound/ @sigstore/core 4.0.2's attestations are 4.0.1's.
	var originBase string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mode, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
		if mode != "forged" && mode != "misbound" {
			http.NotFound(w, r)
			return
		}
		// Clients escape a scoped name's slash in either case.
		decoded, err := url.PathUnescape(rest)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		target := npmPublicRegistry + rest
		if mode == "misbound" && decoded == "-/npm/v1/attestations/@sigstore/core@4.0.2" {
			target = npmPublicRegistry + "-/npm/v1/attestations/@sigstore%2fcore@4.0.1"
		}
		data, status, err := npmRelay(target, r.Header.Get("Accept"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		if status == http.StatusOK && (decoded == "semver" || decoded == "@sigstore/core") {
			if mode == "forged" && decoded == "semver" {
				data = forgeNPMSignature(data, "7.8.6", "7.8.5")
			}
			data = bytes.ReplaceAll(data, []byte(npmPublicRegistry), []byte(originBase+mode+"/"))
		}
		w.WriteHeader(status)
		_, _ = w.Write(data)
	}))
	defer origin.Close()
	originBase = origin.URL + "/"

	cache := store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}
	proxy := func(name, url string, networks []string) store.Repository {
		return store.Repository{Name: name, Format: "npm", Mode: "proxy", Access: "restricted",
			Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: url, Networks: networks}, Cache: cache}}
	}
	// The registry's signing keys, as it lists them, pin two more proxies.
	var registryKeys struct {
		Keys []struct {
			KeyID string `json:"keyid"`
			Key   string `json:"key"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(publicRead(t, npmPublicRegistry+"-/npm/v1/keys", ""), &registryKeys); err != nil || len(registryKeys.Keys) == 0 {
		t.Fatal("registry keys", err)
	}
	pinnedKeys := []store.NPMSignatureKey{}
	for _, k := range registryKeys.Keys {
		pinnedKeys = append(pinnedKeys, store.NPMSignatureKey{KeyID: k.KeyID, Key: k.Key})
	}
	pinned := func(r store.Repository) store.Repository {
		r.Settings.NPMSignatureKeys = pinnedKeys
		return r
	}
	mavenRepositories(t, s, admin, proxy("npmjs", npmPublicRegistry, public), proxy("forged", originBase+"forged/", s.PrivateUpstreamNetworks),
		proxy("misbound", originBase+"misbound/", s.PrivateUpstreamNetworks), store.Repository{Name: "local", Format: "npm", Mode: "hosted", Access: "restricted"},
		pinned(proxy("pinned-npmjs", npmPublicRegistry, public)), pinned(proxy("pinned-forged", originBase+"forged/", s.PrivateUpstreamNetworks)))
	hostedPinned, _ := json.Marshal(store.Repository{Name: "hosted-pinned", Format: "npm", Mode: "hosted", Access: "restricted", Settings: store.RepositorySettings{NPMSignatureKeys: pinnedKeys}})
	if w := mavenHTTP(t, s, owner, "POST", "/api/v1/repositories", string(hostedPinned)); w.Code != 400 {
		t.Fatal("a hosted repository accepted npm signature keys", w.Code, w.Body.String())
	}
	mavenRepositories(t, s, admin, store.Repository{Name: "all", Format: "npm", Mode: "group", Access: "restricted",
		Settings: store.RepositorySettings{Members: []string{"local", "npmjs"}}})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()

	private := t.TempDir()
	homes := 0
	// Each project has its own npm home, configuration and cache.
	project := func(repo string, dependencies map[string]string) func(args ...string) (string, error) {
		t.Helper()
		homes++
		home := filepath.Join(private, "home", strconv.Itoa(homes))
		dir := filepath.Join(private, "project", strconv.Itoa(homes))
		registry := s.PublicURL + "/npm/" + repo + "/"
		manifest, _ := json.Marshal(map[string]any{"name": "cratectl-signature-audit", "version": "1.0.0", "private": true, "dependencies": dependencies})
		rc := filepath.Join(home, ".npmrc")
		if os.MkdirAll(home, 0700) != nil || os.MkdirAll(dir, 0700) != nil || os.WriteFile(filepath.Join(dir, "package.json"), manifest, 0600) != nil ||
			os.WriteFile(rc, []byte("registry="+registry+"\n"+strings.TrimPrefix(registry, "http:")+":_authToken="+owner+"\nfund=false\naudit=false\nupdate-notifier=false\n"), 0600) != nil {
			t.Fatal("npm project", repo)
		}
		return func(args ...string) (string, error) {
			var out bytes.Buffer
			cmd := exec.Command(npm, append(args, "--userconfig", rc, "--cache", filepath.Join(home, "cache"))...)
			cmd.Env = []string{"PATH=" + filepath.Dir(npm) + ":" + filepath.Dir(node) + ":/usr/bin:/bin", "HOME=" + home, "NPM_CONFIG_UPDATE_NOTIFIER=false"}
			cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
			err := cmd.Run()
			return out.String(), err
		}
	}
	mustNPM := func(run func(args ...string) (string, error), args ...string) string {
		t.Helper()
		out, err := run(args...)
		if err != nil {
			t.Fatal("npm", args, err, out)
		}
		return out
	}

	// Through the proxy of registry.npmjs.org, every registry signature and
	// both packages' attestations verify.
	direct := project("npmjs", map[string]string{"semver": "7.8.6", "@sigstore/core": "4.0.2", "ms": "2.1.3"})
	version := mustNPM(direct, "--version")
	mustNPM(direct, "install")
	audit := mustNPM(direct, "audit", "signatures")
	for _, want := range []string{"audited 3 packages", "3 packages have verified registry signatures", "2 packages have verified attestations"} {
		if !strings.Contains(audit, want) {
			t.Fatal("npm audit signatures through the proxy", want, audit)
		}
	}
	t.Logf("stock npm %s through the proxy: %s", strings.TrimSpace(version), strings.Join(strings.Fields(audit), " "))

	// The relayed signatures are the registry's own; the attestations link is
	// this repository's.
	var upstreamDoc, served struct {
		Versions map[string]struct {
			Dist struct {
				Signatures   []map[string]string `json:"signatures"`
				Attestations struct {
					URL string `json:"url"`
				} `json:"attestations"`
			} `json:"dist"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(publicRead(t, npmPublicRegistry+"semver", "application/json"), &upstreamDoc); err != nil {
		t.Fatal(err)
	}
	if w := nugetHTTP(t, s, owner, http.MethodGet, "/npm/npmjs/semver", nil, ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &served) != nil {
		t.Fatal("served packument", w.Code)
	}
	relayed, listed := served.Versions["7.8.6"].Dist, upstreamDoc.Versions["7.8.6"].Dist
	encodedRelayed, _ := json.Marshal(relayed.Signatures)
	encodedListed, _ := json.Marshal(listed.Signatures)
	if len(listed.Signatures) == 0 || !bytes.Equal(encodedRelayed, encodedListed) || relayed.Attestations.URL != s.PublicURL+"/npm/npmjs/-/npm/v1/attestations/semver@7.8.6" {
		t.Fatal("relayed dist", string(encodedRelayed), string(encodedListed), relayed.Attestations.URL)
	}
	if w := nugetHTTP(t, s, owner, http.MethodGet, "/npm/npmjs/-/npm/v1/attestations/ms@2.1.3", nil, ""); w.Code != 404 {
		t.Fatal("attestations for a version that lists none", w.Code, w.Body.String())
	}
	if w := nugetHTTP(t, s, owner, http.MethodGet, "/npm/local/-/npm/v1/keys", nil, ""); w.Code != 404 || !strings.Contains(w.Body.String(), "npm_signatures_unavailable") {
		t.Fatal("a hosted repository offered signing keys", w.Code, w.Body.String())
	}

	// A hosted package through a group whose proxy member provides keys has
	// no registry signature, and npm says so.
	unsigned := filepath.Join(private, "unsigned")
	manifest, _ := json.Marshal(map[string]any{"name": "cratectl-unsigned", "version": "1.0.0", "main": "index.js", "license": "MIT", "description": "cratectl signature audit fixture"})
	if os.MkdirAll(unsigned, 0700) != nil || os.WriteFile(filepath.Join(unsigned, "package.json"), manifest, 0600) != nil ||
		os.WriteFile(filepath.Join(unsigned, "index.js"), []byte("module.exports = 1;\n"), 0600) != nil {
		t.Fatal("hosted package source")
	}
	publisher := project("local", nil)
	if out, err := publisher("publish", unsigned); err != nil {
		t.Fatal("npm publish", err, out)
	}
	grouped := project("all", map[string]string{"cratectl-unsigned": "1.0.0", "semver": "7.8.6"})
	mustNPM(grouped, "install")
	audit, err = grouped("audit", "signatures")
	if err == nil || !strings.Contains(audit, "1 package has a missing registry signature but the registry is providing signing keys") ||
		!strings.Contains(audit, "cratectl-unsigned@1.0.0") || !strings.Contains(audit, "1 package has a verified registry signature") ||
		!strings.Contains(audit, "1 package has a verified attestation") {
		t.Fatal("npm audit signatures through the group", err, audit)
	}

	// cratectl relays a forged registry signature unchanged; npm finds it.
	forged := project("forged", map[string]string{"semver": "7.8.6"})
	mustNPM(forged, "install")
	audit, err = forged("audit", "signatures")
	if err == nil || !strings.Contains(audit, "1 package has an invalid registry signature") || !strings.Contains(audit, "semver@7.8.6") {
		t.Fatal("npm audit signatures accepted a forged registry signature", err, audit)
	}

	// With pinned registry keys, cratectl itself evaluates registry
	// signatures: a version whose signatures all verify is offered, one with
	// a forged signature is not, and the tags follow.
	pinnedNPMjs := project("pinned-npmjs", map[string]string{"semver": "7.8.6"})
	mustNPM(pinnedNPMjs, "install")
	var pinnedDoc struct {
		Versions map[string]json.RawMessage `json:"versions"`
		Tags     map[string]string          `json:"dist-tags"`
	}
	if w := nugetHTTP(t, s, owner, http.MethodGet, "/npm/pinned-forged/semver", nil, ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &pinnedDoc) != nil ||
		pinnedDoc.Versions["7.8.5"] == nil || pinnedDoc.Versions["7.8.6"] != nil || pinnedDoc.Tags["latest"] == "7.8.6" {
		t.Fatal("a forged registry signature was offered under pinned keys", w.Code)
	}
	if out, err := project("pinned-forged", map[string]string{"semver": "7.8.6"})("install"); err == nil {
		t.Fatal("installed a version with a forged signature under pinned keys", out)
	}
	mustNPM(project("pinned-forged", map[string]string{"semver": "7.8.5"}), "install")

	// Attestations bound to another version are refused before they are
	// kept, so npm cannot verify the version's provenance.
	misbound := project("misbound", map[string]string{"@sigstore/core": "4.0.2"})
	mustNPM(misbound, "install")
	refused := nugetHTTP(t, s, owner, http.MethodGet, "/npm/misbound/-/npm/v1/attestations/@sigstore%2fcore@4.0.2", nil, "")
	if refused.Code < 400 || bytes.Contains(refused.Body.Bytes(), []byte("dsseEnvelope")) {
		t.Fatal("attestations for another version were served", refused.Code, refused.Body.String())
	}
	audit, err = misbound("audit", "signatures")
	if err == nil || strings.Contains(audit, "verified attestation") {
		t.Fatal("npm verified attestations bound to another version", err, audit)
	}
	t.Logf("misbound attestations: cratectl answered %d %s; npm: %s", refused.Code, strings.TrimSpace(refused.Body.String()), strings.Join(strings.Fields(audit), " "))
}
