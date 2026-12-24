//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/composer"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

func TestComposerProxyBindsStrongCatalogAndSeparateDownloadAuthority(t *testing.T) {
	composerCLI, err := exec.LookPath("composer")
	if err != nil {
		t.Fatal("stock composer is required; integration never silently skips", err)
	}
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal("stock php is required; integration never silently skips", err)
	}
	s, database, token, admin := schemaServer(t)
	networks := []string{"127.0.0.1/32"}
	s.PrivateUpstreamNetworks = networks
	ctx := context.Background()
	const repo = "cratectl-composer-proxy"
	const packages = "/cratectl-composer-packages/"
	const downloads = "/cratectl-composer-archives/"
	const root = "/composer/" + repo + "/"
	const index = "p2/cratectl/composer-app.json"
	coordinate := composer.Coordinate{Name: "cratectl/composer-app", Version: "1.2.3"}
	archive := composerFixture(t, "Owned original Composer origin ZIP.")
	replacement := composerFixture(t, "Owned different Composer origin ZIP.")
	digest := crypt.Digest(archive)
	locator := coordinate.Path() + "?sha256=" + digest
	path := store.ComposerProxyArchivePath(coordinate, digest)
	indexCredential, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	archiveCredential, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	const actor = "cratectl-composer-proxy-reader"
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, actor, "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	authority := "http://" + listener.Addr().String()
	// The origin's listener also serves cratectl, so stock Composer can reach
	// a group over plain HTTP on the owned port.
	s.PublicURL = authority
	var mode atomic.Int32
	var metadataReads, archiveReads, foreignReads, emptyReads atomic.Int64
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/composer/") {
			s.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "max-age=120")
		switch r.URL.Path {
		case "/empty/" + index:
			emptyReads.Add(1)
			w.WriteHeader(404)
		case packages + index:
			metadataReads.Add(1)
			if r.Header.Get("Authorization") != "Bearer "+indexCredential {
				foreignReads.Add(1)
				w.WriteHeader(401)
				return
			}
			location := authority + downloads + "app.zip"
			if mode.Load() == 1 {
				location = authority + "/cratectl-composer-unapproved/app.zip"
			}
			requires := "^2.4"
			if mode.Load() == 2 {
				requires = "^9.9"
			}
			dist := map[string]string{"type": "zip", "url": location, "sha256": digest, "shasum": crypt.SHA1(archive)}
			if mode.Load() == 4 {
				delete(dist, "sha256")
			}
			if mode.Load() == 5 {
				w.Header().Set("Cache-Control", "no-cache")
			}
			version := map[string]any{"name": coordinate.Name, "version": coordinate.Version, "type": "library", "require": map[string]string{
				"cratectl/composer-lib": requires,
			}, "autoload": map[string]any{"psr-4": map[string]string{`Cratectl\`: "src/"}}, "dist": dist}
			_ = json.NewEncoder(w).Encode(map[string]any{"packages": map[string]any{coordinate.Name: []any{version}}})
		case downloads + "app.zip":
			archiveReads.Add(1)
			if r.Header.Get("Authorization") != "Bearer "+archiveCredential {
				foreignReads.Add(1)
				w.WriteHeader(401)
				return
			}
			data := archive
			if mode.Load() == 3 {
				data = replacement
			}
			_, _ = w.Write(data)
		default:
			foreignReads.Add(1)
			w.WriteHeader(404)
		}
	})}}
	origin.Start()
	defer origin.Close()
	indexConfig := upstream.Config{URL: authority + packages, Networks: networks, CredentialRef: "cratectl-composer-index"}
	archiveConfig := upstream.Config{URL: authority + downloads, Networks: networks, CredentialRef: "cratectl-composer-archive"}
	s.UpstreamCredentials[admin.Tenant+"/"+indexConfig.CredentialRef] = UpstreamCredential{Value: indexCredential, AllowedURL: indexConfig.URL}
	s.UpstreamCredentials[admin.Tenant+"/"+archiveConfig.CredentialRef] = UpstreamCredential{Value: archiveCredential, AllowedURL: archiveConfig.URL}
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: "composer", Mode: "proxy", Access: "restricted", RequireReview: true,
		Settings: store.RepositorySettings{Upstream: &indexConfig, DownloadSources: []upstream.Config{archiveConfig},
			Cache: store.CacheSettings{FreshSeconds: 120, NegativeSeconds: 30}}})
	request := func(server *Server, credential, target string, want int, force bool) *httptest.ResponseRecorder {
		t.Helper()
		var headers []string
		if force {
			headers = []string{"Cache-Control", "no-cache"}
		}
		w := nugetHTTP(t, server, credential, "GET", root+target, nil, "", headers...)
		if w.Code != want {
			t.Fatalf("Composer proxy %s returned %d, expected %d: %.300s", target, w.Code, want, w.Body.String())
		}
		return w
	}
	request(s, reader, index, 403, false)
	if metadataReads.Load()+archiveReads.Load() != 0 {
		t.Fatal("denied Composer reader contacted the upstream")
	}
	api := lifecycleHTTP(t, s, token)
	if w := api("PUT", "/api/v1/repositories/"+repo+"/grants", map[string]any{"actor": actor, "read": true}, "cratectl-composer-proxy-grant"); w.Code != 200 {
		t.Fatal("grant Composer proxy reader", w.Code, w.Body.String())
	}
	const query = "search.json?q=composer-app"
	if got := request(s, reader, query, 200, false).Body.String(); got != `{"results":[],"total":0}` || metadataReads.Load()+archiveReads.Load() != 0 {
		t.Fatal("cold discovery must stay local", got)
	}
	request(s, reader, index, 404, false)
	request(s, reader, coordinate.Path(), 400, false)
	request(s, reader, coordinate.Path()+"?sha256="+crypt.Digest(replacement), 409, false)
	request(s, reader, locator, 403, false)
	decide := func(decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, repo, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	discover := func(visible bool) {
		t.Helper()
		before := metadataReads.Load() + archiveReads.Load()
		got := request(New(s.DB, s.Blobs, s.PublicURL), reader, query, 200, false).Body.String()
		if strings.Contains(got, coordinate.Name) != visible || before != metadataReads.Load()+archiveReads.Load() {
			t.Fatal("discovery lost current policy or contacted origin", got)
		}
	}
	discover(false)
	decide("allowed")
	discover(true)
	w := request(s, reader, index, 200, false)
	if !strings.Contains(w.Body.String(), s.PublicURL+root+locator) || strings.Contains(w.Body.String(), authority+downloads) {
		t.Fatal("Composer metadata did not rebind the distribution to the local digest-pinned route")
	}
	if first := request(s, reader, locator, 200, false); !bytes.Equal(first.Body.Bytes(), archive) {
		t.Fatal("Composer proxy returned different bytes")
	}
	if warm := request(New(s.DB, s.Blobs, s.PublicURL), reader, locator, 200, false); !bytes.Equal(warm.Body.Bytes(), archive) ||
		metadataReads.Load() != 1 || archiveReads.Load() != 1 {
		t.Fatal("cached Composer archive did not survive restart without upstream traffic")
	}
	decide("denied")
	discover(false)
	request(s, reader, index, 404, false)
	request(s, reader, locator, 403, false)
	decide("allowed")

	// A group may list the proxy. composer-lib, which a hosted
	// member holds, comes from it; composer-app, which no hosted member
	// holds, comes through the proxy member with its distribution pinned
	// through the group, and stock Composer installs both.
	const local, mix, pinnedMix = "cratectl-composer-local", "cratectl-composer-mix", "cratectl-composer-pinned"
	mavenRepositories(t, s, admin, store.Repository{Name: local, Format: "composer", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, s, admin,
		store.Repository{Name: mix, Format: "composer", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{repo, local}}},
		store.Repository{Name: pinnedMix, Format: "composer", Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{repo, local}, NamespaceOwners: map[string]string{"cratectl/composer-app/": local}}})
	library := composerArchive(t, "cratectl/composer-lib", "2.4.0", "", "Owned local library.\n")
	if w := nugetHTTP(t, s, token, "PUT", "/composer/"+local+"/dist/cratectl/composer-lib/2.4.0.zip", library, "application/zip"); w.Code != 201 {
		t.Fatal("publish composer-lib to the hosted member", w.Code, w.Body.String())
	}
	group := func(name, target string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := nugetHTTP(t, s, reader, "GET", "/composer/"+name+"/"+target, nil, "")
		if w.Code != want {
			t.Fatalf("Composer group %s %s returned %d, expected %d: %.300s", name, target, w.Code, want, w.Body.String())
		}
		return w
	}
	if body := group(mix, index, 200).Body.String(); !strings.Contains(body, s.PublicURL+"/composer/"+mix+"/"+locator) || strings.Contains(body, root) {
		t.Fatal("the group did not pin the proxy's distribution through the group", body)
	}
	if !bytes.Equal(group(mix, locator, 200).Body.Bytes(), archive) {
		t.Fatal("the group served other bytes for the proxy's distribution")
	}
	if !strings.Contains(group(mix, "p2/cratectl/composer-lib.json", 200).Body.String(), `"2.4.0"`) {
		t.Fatal("the group did not serve the hosted member's composer-lib")
	}
	project, _ := json.Marshal(map[string]any{"name": "cratectl/group-consumer", "require": map[string]string{"cratectl/composer-app": "1.2.3"},
		"repositories": []any{map[string]string{"type": "composer", "url": s.PublicURL + "/composer/" + mix + "/"}, map[string]bool{"packagist.org": false}},
		"config":       map[string]any{"preferred-install": "dist", "allow-plugins": false, "secure-http": false}})
	consumer := t.TempDir()
	if err := os.WriteFile(filepath.Join(consumer, "composer.json"), project, 0600); err != nil {
		t.Fatal(err)
	}
	auth, _ := json.Marshal(map[string]any{"http-basic": map[string]any{strings.TrimPrefix(authority, "http://"): map[string]string{"username": "token", "password": reader}}})
	var out bytes.Buffer
	cmd := exec.Command(php, composerCLI, "--no-interaction", "--no-ansi", "--no-scripts", "--no-plugins", "update", "--prefer-dist", "--no-progress", "--no-autoloader")
	cmd.Dir, cmd.Stdout, cmd.Stderr = consumer, &out, &out
	cmd.Env = []string{"PATH=" + filepath.Dir(php) + ":/usr/bin:/bin", "HOME=" + consumer, "COMPOSER_HOME=" + filepath.Join(consumer, "home"),
		"COMPOSER_CACHE_DIR=" + filepath.Join(consumer, "cache"), "COMPOSER_NO_INTERACTION=1", "COMPOSER_AUTH=" + string(auth), "NO_PROXY=*", "no_proxy=*"}
	if list := group(mix, "list.json?filter=cratectl/*", 200).Body.String(); list != `{"packageNames":["cratectl/composer-app","cratectl/composer-lib"]}` {
		t.Fatal("mixed group discovery", list)
	}
	if got := group(pinnedMix, query, 200).Body.String(); got != `{"results":[],"total":0}` {
		t.Fatal("namespace confinement", got)
	}
	limited := New(s.DB, s.Blobs, s.PublicURL)
	limited.NativeVersionLimit = 1
	if w := nugetHTTP(t, limited, reader, "GET", "/composer/"+mix+"/list.json", nil, ""); w.Code != 503 || strings.Contains(w.Body.String(), coordinate.Name) {
		t.Fatal("version budget returned a partial list", w.Code)
	}
	limited.NativeVersionLimit = 100
	limited.NativeMetadataBytes = 10
	if w := nugetHTTP(t, limited, reader, "GET", "/composer/"+mix+"/"+query, nil, ""); w.Code != 503 || strings.Contains(w.Body.String(), coordinate.Name) {
		t.Fatal("metadata budget returned partial search", w.Code)
	}
	search := exec.Command(php, composerCLI, "--no-interaction", "--no-ansi", "--no-scripts", "--no-plugins", "search", "--format=json", "--type=library", "cratectl/composer")
	search.Dir, search.Env = consumer, cmd.Env
	raw, err := search.Output()
	var found []composerSearchResult
	if err != nil || json.Unmarshal(raw, &found) != nil || len(found) != 2 {
		t.Fatal("stock Composer mixed search", err, len(found))
	}
	for n, name := range []string{"cratectl/composer-app", "cratectl/composer-lib"} {
		if found[n].Name != name || found[n].URL != s.PublicURL+"/composer/"+mix+"/p2/"+name+".json" {
			t.Fatal("stock search exposed the wrong package or member address", found[n])
		}
	}
	if err := cmd.Run(); err != nil {
		t.Fatal("stock composer through the mixed group", err, out.String())
	}
	app, _ := os.ReadFile(filepath.Join(consumer, "vendor", "cratectl", "composer-app", "src", "owned.php"))
	lib, _ := os.ReadFile(filepath.Join(consumer, "vendor", "cratectl", "composer-lib", "src", "owned.txt"))
	if string(app) != "Owned original Composer origin ZIP." || string(lib) != "Owned local library.\n" {
		t.Fatal("stock composer installed other content through the mixed group", string(app), string(lib), out.String())
	}
	// A namespace owner pinning composer-app to the hosted member confines it
	// there: the group never falls through to the proxy for it.
	group(pinnedMix, index, 404)
	group(pinnedMix, locator, 404)

	// The lower mirror can appear only after a fresh absence from the
	// earlier mirror. Discovery itself must never go to the origin.
	const earlier, ordered = "composer-earlier", "composer-ordered"
	emptyIndex := upstream.Config{URL: authority + "/empty/", Networks: networks}
	mavenRepositories(t, s, admin, store.Repository{Name: earlier, Format: "composer", Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{Upstream: &emptyIndex, DownloadSources: []upstream.Config{archiveConfig}, Cache: store.CacheSettings{FreshSeconds: 120, NegativeSeconds: 30}}})
	mavenRepositories(t, s, admin, store.Repository{Name: ordered, Format: "composer", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{earlier, repo}}})
	assertOrdered := func(visible bool) {
		t.Helper()
		got := group(ordered, query, 200).Body.String()
		if strings.Contains(got, coordinate.Name) != visible {
			t.Fatal("ordered proxy search", got)
		}
	}
	expire := func(member string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `UPDATE cratectl.retrievals SET fresh_until=clock_timestamp()-interval '1 second' WHERE repository=$1 AND path=$2`, member, store.ComposerCatalogPath(coordinate.Name, false))
			if err == nil && tag.RowsAffected() != 1 {
				return fmt.Errorf("missing cached catalog for %s", member)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	assertOrdered(false)
	if emptyReads.Load() != 0 {
		t.Fatal("search contacted the earlier origin")
	}
	group(earlier, index, 404)
	assertOrdered(true)
	expire(earlier)
	assertOrdered(false)
	if emptyReads.Load() != 1 {
		t.Fatal("unexpected negative catalog traffic", emptyReads.Load())
	}
	expire(repo)
	discover(false)
	request(s, reader, index, 200, false)
	discover(true)

	// A denied hosted publication reserves the entire identity,
	// including against a fresh proxy archive.
	private := composerFixture(t, "New private owner")
	if w := nugetHTTP(t, s, token, "PUT", "/composer/"+local+"/"+coordinate.Path(), private, "application/zip"); w.Code != 201 {
		t.Fatal("hosted publication", w.Code)
	}
	if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, admin, local, coordinate.Path(), crypt.Digest(private), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := group(mix, query, 200).Body.String(); got != `{"results":[],"total":0}` {
		t.Fatal("withheld hosted owner exposed cached proxy", got)
	}
	discover(true)
	mode.Store(1)
	request(s, reader, index, 502, true)
	if archiveReads.Load() != 1 || foreignReads.Load() != 0 {
		t.Fatal("Composer metadata escaped the separate archive authority")
	}
	mode.Store(2)
	request(s, reader, index, 404, true)
	discover(false)
	request(s, reader, locator, 409, false)
	mode.Store(5)
	request(s, reader, index, 200, true)
	request(s, reader, locator, 200, false)
	mode.Store(3)
	request(s, reader, locator, 502, true)
	discover(false)
	state, err := s.DB.Retrieval(ctx, admin, repo, path)
	if err != nil || state.State != "failed" || state.LastError != "upstream_integrity_failure" {
		t.Fatal("Composer proxy did not retain the rejected checksum outcome", state.State, state.LastError, err)
	}
	if retained, err := s.DB.ArtifactForPublication(ctx, admin, repo, path); err != nil || retained.Digest != digest {
		t.Fatal("Composer proxy replaced the retained correct archive", err)
	}
	mode.Store(4)
	request(s, reader, index, 404, true)
	request(s, reader, locator, 404, false)
}

// A Composer origin that, like packagist.org's GitHub archives, lists a
// distribution with an empty shasum and a commit reference but no SHA-256,
// and redirects the archive URL to another host, as GitHub's API does to
// codeload. A proxy offers such a version only with first-fetch pins. Stock
// Composer then installs it through the proxy and through a group of it, the
// archive pinned to the bytes its first fetch cached: changed upstream bytes
// are refused while the cached archive is retained, and denying the pinned
// digest withholds the version until the denial is lifted.
func TestComposerProxyPinsChecksumlessDistributionsAtFirstFetch(t *testing.T) {
	composerCLI, err := exec.LookPath("composer")
	if err != nil {
		t.Fatal("stock composer is required; integration never silently skips", err)
	}
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal("stock php is required; integration never silently skips", err)
	}
	s, database, _, admin := schemaServer(t)
	networks := []string{"127.0.0.1/32"}
	s.PrivateUpstreamNetworks = networks
	ctx := context.Background()
	const name, version, commit = "cratectl/pinned-lib", "1.4.0", "0123456789abcdef0123456789abcdef01234567"
	const packages, api, codeload = "/pinned-packages/", "/pinned-api/", "/pinned-codeload/"
	const off, on, group = "composer-pins-off", "composer-pins-on", "composer-pins-group"
	coordinate := composer.Coordinate{Name: name, Version: version}
	zipOf := func(payload string) []byte {
		t.Helper()
		manifest, _ := json.Marshal(map[string]any{"name": name, "type": "library", "autoload": map[string]any{"psr-4": map[string]string{`Cratectl\Pinned\`: "src/"}}})
		var buffer bytes.Buffer
		archive := zip.NewWriter(&buffer)
		for path, body := range map[string][]byte{"cratectl-pinned-lib-0123456/composer.json": manifest, "cratectl-pinned-lib-0123456/src/owned.txt": []byte(payload)} {
			w, err := archive.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(body); err != nil {
				t.Fatal(err)
			}
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		return buffer.Bytes()
	}
	original, changed := zipOf("first fetched bytes"), zipOf("regenerated bytes")
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "composer-pins-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	authority := "http://" + listener.Addr().String()
	s.PublicURL = authority
	source := authority + api + "repos/cratectl/pinned-lib/zipball/" + commit
	var regenerated atomic.Bool
	var archiveReads atomic.Int64
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/composer/") {
			s.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "max-age=60")
		switch r.URL.Path {
		case packages + "p2/" + name + ".json":
			entry := map[string]any{"name": name, "version": version, "version_normalized": "1.4.0.0", "type": "library",
				"autoload": map[string]any{"psr-4": map[string]string{`Cratectl\Pinned\`: "src/"}},
				"dist":     map[string]string{"type": "zip", "url": source, "shasum": "", "reference": commit}}
			_ = json.NewEncoder(w).Encode(map[string]any{"minified": "composer/2.0", "packages": map[string]any{name: []any{entry}}})
		case api + "repos/cratectl/pinned-lib/zipball/" + commit:
			http.Redirect(w, r, authority+codeload+"cratectl/pinned-lib/legacy.zip/"+commit, http.StatusFound)
		case codeload + "cratectl/pinned-lib/legacy.zip/" + commit:
			archiveReads.Add(1)
			data := original
			if regenerated.Load() {
				data = changed
			}
			_, _ = w.Write(data)
		default:
			w.WriteHeader(404)
		}
	})}}
	origin.Start()
	defer origin.Close()
	settings := func(pins bool) store.RepositorySettings {
		return store.RepositorySettings{Upstream: &upstream.Config{URL: authority + packages, Networks: networks},
			DownloadSources:        []upstream.Config{{URL: authority + api, Networks: networks}, {URL: authority + codeload, Networks: networks}},
			Cache:                  store.CacheSettings{FreshSeconds: 60, StaleSeconds: 600, NegativeSeconds: 1},
			ComposerFirstFetchPins: pins}
	}
	mavenRepositories(t, s, admin,
		store.Repository{Name: off, Format: "composer", Mode: "proxy", Access: "tenant", Settings: settings(false)},
		store.Repository{Name: on, Format: "composer", Mode: "proxy", Access: "tenant", Settings: settings(true)})
	mavenRepositories(t, s, admin, store.Repository{Name: group, Format: "composer", Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{on}}})
	get := func(repo, target string, want int, force bool) *httptest.ResponseRecorder {
		t.Helper()
		var headers []string
		if force {
			headers = []string{"Cache-Control", "no-cache"}
		}
		w := nugetHTTP(t, s, reader, "GET", "/composer/"+repo+"/"+target, nil, "", headers...)
		if w.Code != want {
			t.Fatalf("Composer %s %s returned %d, expected %d: %.300s", repo, target, w.Code, want, w.Body.String())
		}
		return w
	}
	index := "p2/" + name + ".json"
	get(off, index, 404, false)
	key := store.ComposerSourceKey(source)
	locator := coordinate.Path() + "?pin=" + key
	if body := get(on, index, 200, false).Body.String(); !strings.Contains(body, s.PublicURL+"/composer/"+on+"/"+locator) ||
		!strings.Contains(body, `"reference":"`+commit+`"`) || strings.Contains(body, "sha256=") || strings.Contains(body, source) {
		t.Fatal("first-fetch pin metadata", body)
	}
	if code := nugetHTTP(t, s, reader, "GET", "/composer/"+on+"/"+coordinate.Path()+"?"+key, nil, "").Code; code != 400 {
		t.Fatal("a locator without its pin kind was accepted", code)
	}

	install := func(repo string) string {
		t.Helper()
		project, _ := json.Marshal(map[string]any{"name": "cratectl/pins-consumer", "require": map[string]string{name: version},
			"repositories": []any{map[string]string{"type": "composer", "url": s.PublicURL + "/composer/" + repo + "/"}, map[string]bool{"packagist.org": false}},
			"config":       map[string]any{"preferred-install": "dist", "allow-plugins": false, "secure-http": false}})
		consumer := t.TempDir()
		if err := os.WriteFile(filepath.Join(consumer, "composer.json"), project, 0600); err != nil {
			t.Fatal(err)
		}
		auth, _ := json.Marshal(map[string]any{"http-basic": map[string]any{strings.TrimPrefix(authority, "http://"): map[string]string{"username": "token", "password": reader}}})
		var out bytes.Buffer
		cmd := exec.Command(php, composerCLI, "--no-interaction", "--no-ansi", "--no-scripts", "--no-plugins", "update", "--prefer-dist", "--no-progress", "--no-autoloader")
		cmd.Dir, cmd.Stdout, cmd.Stderr = consumer, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(php) + ":/usr/bin:/bin", "HOME=" + consumer, "COMPOSER_HOME=" + filepath.Join(consumer, "home"),
			"COMPOSER_CACHE_DIR=" + filepath.Join(consumer, "cache"), "COMPOSER_NO_INTERACTION=1", "COMPOSER_AUTH=" + string(auth), "NO_PROXY=*", "no_proxy=*"}
		if err := cmd.Run(); err != nil {
			t.Fatal("stock composer through", repo, err, out.String())
		}
		lock, _ := os.ReadFile(filepath.Join(consumer, "composer.lock"))
		if !strings.Contains(string(lock), "?pin="+key) {
			t.Fatal("the lock does not record the first-fetch pin", repo, string(lock))
		}
		installed, _ := os.ReadFile(filepath.Join(consumer, "vendor", "cratectl", "pinned-lib", "src", "owned.txt"))
		return string(installed)
	}
	if got := install(on); got != "first fetched bytes" {
		t.Fatal("stock composer installed other content through the proxy", got)
	}
	pin := store.ComposerProxyPinPath(coordinate, key)
	if cached, err := s.DB.ArtifactForPublication(ctx, admin, on, pin); err != nil || cached.Digest != crypt.Digest(original) {
		t.Fatal("the first fetch did not pin its bytes", cached.Digest, err)
	}
	if got := install(group); got != "first fetched bytes" || archiveReads.Load() != 1 {
		t.Fatal("stock composer through the group", got, archiveReads.Load())
	}

	discover := func(visible bool) {
		t.Helper()
		for _, endpoint := range []string{on, group} {
			list := get(endpoint, "list.json?filter=cratectl/pinned-*", 200, false).Body.String()
			if strings.Contains(list, name) != visible {
				t.Fatal("first-fetch pin discovery", endpoint, list)
			}
		}
	}
	discover(true)
	// The origin regenerates the archive: a forced refill is refused and the
	// pinned bytes are retained; once the origin serves them again, so does
	// the proxy.
	regenerated.Store(true)
	get(on, locator, 502, true)
	discover(false)
	if state, err := s.DB.Retrieval(ctx, admin, on, pin); err != nil || state.State != "failed" || state.LastError != "upstream_integrity_failure" {
		t.Fatal("the proxy did not refuse changed bytes for a first-fetch pin", state.State, state.LastError, err)
	}
	if retained, err := s.DB.ArtifactForPublication(ctx, admin, on, pin); err != nil || retained.Digest != crypt.Digest(original) {
		t.Fatal("the proxy replaced a first-fetch pin", retained.Digest, err)
	}
	regenerated.Store(false)
	if w := get(on, locator, 200, true); !bytes.Equal(w.Body.Bytes(), original) {
		t.Fatal("the proxy did not serve the pinned bytes again")
	}

	// A denial applies to the pinned bytes.
	decide := func(decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, on, pin, crypt.Digest(original), decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	get(on, locator, 403, false)
	get(on, index, 404, false)
	discover(false)
	decide("allowed")
	discover(true)
	if w := get(on, locator, 200, false); !bytes.Equal(w.Body.Bytes(), original) {
		t.Fatal("the proxy did not serve the pinned bytes after the denial was lifted")
	}
}

// Stock Composer installs psr/log 3.0.2 from the public packagist.org through
// a cratectl proxy with first-fetch pins. packagist.org lists GitHub archives
// with no checksum, at api.github.com URLs that redirect to codeload: the
// proxy pins the archive's first bytes, which equal codeload's archive of the
// listed commit, and a group of the proxy serves the same pin. A proxy
// without first-fetch pins offers no version of the package.
func TestComposerProxyOfPackagistPinsGitHubArchivesWithStockComposer(t *testing.T) {
	if publicJourney(t) {
		return
	}
	composerCLI, err := exec.LookPath("composer")
	if err != nil {
		t.Fatal("stock composer is required; integration never silently skips", err)
	}
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal("stock php is required; integration never silently skips", err)
	}
	s, _, owner, admin := schemaServer(t)
	ctx := context.Background()
	public := []string{"0.0.0.0/0", "::/0"}
	const repo, strict, group, name, version = "packagist", "packagist-strict", "packagist-group", "psr/log", "3.0.2"
	settings := func(pins bool) store.RepositorySettings {
		return store.RepositorySettings{Upstream: &upstream.Config{URL: "https://repo.packagist.org/", Networks: public},
			DownloadSources:        []upstream.Config{{URL: "https://api.github.com/", Networks: public}, {URL: "https://codeload.github.com/", Networks: public}},
			Cache:                  store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60},
			ComposerFirstFetchPins: pins}
	}
	mavenRepositories(t, s, admin,
		store.Repository{Name: repo, Format: "composer", Mode: "proxy", Access: "restricted", Settings: settings(true)},
		store.Repository{Name: strict, Format: "composer", Mode: "proxy", Access: "restricted", Settings: settings(false)})
	mavenRepositories(t, s, admin, store.Repository{Name: group, Format: "composer", Mode: "group", Access: "restricted",
		Settings: store.RepositorySettings{Members: []string{repo}}})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()

	for _, host := range []string{"repo.packagist.org", "api.github.com", "codeload.github.com"} {
		awaitPublicHost(t, s, host)
	}
	// The commit and archive packagist.org lists for the version.
	var listing struct {
		Packages map[string][]struct {
			Version string `json:"version"`
			Dist    struct {
				URL       string `json:"url"`
				Shasum    string `json:"shasum"`
				Reference string `json:"reference"`
			} `json:"dist"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(publicRead(t, "https://repo.packagist.org/p2/"+name+".json", ""), &listing); err != nil {
		t.Fatal("packagist.org metadata", err)
	}
	var source, reference string
	for _, row := range listing.Packages[name] {
		if row.Version == version {
			source, reference = row.Dist.URL, row.Dist.Reference
			if row.Dist.Shasum != "" {
				t.Fatal("packagist.org now lists a checksum; the journey's premise changed", row.Dist.Shasum)
			}
		}
	}
	if !strings.HasPrefix(source, "https://api.github.com/repos/php-fig/log/zipball/") || len(reference) != 40 {
		t.Fatal("packagist.org no longer lists a GitHub archive for", name, version, source)
	}
	if w := nugetHTTP(t, s, owner, "GET", "/composer/"+strict+"/p2/"+name+".json", nil, ""); w.Code != 404 {
		t.Fatal("a proxy without first-fetch pins offered a checksum-less version", w.Code, w.Body.String())
	}

	key := store.ComposerSourceKey(source)
	install := func(through string) {
		t.Helper()
		project, _ := json.Marshal(map[string]any{"name": "cratectl/packagist-consumer", "require": map[string]string{name: version},
			"repositories": []any{map[string]string{"type": "composer", "url": s.PublicURL + "/composer/" + through + "/"}, map[string]bool{"packagist.org": false}},
			"config":       map[string]any{"preferred-install": "dist", "allow-plugins": false, "secure-http": false}})
		consumer := t.TempDir()
		if err := os.WriteFile(filepath.Join(consumer, "composer.json"), project, 0600); err != nil {
			t.Fatal(err)
		}
		auth, _ := json.Marshal(map[string]any{"http-basic": map[string]any{strings.TrimPrefix(s.PublicURL, "http://"): map[string]string{"username": "token", "password": owner}}})
		var out bytes.Buffer
		cmd := exec.Command(php, composerCLI, "--no-interaction", "--no-ansi", "--no-scripts", "--no-plugins", "update", "--prefer-dist", "--no-progress", "--no-autoloader")
		cmd.Dir, cmd.Stdout, cmd.Stderr = consumer, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(php) + ":/usr/bin:/bin", "HOME=" + consumer, "COMPOSER_HOME=" + filepath.Join(consumer, "home"),
			"COMPOSER_CACHE_DIR=" + filepath.Join(consumer, "cache"), "COMPOSER_NO_INTERACTION=1", "COMPOSER_AUTH=" + string(auth), "NO_PROXY=*", "no_proxy=*"}
		if err := cmd.Run(); err != nil {
			lease, _ := s.DB.Retrieval(ctx, admin, repo, store.ComposerProxyPinPath(composer.Coordinate{Name: name, Version: version}, key))
			// An authority failure means the archive's source redirected outside
			// the admitted sources, or resolved outside their networks: show
			// where cratectl's delivery fetch leads now, hop by hop.
			trace := ""
			if lease.LastError == "upstream_authority_failure" {
				if r, err := s.DB.Repository(ctx, admin, repo); err == nil {
					trace = "delivery now: " + s.deliveryTrace(admin, r, source)
				}
			}
			t.Fatal("stock composer through", through, err, out.String(), lease.State, lease.LastStatus, lease.LastError, trace)
		}
		lock, _ := os.ReadFile(filepath.Join(consumer, "composer.lock"))
		if !strings.Contains(string(lock), "?pin="+key) || !strings.Contains(string(lock), reference) {
			t.Fatal("the lock does not record the first-fetch pin and the commit", through, string(lock))
		}
		if _, err := os.Stat(filepath.Join(consumer, "vendor", "psr", "log", "src", "LoggerInterface.php")); err != nil {
			t.Fatal("stock composer did not install psr/log", through, err, out.String())
		}
	}
	install(repo)
	pinned, err := s.DB.ArtifactForPublication(ctx, admin, repo, store.ComposerProxyPinPath(composer.Coordinate{Name: name, Version: version}, key))
	if err != nil {
		t.Fatal("the first fetch did not pin the archive", err)
	}
	if codeload := publicRead(t, "https://codeload.github.com/php-fig/log/legacy.zip/"+reference, ""); crypt.Digest(codeload) != pinned.Digest {
		t.Fatal("the pinned archive differs from codeload's archive of the listed commit")
	}
	install(group)
}
