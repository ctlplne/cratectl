//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock ansible-galaxy installs a collection graph through an Ansible proxy
// of an owned Galaxy v3 origin. The proxy pages the origin's version list
// with its own limit and offset, admits each version detail a client asks
// for, rewrites downloads to sha256-pinned locators and caches only the
// advertised bytes. A download outside the source, changed origin bytes and
// an artifact whose dependencies differ from its detail are refused; denial,
// review, another tenant, an offline origin and a restart apply.
func TestAnsibleProxyWithStockGalaxyPinsUpstreamDigestsAcrossPolicyAndRestart(t *testing.T) {
	galaxyCLI, err := exec.LookPath("ansible-galaxy")
	if err != nil {
		t.Fatal("stock ansible-galaxy is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	const repo, reviewRepo = "cratectl-galaxy-proxy", "cratectl-galaxy-proxy-review"
	const originBase = "/cratectl-galaxy-origin/"

	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	address := "http://" + listener.Addr().String()
	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
	// Each command reads a private configuration naming only the repository
	// under test and starts with an empty client cache.
	runs := 0
	run := func(dir, name, token string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "runs", strconv.Itoa(runs))
		config := filepath.Join(home, "ansible.cfg")
		write(config, "[galaxy]\nserver_list = cratectl\n\n[galaxy_server.cratectl]\nurl = "+address+"/ansible/"+name+"/\ntoken = "+token+"\n")
		var out bytes.Buffer
		cmd := exec.Command(galaxyCLI, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(galaxyCLI) + ":/usr/bin:/bin", "HOME=" + home, "ANSIBLE_CONFIG=" + config,
			"ANSIBLE_HOME=" + filepath.Join(home, "ansible-home"), "ANSIBLE_LOCAL_TEMP=" + filepath.Join(home, "tmp"),
			"ANSIBLE_GALAXY_DISPLAY_PROGRESS=false", "ANSIBLE_NOCOLOR=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8"}
		err := cmd.Run()
		return out.String(), err
	}
	if version, err := run(private, repo, owner, "--version"); err != nil {
		t.Fatal("ansible-galaxy --version", err, version)
	} else {
		t.Log("stock", strings.Join(strings.Fields(version[strings.Index(version, "ansible-galaxy"):]), " ")[:40])
	}

	// Owned collections built by the stock client. words 2.0.0-dev.1 declares
	// a dependency its origin detail omits; greeter needs words below 1.1.0.
	work := filepath.Join(private, "work")
	archives := map[string][]byte{}
	dependencies := map[string]map[string]string{}
	build := func(name, version, deps string, advertised map[string]string, body string) {
		t.Helper()
		dir := filepath.Join(work, name+"-"+version)
		write(filepath.Join(dir, "galaxy.yml"), "namespace: demo\nname: "+name+"\nversion: "+version+"\nreadme: README.md\nauthors:\n  - cratectl\nlicense:\n  - MIT\ndescription: cratectl "+name+" proxy proof\ndependencies: "+deps+"\n")
		write(filepath.Join(dir, "README.md"), "# demo."+name+"\n")
		write(filepath.Join(dir, "meta", "runtime.yml"), "requires_ansible: '>=2.15.0'\n")
		write(filepath.Join(dir, "files", name+".txt"), body)
		out := filepath.Join(work, "built")
		if output, err := run(dir, repo, owner, "collection", "build", "--output-path", out); err != nil {
			t.Fatal("build", name, version, err, output)
		}
		data, err := os.ReadFile(filepath.Join(out, galaxy.FileName("demo", name, version)))
		if err != nil {
			t.Fatal(err)
		}
		archives[name+"-"+version], dependencies[name+"-"+version] = data, advertised
	}
	build("words", "0.9.0", "{}", map[string]string{}, "early\n")
	build("words", "1.0.0", "{}", map[string]string{}, "hello\n")
	build("words", "1.1.0", "{}", map[string]string{}, "hello again\n")
	// words 1.5.0 has a detail and an artifact at the origin but is not in
	// its version list, so the proxy never fetches either.
	build("words", "1.5.0", "{}", map[string]string{}, "unlisted\n")
	build("words", "2.0.0-dev.1", "{demo.base: '*'}", map[string]string{}, "preview\n")
	build("greeter", "1.0.0", "{demo.words: '>=1.0.0,<1.1.0'}", map[string]string{"demo.words": ">=1.0.0,<1.1.0"}, "Hello, registry\n")
	changed := bytes.Clone(archives["words-1.1.0"])
	changed[len(changed)/2] ^= 0xff
	versions := map[string][]string{"words": {"2.0.0-dev.1", "1.1.0", "1.0.0", "0.9.0"}, "greeter": {"1.0.0"}}

	credential, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	var offline, tamper atomic.Bool
	tokenCredential, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	var pageCalls, detailCalls, archiveCalls, foreignAuth, tokenCalls atomic.Int64
	var queries, details []string
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/ansible/") {
			s.ServeHTTP(w, r)
			return
		}
		if offline.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		switch r.Header.Get("Authorization") {
		case "Bearer " + credential:
		case "Token " + tokenCredential:
			// The token-only key is accepted only in Galaxy's Token scheme.
			tokenCalls.Add(1)
		default:
			foreignAuth.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Cache-Control", "max-age=180")
		file, _ := strings.CutPrefix(r.URL.Path, originBase)
		parts := strings.Split(strings.TrimSuffix(file, "/"), "/")
		switch {
		case len(parts) == 5 && parts[0] == "v3" && parts[1] == "collections" && parts[2] == "demo" && parts[4] == "versions" && versions[parts[3]] != nil:
			// The origin pages two versions at a time whatever the limit and
			// advertises a next link with a query the proxy must not follow.
			pageCalls.Add(1)
			queries = append(queries, r.URL.RawQuery)
			all := versions[parts[3]]
			offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			end := min(offset+min(limit, 2), len(all))
			data := []map[string]string{}
			for _, v := range all[min(offset, len(all)):end] {
				data = append(data, map[string]string{"version": v, "href": originBase + "v3/collections/demo/" + parts[3] + "/versions/" + v + "/"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"meta": map[string]int{"count": len(all)},
				"links": map[string]any{"next": originBase + "v3/collections/demo/" + parts[3] + "/versions/?limit=2&offset=" + strconv.Itoa(end) + "&follow=forbidden"}, "data": data})
		case len(parts) == 6 && parts[0] == "v3" && parts[1] == "collections" && parts[2] == "demo" && parts[4] == "versions" && archives[parts[3]+"-"+parts[5]] != nil:
			detailCalls.Add(1)
			key := parts[3] + "-" + parts[5]
			details = append(details, key)
			name := galaxy.FileName("demo", parts[3], parts[5])
			download := originBase + "download/" + name
			switch key {
			case "words-1.0.0":
				download = address + download
			case "words-0.9.0":
				download = "https://galaxy.invalid/download/" + name
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"namespace": map[string]string{"name": "demo"}, "collection": map[string]string{"name": parts[3]},
				"version": parts[5], "download_url": download, "artifact": map[string]any{"filename": name, "sha256": crypt.Digest(archives[key]), "size": len(archives[key])},
				"metadata": map[string]any{"dependencies": dependencies[key]}})
		case len(parts) == 2 && parts[0] == "download":
			namespace, name, version, ok := galaxy.ParseFileName(parts[1])
			if !ok || namespace != "demo" || archives[name+"-"+version] == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			archiveCalls.Add(1)
			body := archives[name+"-"+version]
			if tamper.Load() && name+"-"+version == "words-1.1.0" {
				body = changed
			}
			_, _ = w.Write(body)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	config := upstream.Config{URL: server.URL + originBase, Networks: s.PrivateUpstreamNetworks, CredentialRef: "cratectl-galaxy-origin"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	cache := store.CacheSettings{FreshSeconds: 180, StaleSeconds: 120, NegativeSeconds: 20}
	mavenRepositories(t, s, admin,
		store.Repository{Name: repo, Format: store.AnsibleFormat, Mode: "proxy", Access: "restricted", Settings: store.RepositorySettings{Upstream: &config, Cache: cache}},
		store.Repository{Name: reviewRepo, Format: store.AnsibleFormat, Mode: "proxy", Access: "restricted", RequireReview: true,
			Settings: store.RepositorySettings{Upstream: &config, Cache: cache}})

	call := func(token, method, path string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	get := func(name, path string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := call(owner, http.MethodGet, "/ansible/"+name+"/"+path)
		if w.Code != want {
			t.Fatalf("Ansible proxy %s %s: got %d, want %d: %.300s", name, path, w.Code, want, w.Body.String())
		}
		return w
	}
	// advertised lists the versions a proxy offers, newest first; none for a 404.
	advertised := func(name, collection string) string {
		t.Helper()
		w := call(owner, http.MethodGet, "/ansible/"+name+"/v3/collections/demo/"+collection+"/versions/?limit=100")
		if w.Code == 404 {
			return ""
		}
		var out struct {
			Meta struct{ Count int }
			Data []struct{ Version, Href string }
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Meta.Count != len(out.Data) {
			t.Fatal("proxy versions", w.Code, w.Body.String())
		}
		got := []string{}
		for _, v := range out.Data {
			if v.Href != "/ansible/"+name+"/v3/collections/demo/"+collection+"/versions/"+v.Version+"/" {
				t.Fatal("proxy version href", v)
			}
			got = append(got, v.Version)
		}
		return strings.Join(got, ",")
	}
	listed := func(versions, version string) bool { return slices.Contains(strings.Split(versions, ","), version) }
	pinned := func(key string) string {
		name, version, _ := strings.Cut(key, "-")
		return galaxy.PinnedPath("demo", name, version, crypt.Digest(archives[key]))
	}

	// The proxy reads every page of the origin list with its own limit and
	// offset and fetches no detail or artifact to answer it.
	if got := advertised(repo, "words"); got != "2.0.0-dev.1,1.1.0,1.0.0,0.9.0" {
		t.Fatal("proxy advertised the wrong versions", got)
	}
	if pageCalls.Load() != 2 || strings.Join(queries, " ") != "limit=100&offset=0 limit=100&offset=2" || detailCalls.Load() != 0 || archiveCalls.Load() != 0 {
		t.Fatal("version list requests", pageCalls.Load(), queries, detailCalls.Load(), archiveCalls.Load())
	}
	var detail struct {
		DownloadURL string `json:"download_url"`
		Artifact    struct {
			Filename, SHA256 string
			Size             int
		}
		Metadata struct{ Dependencies map[string]string }
	}
	if err := json.Unmarshal(get(repo, "v3/collections/demo/greeter/versions/1.0.0/", 200).Body.Bytes(), &detail); err != nil ||
		detail.DownloadURL != s.PublicURL+"/ansible/"+repo+"/"+pinned("greeter-1.0.0") || detail.Artifact.SHA256 != crypt.Digest(archives["greeter-1.0.0"]) ||
		detail.Artifact.Size != len(archives["greeter-1.0.0"]) || detail.Metadata.Dependencies["demo.words"] != ">=1.0.0,<1.1.0" {
		t.Fatal("proxy version detail", err, detail)
	}
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		if w := call(owner, method, "/ansible/"+repo+"/v3/artifacts/collections/"); w.Code != 405 {
			t.Fatal("proxy accepted publication", method, w.Code)
		}
	}
	get(repo, "v3/collections/", 404)
	get(repo, "v3/collections/demo/absent/versions/", 404)
	get(repo, "v3/collections/demo/words/versions/3.0.0/", 404)
	get(repo, "v3/collections/demo/words/versions/1.5.0/", 404)
	get(repo, pinned("words-1.5.0"), 404)
	get(repo, "download/"+galaxy.FileName("demo", "words", "1.0.0"), 404)
	get(repo, galaxy.PinnedPath("demo", "words", "1.0.0", crypt.Digest(archives["words-1.1.0"])), 404)
	// Only listed versions' details were read: greeter's, and words 1.0.0's
	// for the download naming another digest.
	if detailCalls.Load() != 2 || strings.Join(details, ",") != "greeter-1.0.0,words-1.0.0" || archiveCalls.Load() != 0 {
		t.Fatal("unlisted versions reached the origin", details, archiveCalls.Load())
	}
	// A failed fill withdraws its version for a two-second retry window. The
	// listing must follow the failures promptly to see it: on a slow runner
	// the window can close first, so only a listing that took longer than
	// 1.5 seconds after the first failure is retried.
	// A failure recorded by an earlier check can expire between failures()
	// and advertised(), so each attempt repeats the failing fills; a version
	// that is never withdrawn fails every attempt.
	withdrawn := func(want, message string, failures func()) {
		t.Helper()
		for attempt := 1; ; attempt++ {
			started := time.Now()
			failures()
			got := advertised(repo, "words")
			if got == want {
				return
			}
			if attempt == 5 {
				t.Fatal(message, got, time.Since(started))
			}
		}
	}
	// A detail whose download lies outside the source is never admitted, and
	// its version is withdrawn; no credential leaves the source.
	withdrawn("2.0.0-dev.1,1.1.0,1.0.0", "version outside the source remained advertised", func() {
		get(repo, "v3/collections/demo/words/versions/0.9.0/", 502)
	})

	// Stock ansible-galaxy resolves greeter and its dependency through the
	// proxy, downloads the pinned artifacts and checks their SHA-256.
	installs := 0
	install := func(name, token string, args ...string) (string, string, error) {
		t.Helper()
		installs++
		dest := filepath.Join(private, "installed", strconv.Itoa(installs))
		out, err := run(private, name, token, append([]string{"collection", "install", "-p", dest}, args...)...)
		return out, filepath.Join(dest, "ansible_collections", "demo"), err
	}
	installedVersion := func(root, name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, name, "MANIFEST.json"))
		var m struct {
			Info struct{ Version string } `json:"collection_info"`
		}
		if err != nil || json.Unmarshal(data, &m) != nil {
			t.Fatal("installed manifest", name, err)
		}
		return m.Info.Version
	}
	installedText := func(root, name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, name, "files", name+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	out, root, err := install(repo, owner, "demo.greeter")
	if err != nil {
		t.Fatal("install through the proxy", err, out)
	}
	if installedVersion(root, "greeter") != "1.0.0" || installedVersion(root, "words") != "1.0.0" || installedText(root, "greeter") != "Hello, registry\n" ||
		installedText(root, "words") != "hello\n" {
		t.Fatal("installed graph", installedVersion(root, "words"), out)
	}
	if archiveCalls.Load() != 2 || foreignAuth.Load() != 0 {
		t.Fatal("origin artifact requests", archiveCalls.Load(), foreignAuth.Load())
	}
	if w := get(repo, pinned("words-1.0.0"), 200); !bytes.Equal(w.Body.Bytes(), archives["words-1.0.0"]) || w.Header().Get("X-Checksum-Sha256") != crypt.Digest(archives["words-1.0.0"]) {
		t.Fatal("cached artifact changed")
	}
	if archiveCalls.Load() != 2 {
		t.Fatal("cache hit contacted the origin")
	}

	// Origin bytes that do not match the advertised digest are never cached,
	// and stock ansible-galaxy cannot install through them.
	tamper.Store(true)
	if out, _, err := install(repo, owner, "demo.words:==1.1.0"); err == nil {
		t.Fatal("stock client installed changed origin bytes", out)
	}
	// An artifact whose manifest dependencies differ from its detail is refused.
	get(repo, "v3/collections/demo/words/versions/2.0.0-dev.1/", 200)
	// Failed fills withdraw their versions until their two-second retry
	// window ends, and fail again whenever they are retried.
	withdrawn("1.0.0", "failed fill remained advertised", func() {
		get(repo, pinned("words-1.1.0"), 502)
		get(repo, pinned("words-2.0.0-dev.1"), 409)
		get(repo, "v3/collections/demo/words/versions/0.9.0/", 502)
	})
	tamper.Store(false)

	// Current denial withdraws the exact digest from the list, the detail and
	// the download, so the stock client cannot install it.
	decide := func(name, path, digest, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, name, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide(repo, pinned("words-1.0.0"), crypt.Digest(archives["words-1.0.0"]), "denied")
	get(repo, pinned("words-1.0.0"), 403)
	get(repo, "v3/collections/demo/words/versions/1.0.0/", 403)
	if got := advertised(repo, "words"); listed(got, "1.0.0") {
		t.Fatal("denied digest remained advertised", got)
	}
	if out, _, err := install(repo, owner, "demo.greeter"); err == nil {
		t.Fatal("stock client installed a denied dependency", out)
	}
	decide(repo, pinned("words-1.0.0"), crypt.Digest(archives["words-1.0.0"]), "allowed")

	// Under review nothing is advertised until exact cached bytes are allowed.
	get(reviewRepo, "v3/collections/demo/greeter/versions/", 404)
	if w := call(owner, http.MethodGet, "/ansible/"+reviewRepo+"/"+pinned("greeter-1.0.0")); w.Code == 200 {
		t.Fatal("review proxy served unreviewed bytes")
	}
	get(reviewRepo, "v3/collections/demo/greeter/versions/1.0.0/", 404)
	decide(reviewRepo, pinned("greeter-1.0.0"), crypt.Digest(archives["greeter-1.0.0"]), "allowed")
	if !bytes.Equal(get(reviewRepo, pinned("greeter-1.0.0"), 200).Body.Bytes(), archives["greeter-1.0.0"]) {
		t.Fatal("approved review proxy changed bytes")
	}
	if got := advertised(reviewRepo, "greeter"); got != "1.0.0" {
		t.Fatal("review proxy listing after approval", got)
	}

	// Another tenant cannot see this tenant's proxy or its cached bytes.
	otherToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "cratectl-galaxy-proxy-other", "operator", "admin", otherToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if w := call(otherToken, http.MethodGet, "/ansible/"+repo+"/"+pinned("words-1.0.0")); w.Code == 200 || bytes.Equal(w.Body.Bytes(), archives["words-1.0.0"]) {
		t.Fatal("another tenant read the cached artifact", w.Code)
	}
	if w := call(otherToken, http.MethodGet, "/ansible/"+repo+"/v3/collections/demo/words/versions/"); w.Code == 200 {
		t.Fatal("another tenant listed the proxy", w.Code)
	}

	// A proxy over the same origin that keeps nothing fresh serves every
	// read from revalidated metadata (ADR 0095).
	unfresh := repo + "-unfresh"
	mavenRepositories(t, s, admin, store.Repository{Name: unfresh, Format: store.AnsibleFormat, Mode: "proxy", Access: "restricted",
		Settings: store.RepositorySettings{Upstream: &config, Cache: store.CacheSettings{StaleSeconds: 600}}})
	unfreshInstall := func(when string) {
		t.Helper()
		if out, root, err := install(unfresh, owner, "demo.greeter"); err != nil || installedText(root, "greeter") != "Hello, registry\n" {
			t.Fatal("install through a never-fresh proxy", when, err, out)
		}
	}
	unfreshInstall("first")
	unfreshInstall("second")

	// An offline origin and a restarted server keep serving the admitted
	// list, details and exact cached artifacts to a fresh stock client; an
	// uncached artifact stays unavailable.
	offline.Store(true)
	db, blobs := s.DB, s.Blobs
	s = New(db, blobs, server.URL)
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	if got := advertised(repo, "words"); !listed(got, "1.0.0") || advertised(repo, "greeter") != "1.0.0" {
		t.Fatal("restarted proxy lost its admitted list", got)
	}
	out, root, err = install(repo, owner, "demo.greeter")
	if err != nil || installedVersion(root, "words") != "1.0.0" || installedText(root, "greeter") != "Hello, registry\n" {
		t.Fatal("restarted offline proxy install", err, out)
	}
	get(repo, pinned("words-1.1.0"), 502)
	// Within its stale window the never-fresh proxy serves its admitted
	// metadata and cached artifacts too.
	unfreshInstall("within the stale window offline")

	// A Galaxy NG or Automation Hub source accepts only "Authorization:
	// Token": a proxy configured with the token scheme sends its key that way.
	offline.Store(false)
	tokenConfig := upstream.Config{URL: server.URL + originBase, Networks: s.PrivateUpstreamNetworks, CredentialRef: "cratectl-galaxy-token", Authentication: "token"}
	s.UpstreamCredentials[admin.Tenant+"/"+tokenConfig.CredentialRef] = UpstreamCredential{Value: tokenCredential, AllowedURL: tokenConfig.URL, Authentication: "token"}
	if err := s.ValidateCredentials(); err != nil {
		t.Fatal("a Token credential binding", err)
	}
	mavenRepositories(t, s, admin, store.Repository{Name: "galaxy-token", Format: store.AnsibleFormat, Mode: "proxy", Access: "restricted",
		Settings: store.RepositorySettings{Upstream: &tokenConfig, Cache: cache}})
	refused := foreignAuth.Load()
	out, root, err = install("galaxy-token", owner, "demo.greeter")
	if err != nil || installedText(root, "greeter") != "Hello, registry\n" || tokenCalls.Load() == 0 || foreignAuth.Load() != refused {
		lease, _ := s.DB.Retrieval(ctx, admin, "galaxy-token", "ansible-catalog/demo/greeter")
		t.Fatal("install through a Token-only source", err, tokenCalls.Load(), foreignAuth.Load()-refused, lease.State, lease.LastError, out)
	}

	// Groups: a proxy member answers only for a collection no hosted member
	// owns, so the remote never shadows a private collection, whatever the
	// member order; a namespace owner and the group's review bind it too.
	build("words", "1.0.5", "{}", map[string]string{}, "local\n")
	mavenRepositories(t, s, admin, store.Repository{Name: "galaxy-local", Format: store.AnsibleFormat, Mode: "hosted", Access: "restricted"})
	if out, err := run(private, "galaxy-local", owner, "collection", "publish", filepath.Join(work, "built", galaxy.FileName("demo", "words", "1.0.5"))); err != nil {
		t.Fatal("publish to the hosted member", err, out)
	}
	members := []string{repo, "galaxy-local"}
	mavenRepositories(t, s, admin,
		store.Repository{Name: "galaxy-all", Format: store.AnsibleFormat, Mode: "group", Access: "restricted", Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: "galaxy-pinned", Format: store.AnsibleFormat, Mode: "group", Access: "restricted",
			Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{"demo/greeter/": "galaxy-local"}}},
		store.Repository{Name: "galaxy-reviewed", Format: store.AnsibleFormat, Mode: "group", Access: "restricted", RequireReview: true,
			Settings: store.RepositorySettings{Members: []string{repo}}})
	out, root, err = install("galaxy-all", owner, "demo.greeter")
	if err != nil || installedVersion(root, "greeter") != "1.0.0" || installedText(root, "greeter") != "Hello, registry\n" ||
		installedVersion(root, "words") != "1.0.5" || installedText(root, "words") != "local\n" {
		t.Fatal("install through a group listing the proxy before the hosted member", err, out)
	}
	if got := advertised("galaxy-all", "words"); got != "1.0.5" {
		t.Fatal("the proxy member shadowed the hosted member's collection", got)
	}
	if got := advertised("galaxy-all", "greeter"); got != "1.0.0" {
		t.Fatal("the group did not list the proxy member's collection", got)
	}
	if w := call(owner, http.MethodGet, "/ansible/galaxy-all/"+pinned("greeter-1.0.0")); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), archives["greeter-1.0.0"]) {
		t.Fatal("the group's pinned download of the proxy member's artifact", w.Code)
	}
	if out, _, err := install("galaxy-pinned", owner, "demo.greeter"); err == nil {
		t.Fatal("a collection owned by the hosted member was served from the proxy", out)
	}
	if out, _, err := install("galaxy-reviewed", owner, "demo.greeter"); err == nil {
		t.Fatal("a reviewed group served an unreviewed proxy version", out)
	}
	decide(repo, pinned("greeter-1.0.0"), crypt.Digest(archives["greeter-1.0.0"]), "allowed")
	if out, root, err := install("galaxy-reviewed", owner, "demo.greeter"); err != nil || installedVersion(root, "greeter") != "1.0.0" || installedVersion(root, "words") != "1.0.0" {
		t.Fatal("a reviewed group after the proxy version was allowed", err, out)
	}
}
