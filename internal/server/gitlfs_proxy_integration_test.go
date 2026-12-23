//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock git with the stock git-lfs client clones through a Git LFS proxy of a
// remote LFS server and receives the remote's exact objects. The proxy asks
// the remote's batch API for each uncached object and fetches it only through
// a transfer action on an approved authority, with the action's own signed
// query and headers and never the remote's credential. Bytes that do not hash
// to the object ID are never cached; verifying bytes later are. Cached
// objects are served with the remote down and never fetched again. Missing
// objects, denial, deletion, review, uploads, misused grants and another
// tenant fail closed.
func TestGitLFSProxyWithStockGitLFSVerifiesObjectsAcrossPolicyAndOutage(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	lfs, err := exec.LookPath("git-lfs")
	if err != nil {
		t.Fatal("stock git-lfs is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	const origin, proxy, review = "cratectl-lfs-origin", "cratectl-lfs-proxy", "cratectl-lfs-proxy-review"
	provision := func(actor string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, actor, "reader", token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	reader, credential := provision("lfs-proxy-reader"), provision("lfs-proxy-origin")

	// The remote is a hosted repository's batch API behind an origin path that
	// requires the proxy's credential and can go offline. Its download
	// actions are cratectl grants; overrides replace an object's action with
	// one on a storage path that requires a signed query and its own header.
	const originBase, storageSecret = "/origin/", "RemoteAuth storage-secret"
	type action struct {
		Href   string            `json:"href"`
		Header map[string]string `json:"header,omitempty"`
	}
	var offline atomic.Bool
	var foreignAuth, batches, storageReads, strayReads atomic.Int64
	var mu sync.Mutex
	overrides, storage := map[string]action{}, map[string][]byte{}
	setOverride := func(oid string, a action, data []byte) {
		mu.Lock()
		defer mu.Unlock()
		overrides[oid], storage[oid] = a, data
	}
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer "+credential && !strings.HasPrefix(r.URL.Path, originBase) {
			foreignAuth.Add(1)
		}
		if oid, ok := strings.CutPrefix(r.URL.Path, "/storage/"); ok {
			storageReads.Add(1)
			mu.Lock()
			data, held := storage[oid]
			mu.Unlock()
			if offline.Load() || !held {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if r.Header.Get("Authorization") != storageSecret || r.URL.Query().Get("X-Signature") != "s1" || r.Header.Get("Cookie") != "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = w.Write(data)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/elsewhere/") {
			strayReads.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		rest, ok := strings.CutPrefix(r.URL.Path, originBase)
		if !ok {
			s.ServeHTTP(w, r)
			return
		}
		if offline.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+credential {
			foreignAuth.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		batches.Add(1)
		forwarded := r.Clone(r.Context())
		forwarded.URL.Path = "/lfs/" + origin + "/" + rest
		forwarded.RequestURI = ""
		recorded := httptest.NewRecorder()
		s.ServeHTTP(recorded, forwarded)
		body := recorded.Body.Bytes()
		var batch map[string]any
		if recorded.Code == 200 && json.Unmarshal(body, &batch) == nil {
			objects, _ := batch["objects"].([]any)
			mu.Lock()
			for _, object := range objects {
				entry, _ := object.(map[string]any)
				if a, ok := overrides[entry["oid"].(string)]; ok {
					delete(entry, "error")
					entry["actions"] = map[string]any{"download": a}
				}
			}
			mu.Unlock()
			body, _ = json.Marshal(batch)
		}
		w.Header().Set("Content-Type", recorded.Header().Get("Content-Type"))
		w.WriteHeader(recorded.Code)
		_, _ = w.Write(body)
	})}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	config := upstream.Config{URL: server.URL + originBase, Networks: s.PrivateUpstreamNetworks, CredentialRef: "lfs-proxy-origin"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	settings := store.RepositorySettings{Upstream: &config, Cache: store.CacheSettings{FreshSeconds: 1, StaleSeconds: 600, NegativeSeconds: 300},
		DownloadSources: []upstream.Config{{URL: server.URL + "/lfs/_grant/", Networks: s.PrivateUpstreamNetworks},
			{URL: server.URL + "/storage/", Networks: s.PrivateUpstreamNetworks, AllowSignedQuery: true}}}
	mavenRepositories(t, s, admin,
		store.Repository{Name: origin, Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: proxy, Format: store.GitLFSFormat, Mode: "proxy", Access: "tenant", Settings: settings},
		store.Repository{Name: review, Format: store.GitLFSFormat, Mode: "proxy", Access: "tenant", RequireReview: true, Settings: settings})
	const group, local, mirror = "cratectl-lfs-group", "cratectl-lfs-local", "cratectl-lfs-mirror"
	// Group searches need the mirror's copy to be current, however slow the
	// host is.
	lasting := settings
	lasting.Cache.FreshSeconds = 600
	mavenRepositories(t, s, admin,
		store.Repository{Name: local, Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: mirror, Format: store.GitLFSFormat, Mode: "proxy", Access: "tenant", Settings: lasting},
		store.Repository{Name: group, Format: store.GitLFSFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{local, mirror}}})
	for _, refused := range []store.Repository{
		{Name: "cratectl-lfs-nested", Format: store.GitLFSFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{group}}},
		{Name: "cratectl-lfs-unsigned", Format: "generic", Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{Upstream: &config,
			DownloadSources: []upstream.Config{{URL: server.URL + "/storage/", Networks: s.PrivateUpstreamNetworks, AllowSignedQuery: true}}}},
	} {
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error { return store.CreateRepository(ctx, tx, admin, refused) }); err == nil {
			t.Fatal("accepted", refused.Name)
		}
	}
	endpoint := func(name string) string { return server.URL + "/lfs/" + name }

	// Stock clients run with an isolated configuration: filters from git-lfs,
	// one transfer retry, and a credential helper that answers with one
	// actor's token.
	private := t.TempDir()
	pathEnv := "PATH=" + filepath.Dir(git) + ":" + filepath.Dir(lfs) + ":/usr/bin:/bin"
	configs := map[string]string{}
	for actor, token := range map[string]string{"writer": owner, "reader": reader} {
		config := filepath.Join(private, actor+".gitconfig")
		body := "[user]\n\tname = cratectl " + actor + "\n\temail = " + actor + "@example.test\n[init]\n\tdefaultBranch = main\n" +
			"[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n" +
			"[lfs \"transfer\"]\n\tmaxretries = 1\n" +
			gitLFSFixtureHelper(t, config, token)
		if err := os.WriteFile(config, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		configs[actor] = config
	}
	run := func(actor, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(git, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{pathEnv, "HOME=" + private, "TMPDIR=" + private, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + configs[actor],
			"GIT_TERMINAL_PROMPT=0", "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(actor, dir string, args ...string) string {
		t.Helper()
		out, err := run(actor, dir, args...)
		if err != nil {
			t.Fatal("git", args, err, out)
		}
		return out
	}
	t.Logf("stock %s; %s", strings.TrimSpace(must("writer", private, "--version")), strings.TrimSpace(must("writer", private, "lfs", "version")))

	// The writer pushes objects to the remote: main, and a later branch whose
	// object no proxy clone reads until the remote is down.
	remote := filepath.Join(private, "remote.git")
	must("writer", private, "init", "--bare", "--quiet", remote)
	work := filepath.Join(private, "work")
	must("writer", private, "init", "--quiet", work)
	must("writer", work, "lfs", "install", "--local")
	must("writer", work, "lfs", "track", "*.bin")
	if err := os.WriteFile(filepath.Join(work, ".lfsconfig"), []byte("[lfs]\n\turl = "+endpoint(origin)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	content := func(label string, size int) []byte {
		return bytes.Repeat([]byte(label+"\n"), size/(len(label)+1)+1)[:size]
	}
	write := func(dir, name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	model, texture, later := content("model", 300<<10), content("texture", 70<<10), content("later", 40<<10)
	write(work, "model.bin", model)
	write(work, "texture.bin", texture)
	must("writer", work, "add", ".gitattributes", ".lfsconfig", "model.bin", "texture.bin")
	must("writer", work, "commit", "--quiet", "-m", "assets")
	must("writer", work, "remote", "add", "origin", remote)
	must("writer", work, "push", "--quiet", "origin", "main")
	must("writer", work, "checkout", "--quiet", "-b", "later")
	write(work, "later.bin", later)
	must("writer", work, "add", "later.bin")
	must("writer", work, "commit", "--quiet", "-m", "later")
	must("writer", work, "push", "--quiet", "origin", "later")
	must("writer", work, "checkout", "--quiet", "main")
	cached := func(name string, data []byte) bool {
		t.Helper()
		a, err := s.DB.GitLFSProxyCached(ctx, admin, name, store.GitLFSObjectPath(crypt.Digest(data)))
		return err == nil && a.Size == int64(len(data)) && a.Digest == crypt.Digest(data)
	}
	same := func(dir, name string, want []byte) {
		t.Helper()
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s in %s: %d bytes, want %d", name, dir, len(got), len(want))
		}
	}
	clones := 0
	clone := func(actor, name string) (string, string, error) {
		t.Helper()
		clones++
		dir := filepath.Join(private, "clone-"+name+"-"+string(rune('a'+clones)))
		out, err := run(actor, private, "-c", "lfs.url="+endpoint(name), "clone", "--quiet", remote, dir)
		return dir, out, err
	}

	// A reader clones through the proxy: the proxy fills each object from the
	// remote and the reader receives its exact bytes.
	first, out, err := clone("reader", proxy)
	if err != nil {
		t.Fatal("clone through the proxy", err, out)
	}
	same(first, "model.bin", model)
	same(first, "texture.bin", texture)
	if !cached(proxy, model) || !cached(proxy, texture) || cached(proxy, later) || batches.Load() == 0 {
		t.Fatal("proxy cache after the first clone", batches.Load())
	}
	must("reader", first, "config", "lfs.url", endpoint(proxy))
	if out := must("reader", first, "lfs", "fsck"); !strings.Contains(out, "Git LFS fsck OK") {
		t.Fatal("fsck", out)
	}

	// The batch protocol, through the same handler.
	batch := func(token, name, operation string, data []byte, size int) (*httptest.ResponseRecorder, gitLFSResult) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"operation": operation, "transfers": []string{"basic"},
			"objects": []map[string]any{{"oid": crypt.Digest(data), "size": size}}})
		if err != nil {
			t.Fatal(err)
		}
		w := nugetHTTP(t, s, token, http.MethodPost, "/lfs/"+name+"/objects/batch", raw, gitLFSMedia, "Accept", gitLFSMedia)
		var response struct {
			Objects []gitLFSResult `json:"objects"`
		}
		if w.Code != 200 {
			return w, gitLFSResult{}
		}
		if json.Unmarshal(w.Body.Bytes(), &response) != nil || len(response.Objects) != 1 || response.Objects[0].OID != crypt.Digest(data) {
			t.Fatal("batch response", w.Body.String())
		}
		return w, response.Objects[0]
	}
	single := func(token, name string, data []byte) gitLFSResult {
		t.Helper()
		w, result := batch(token, name, "download", data, len(data))
		if w.Code != 200 {
			t.Fatal("download batch", w.Code, w.Body.String())
		}
		return result
	}
	redeem := func(method, href string) *httptest.ResponseRecorder {
		t.Helper()
		u, err := url.Parse(href)
		if err != nil || !strings.HasPrefix(href, server.URL+"/lfs/_grant/g1.") {
			t.Fatal("grant", href)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(method, u.Path, nil))
		return w
	}
	fetch := func(name string, data []byte) *httptest.ResponseRecorder {
		t.Helper()
		got := single(reader, name, data)
		if got.Error != nil || got.Actions["download"].Href == "" {
			t.Fatal("download action", got)
		}
		return redeem(http.MethodGet, got.Actions["download"].Href)
	}
	if w := fetch(proxy, model); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), model) {
		t.Fatal("cached object", w.Code)
	}
	if _, got := batch(reader, proxy, "download", model, len(model)+1); got.Error == nil || got.Error.Code != 422 {
		t.Fatal("cached object with another size", got)
	}

	// An object the remote does not hold is missing, and stays missing for the
	// negative cache lifetime without asking the remote again.
	ghost := content("ghost", 1000)
	if w := fetch(proxy, ghost); w.Code != 404 || cached(proxy, ghost) {
		t.Fatal("missing object", w.Code, w.Body.String())
	}
	asked := batches.Load()
	if got := single(reader, proxy, ghost); got.Error == nil || got.Error.Code != 404 || got.Actions != nil || batches.Load() != asked {
		t.Fatal("remembered missing object", got)
	}

	// An action on a storage path: its signed query and header go with it.
	// Bytes that do not hash to the object ID are never cached; once the
	// remote serves verifying bytes, they are, and never change again.
	signed := func(oid string) action {
		return action{Href: server.URL + "/storage/" + oid + "?X-Signature=s1", Header: map[string]string{"Authorization": storageSecret}}
	}
	stored := content("stored", 50<<10)
	oid := crypt.Digest(stored)
	setOverride(oid, signed(oid), content("forged", len(stored)))
	if w := fetch(proxy, stored); w.Code != 502 || cached(proxy, stored) || storageReads.Load() != 1 {
		t.Fatal("forged bytes", w.Code, w.Body.String(), storageReads.Load())
	}
	setOverride(oid, signed(oid), stored[:len(stored)-1])
	time.Sleep(2100 * time.Millisecond)
	if w := fetch(proxy, stored); w.Code != 502 || cached(proxy, stored) || storageReads.Load() != 2 {
		t.Fatal("short bytes", w.Code, w.Body.String(), storageReads.Load())
	}
	setOverride(oid, signed(oid), stored)
	time.Sleep(2100 * time.Millisecond)
	if w := fetch(proxy, stored); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), stored) || !cached(proxy, stored) || storageReads.Load() != 3 {
		t.Fatal("verified bytes", w.Code, w.Body.String(), storageReads.Load())
	}
	setOverride(oid, signed(oid), content("forged", len(stored)))
	time.Sleep(1100 * time.Millisecond)
	if w := fetch(proxy, stored); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), stored) || storageReads.Load() != 3 {
		t.Fatal("cached object fetched again", w.Code, storageReads.Load())
	}

	// Actions outside the approved authorities, or setting a reserved header,
	// are never followed.
	stray := content("stray", 2000)
	setOverride(crypt.Digest(stray), action{Href: server.URL + "/elsewhere/" + crypt.Digest(stray)}, stray)
	if w := fetch(proxy, stray); w.Code != 502 || strayReads.Load() != 0 || cached(proxy, stray) {
		t.Fatal("action outside the approved authorities", w.Code, strayReads.Load())
	}
	cookie := content("cookie", 3000)
	cookieAction := signed(crypt.Digest(cookie))
	cookieAction.Header["Cookie"] = "session=1"
	setOverride(crypt.Digest(cookie), cookieAction, cookie)
	if w := fetch(proxy, cookie); w.Code != 502 || storageReads.Load() != 3 || cached(proxy, cookie) {
		t.Fatal("action with a reserved header", w.Code, storageReads.Load())
	}
	unsigned := content("unsigned", 3000)
	setOverride(crypt.Digest(unsigned), action{Href: server.URL + "/lfs/_grant/x?X-Signature=s1"}, unsigned)
	if w := fetch(proxy, unsigned); w.Code != 502 || cached(proxy, unsigned) {
		t.Fatal("signed query on an authority that does not allow one", w.Code)
	}

	// With the remote down, cached objects still clone; an uncached object
	// fails until the remote is back.
	offline.Store(true)
	time.Sleep(1100 * time.Millisecond)
	down, out, err := clone("reader", proxy)
	if err != nil {
		t.Fatal("clone of cached objects with the remote down", err, out)
	}
	same(down, "model.bin", model)
	same(down, "texture.bin", texture)
	must("reader", down, "config", "lfs.url", endpoint(proxy))
	if out, err := run("reader", down, "checkout", "--quiet", "later"); err == nil || cached(proxy, later) {
		t.Fatal("uncached object smudged with the remote down", out)
	}
	offline.Store(false)
	time.Sleep(2100 * time.Millisecond)
	back, out, err := clone("reader", proxy)
	if err != nil {
		t.Fatal("clone with the remote back", err, out)
	}
	must("reader", back, "config", "lfs.url", endpoint(proxy))
	must("reader", back, "checkout", "--quiet", "later")
	same(back, "later.bin", later)
	if !cached(proxy, later) {
		t.Fatal("later object was not cached")
	}

	// Grants are download-only and sealed to their operation.
	issued := single(reader, proxy, model).Actions["download"].Href
	if w := redeem(http.MethodPut, issued); w.Code != 404 {
		t.Fatal("download grant used to upload", w.Code)
	}
	if w := redeem(http.MethodPut, strings.TrimSuffix(issued, "/download")+"/upload"); w.Code != 404 {
		t.Fatal("download grant redeemed as an upload", w.Code)
	}

	// The proxy is read-only.
	if w, _ := batch(owner, proxy, "upload", content("upload", 900), 900); w.Code != 405 || !strings.Contains(w.Body.String(), `"message"`) {
		t.Fatal("upload batch on a proxy", w.Code, w.Body.String())
	}
	if out, err := run("writer", work, "-c", "lfs.url="+endpoint(proxy), "lfs", "push", "--all", "origin"); err == nil {
		t.Fatal("push through a proxy", out)
	}

	// Policy: denial withdraws an issued action and fails a clone; delete
	// and restore.
	decide := func(name string, data []byte, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, name, store.GitLFSObjectPath(crypt.Digest(data)), crypt.Digest(data), decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide(proxy, model, "denied")
	if w := redeem(http.MethodGet, issued); w.Code != 403 {
		t.Fatal("action issued before denial still redeemed", w.Code)
	}
	if got := single(reader, proxy, model); got.Error == nil || got.Error.Code != 403 || got.Actions != nil {
		t.Fatal("denied object offered", got)
	}
	if _, out, err := clone("reader", proxy); err == nil {
		t.Fatal("clone smudged a denied object", out)
	}
	decide(proxy, model, "allowed")
	api := lifecycleHTTP(t, s, owner)
	lifecycle := func(repo string, data []byte, action string) {
		t.Helper()
		path := store.GitLFSObjectPath(crypt.Digest(data))
		state, err := s.DB.ArtifactState(ctx, admin, repo, path)
		if err != nil {
			t.Fatal(err)
		}
		if w := api("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: path, Digest: crypt.Digest(data),
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned Git LFS proxy lifecycle proof"}, "git-lfs-"+repo+"-"+action); w.Code != 200 {
			t.Fatalf("%s: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	lifecycle(proxy, texture, "delete")
	asked = batches.Load()
	if got := single(reader, proxy, texture); got.Error == nil || got.Error.Code != 410 || got.Actions != nil {
		t.Fatal("deleted object offered", got)
	}
	time.Sleep(1100 * time.Millisecond)
	if w := fetch(proxy, model); w.Code != 200 {
		t.Fatal("allowed object", w.Code)
	}
	if got := single(reader, proxy, texture); got.Error == nil || got.Error.Code != 410 || batches.Load() != asked {
		t.Fatal("deleted object fetched again from the remote", got, batches.Load()-asked)
	}
	lifecycle(proxy, texture, "restore")
	restored, out, err := clone("reader", proxy)
	if err != nil {
		t.Fatal("clone after restore", err, out)
	}
	same(restored, "texture.bin", texture)
	same(restored, "model.bin", model)

	// Review: filled objects are held, not served, until they are allowed.
	if _, out, err := clone("reader", review); err == nil {
		t.Fatal("clone smudged unreviewed objects", out)
	}
	if !cached(review, model) {
		t.Fatal("review proxy did not hold the object it filled")
	}
	if got := single(reader, review, model); got.Error == nil || got.Error.Code != 403 {
		t.Fatal("unreviewed object offered", got)
	}
	decide(review, model, "allowed")
	if w := fetch(review, model); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), model) {
		t.Fatal("approved object", w.Code)
	}

	// A group can clone from a mix of local and cold proxy objects. The
	// batch itself must not contact the remote or expose a member grant.
	publish := func(name string, data []byte) {
		t.Helper()
		oid := crypt.Digest(data)
		obj, err := s.Blobs.Put(ctx, admin.Tenant, bytes.NewReader(data), oid, int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.DB.PublishGitLFSObject(ctx, admin, name, store.Artifact{Path: store.GitLFSObjectPath(oid),
			Digest: obj.Digest, Size: obj.Size, MediaType: store.GitLFSMedia}); err != nil {
			t.Fatal(err)
		}
	}
	publish(local, model)
	asked = batches.Load()
	if got := single(reader, group, texture); got.Actions["download"].Href == "" || batches.Load() != asked {
		t.Fatal("cold group batch contacted the remote or offered no action")
	}
	mixed, out, err := clone("reader", group)
	if err != nil {
		t.Fatal("mixed group clone", err, out)
	}
	same(mixed, "model.bin", model)
	same(mixed, "texture.bin", texture)
	if cached(mirror, model) || !cached(mirror, texture) || batches.Load() != asked+1 {
		t.Fatal("group did not fetch only the missing object", batches.Load()-asked)
	}
	checkSource := func(name string, data []byte, source string) {
		t.Helper()
		w := fetch(name, data)
		if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), data) || w.Header().Get("X-Cratectl-Repository") != source {
			t.Fatal("group selection", name, w.Code, w.Header().Get("X-Cratectl-Repository"), "want", source)
		}
	}
	checkSource(group, model, local)
	checkSource(group, texture, mirror)
	// Management discovery and inspection must use the same elected source.
	// An absent or uncertain proxy binding cannot trigger upstream traffic.
	search := func(token, name string, data []byte, source string) {
		t.Helper()
		oid := crypt.Digest(data)
		base := "/api/v1/repositories/" + name + "/artifacts"
		n := batches.Load()
		request := lifecycleHTTP(t, s, token)
		w := request("GET", base+"?q="+strings.ToUpper(oid)+"&metadata=omit", nil, "")
		var page struct {
			Items []store.Artifact `json:"items"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil {
			t.Fatal("search", name, w.Code)
		}
		w = request("GET", base+"/reference?path="+url.QueryEscape(store.GitLFSObjectPath(oid)), nil, "")
		if batches.Load() != n {
			t.Fatal("discovery queried the upstream")
		}
		if source == "" {
			if len(page.Items) != 0 || (w.Code != 403 && w.Code != 404) {
				t.Fatal("hidden group object disclosed", name, len(page.Items), w.Code)
			}
			return
		}
		var detail store.Artifact
		if len(page.Items) != 1 || page.Items[0].Repository != source || page.Items[0].Digest != oid || !page.Items[0].MetadataOmitted ||
			w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &detail) != nil || detail.Repository != source || detail.Digest != oid || detail.MetadataOmitted {
			t.Fatal("search and inspection diverged", name, len(page.Items), w.Code)
		}
	}
	search(reader, group, model, local)
	search(reader, group, texture, mirror)
	search(reader, local, model, local)
	search(reader, mirror, texture, mirror)
	if w, _ := batch(owner, group, "upload", model, len(model)); w.Code != 405 {
		t.Fatal("upload to group", w.Code)
	}
	if _, err := run("writer", work, "-c", "lfs.url="+endpoint(group), "lfs", "push", "--all", "origin"); err == nil {
		t.Fatal("stock push to group succeeded")
	}
	if _, got := batch(reader, group, "download", texture, len(texture)+1); got.Error == nil || got.Error.Code != 422 {
		t.Fatal("group accepted wrong size")
	}

	// Resolve a transfer, then introduce an identical higher-priority copy.
	// Even with the same digest the old source cannot pass the final check.
	g, err := s.DB.Repository(ctx, admin, group)
	if err != nil {
		t.Fatal(err)
	}
	before, err := s.resolve(ctx, admin, g, store.GitLFSObjectPath(crypt.Digest(texture)), false)
	if err != nil || before.source.Name != mirror {
		t.Fatal("resolve group", err)
	}
	beforeDenial := single(reader, group, texture).Actions["download"].Href
	publish(local, texture)
	if _, err := s.guardResolved(ctx, admin, before); !errors.Is(err, store.ErrSourceChanged) {
		t.Fatal("changed preferred source was not detected", err)
	}
	decide(local, texture, "denied")
	if w := redeem(http.MethodGet, beforeDenial); w.Code != 403 {
		t.Fatal("group grant survived policy change", w.Code)
	}
	refused := func(name string, data []byte, status int) {
		t.Helper()
		got := single(reader, name, data)
		if got.Error == nil || got.Error.Code != status || got.Actions != nil {
			t.Fatal("unexpected group object status", name, got.Error, "want", status)
		}
	}
	refused(group, texture, 403)
	search(reader, group, texture, "")
	search(owner, group, texture, "")
	if _, _, err := clone("reader", group); err == nil {
		t.Fatal("clone fell through a denied copy")
	}
	decide(local, texture, "allowed")
	lifecycle(local, texture, "delete")
	refused(group, texture, 410)
	search(reader, group, texture, "")
	lifecycle(local, texture, "restore")
	checkSource(group, texture, local)
	search(reader, group, texture, local)
	// The two member copies of the texture must not duplicate it on a
	// later page. A scoped cursor traverses the elected paths both ways.
	pageURL := "/api/v1/repositories/" + group + "/artifacts?limit=1&metadata=omit"
	type searchPage struct {
		Items    []store.Artifact `json:"items"`
		Next     string           `json:"next"`
		Previous string           `json:"previous"`
	}
	readPage := func(cursor string) searchPage {
		t.Helper()
		w := lifecycleHTTP(t, s, reader)("GET", pageURL+"&cursor="+url.QueryEscape(cursor), nil, "")
		var page searchPage
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Items) != 1 || page.Items[0].Repository != local {
			t.Fatal("unexpected group page", w.Code, len(page.Items))
		}
		return page
	}
	firstPage := readPage("")
	secondPage := readPage(firstPage.Next)
	if firstPage.Next == "" || secondPage.Next != "" || secondPage.Previous == "" || firstPage.Items[0].Path >= secondPage.Items[0].Path ||
		readPage(secondPage.Previous).Items[0].Path != firstPage.Items[0].Path {
		t.Fatal("group search cursor omitted or duplicated an object")
	}
	if w := lifecycleHTTP(t, s, reader)("GET", pageURL+"&q=other&cursor="+url.QueryEscape(firstPage.Next), nil, ""); w.Code != 400 {
		t.Fatal("group cursor reused under a different query", w.Code)
	}

	const pinned, reviewed, fallback, uncached, noTTL = "cratectl-lfs-pin", "cratectl-lfs-reviewed", "cratectl-lfs-fallback", "cratectl-lfs-uncached", "cratectl-lfs-zero"
	zero := settings
	zero.Cache.NegativeSeconds = 0
	zero.Cache.FreshSeconds = 0
	mavenRepositories(t, s, admin,
		store.Repository{Name: pinned, Format: store.GitLFSFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{local, mirror}, NamespaceOwners: map[string]string{
				crypt.Digest(texture) + "/": mirror, crypt.Digest(ghost) + "/": mirror}}},
		store.Repository{Name: reviewed, Format: store.GitLFSFormat, Mode: "group", Access: "tenant", RequireReview: true,
			Settings: store.RepositorySettings{Members: []string{local, review}}},
		store.Repository{Name: fallback, Format: store.GitLFSFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{mirror, local}}},
		store.Repository{Name: uncached, Format: store.GitLFSFormat, Mode: "proxy", Access: "tenant", Settings: zero},
		store.Repository{Name: noTTL, Format: store.GitLFSFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{uncached, local}}})
	checkSource(pinned, texture, mirror)
	search(reader, pinned, texture, mirror)
	refused(reviewed, model, 403)
	search(reader, reviewed, model, "")
	decide(local, model, "allowed")
	checkSource(reviewed, model, local)
	publish(local, ghost)
	search(reader, fallback, ghost, "")
	asked = batches.Load()
	checkSource(fallback, ghost, local)
	search(reader, fallback, ghost, local)
	search(reader, pinned, ghost, "")
	checkSource(fallback, ghost, local)
	refused(pinned, ghost, 404)
	if batches.Load() != asked+1 {
		t.Fatal("a fresh negative was not reused")
	}
	checkSource(noTTL, ghost, local)
	checkSource(noTTL, ghost, local)
	if batches.Load() != asked+3 {
		t.Fatal("zero TTL needs one new absence proof per request", batches.Load()-asked)
	}
	// Concurrent redemptions share an origin fetch even when the resulting
	// cache binding expires immediately. A subsequent range can resume it.
	href := single(reader, noTTL, model).Actions["download"].Href
	u, err := url.Parse(href)
	if err != nil || href == "" {
		t.Fatal("missing group transfer URL")
	}
	asked = batches.Load()
	responses := make(chan *httptest.ResponseRecorder, 4)
	for range cap(responses) {
		go func() {
			w := httptest.NewRecorder()
			s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, u.Path, nil))
			responses <- w
		}()
	}
	for range cap(responses) {
		w := <-responses
		if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), model) || w.Header().Get("X-Cratectl-Repository") != uncached {
			t.Errorf("concurrent group transfer %d from %q", w.Code, w.Header().Get("X-Cratectl-Repository"))
		}
	}
	partial := httptest.NewRecorder()
	resume := httptest.NewRequest(http.MethodGet, u.Path, nil)
	resume.Header.Set("Range", "bytes=65536-")
	s.ServeHTTP(partial, resume)
	if partial.Code != 206 || !bytes.Equal(partial.Body.Bytes(), model[65536:]) || batches.Load() != asked+1 {
		t.Fatal("group resume", partial.Code, "origin requests", batches.Load()-asked)
	}
	shortLived := provision("lfs-group-revoked")
	early := single(shortLived, group, model)
	if err := store.Revoke(ctx, database.OwnerDSN, shortLived); err != nil {
		t.Fatal(err)
	}
	if w := redeem(http.MethodGet, early.Actions["download"].Href); w.Code != 401 {
		t.Fatal("revoked reader retained a group grant", w.Code)
	}
	outage := content("outage", 800)
	publish(local, outage)
	offline.Store(true)
	if w := fetch(fallback, outage); w.Code != 502 {
		t.Fatal("outage fell through to lower copy", w.Code)
	}
	checkSource(fallback, texture, mirror)
	offline.Store(false)
	publish(local, later)
	lifecycle(origin, later, "delete")
	// The transfer endpoint uses the shared artifact_deleted response. The
	// next batch reports a per-object 410 for this exact negative generation.
	if w := fetch(fallback, later); w.Code != 404 || !strings.Contains(w.Body.String(), "artifact_deleted") {
		t.Fatal("remote deletion did not stop the transfer", w.Code)
	}
	refused(fallback, later, 410)
	refused(mirror, later, 410)
	search(reader, fallback, later, "")
	// Older releases stored a remote 410 as an unvalidated 404. Require a
	// fresh remote answer before allowing a lower copy after an upgrade.
	if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE cratectl.retrievals SET last_status=404,validation_generation=0,validation_root=''
WHERE repository=$1 AND path=$2`, mirror, store.GitLFSObjectPath(crypt.Digest(later)))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	asked = batches.Load()
	if w := fetch(fallback, later); w.Code != 404 || batches.Load() != asked+1 {
		t.Fatal("ambiguous old negative authorized a lower copy", w.Code)
	}
	refused(fallback, later, 410)
	lifecycle(origin, later, "restore")

	// Configuration edits and member grant revocation withdraw old actions.
	old := single(reader, group, texture).Actions["download"].Href
	next := store.RepositorySettings{Members: []string{mirror, local}}
	if _, err := s.DB.ChangeConfiguration(ctx, admin, group, "lfs-group-reorder", "lfs-group-reorder-fp",
		store.ConfigurationRequest{ExpectedRevision: g.SourceRevision, Settings: &next, Reason: "Prefer verified mirror objects"}, 100); err != nil {
		t.Fatal(err)
	}
	if w := redeem(http.MethodGet, old); w.Code != 503 {
		t.Fatal("old grant survived group reconfiguration", w.Code)
	}
	checkSource(group, texture, mirror)
	const restricted, guarded = "cratectl-lfs-private", "cratectl-lfs-guarded"
	mavenRepositories(t, s, admin,
		store.Repository{Name: restricted, Format: store.GitLFSFormat, Mode: "hosted", Access: "restricted"},
		store.Repository{Name: guarded, Format: store.GitLFSFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{local, restricted}}})
	grant := func(read bool, key string) {
		t.Helper()
		if w := api("PUT", "/api/v1/repositories/"+restricted+"/grants", map[string]any{"actor": "lfs-proxy-reader", "read": read}, key); w.Code != 200 {
			t.Fatal("member grant", w.Code)
		}
	}
	refused(guarded, texture, 403)
	grant(true, "lfs-member-grant")
	search(reader, guarded, texture, local)
	old = single(reader, guarded, texture).Actions["download"].Href
	checkSource(guarded, texture, local)
	grant(false, "lfs-member-revoke")
	if w := lifecycleHTTP(t, s, reader)("GET", "/api/v1/repositories/"+guarded+"/artifacts?limit=1", nil, ""); w.Code != 403 {
		t.Fatal("group search accepted a revoked member grant", w.Code)
	}
	if w := redeem(http.MethodGet, old); w.Code != 403 {
		t.Fatal("group grant survived revocation on another member", w.Code)
	}
	refused(guarded, texture, 403)

	// Another tenant's equal repository name and object ID are its own.
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "lfs-proxy-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	otherIdentity, err := s.DB.Authenticate(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, otherIdentity, store.Repository{Name: proxy, Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: group, Format: store.GitLFSFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{proxy}}})
	if got := single(other, group, texture); got.Error == nil || got.Error.Code != 404 {
		t.Fatal("another tenant saw the group object")
	}
	search(other, group, texture, "")
	if got := single(other, proxy, model); got.Error == nil || got.Error.Code != 404 {
		t.Fatal("another tenant saw this tenant's cached object", got)
	}
	if n := foreignAuth.Load(); n != 0 {
		t.Fatal("the remote's credential went to another authority, or a request lacked it", n)
	}
}
