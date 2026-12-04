//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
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
	server.Start()
	defer server.Close()
	s.PublicURL = server.URL
	config := upstream.Config{URL: server.URL + originBase, Networks: s.PrivateUpstreamNetworks, CredentialRef: "lfs-proxy-origin"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	settings := store.RepositorySettings{Upstream: &config, Cache: store.CacheSettings{FreshSeconds: 1, StaleSeconds: 600, NegativeSeconds: 300},
		DownloadSources: []upstream.Config{{URL: server.URL + "/lfs/_grant/", Networks: s.PrivateUpstreamNetworks},
			{URL: server.URL + "/storage/", Networks: s.PrivateUpstreamNetworks, AllowSignedQuery: true}}}
	mavenRepositories(t, s, admin,
		store.Repository{Name: origin, Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: proxy, Format: store.GitLFSFormat, Mode: "proxy", Access: "tenant", Settings: settings},
		store.Repository{Name: review, Format: store.GitLFSFormat, Mode: "proxy", Access: "tenant", RequireReview: true, Settings: settings})
	for _, refused := range []store.Repository{
		{Name: "cratectl-lfs-group", Format: store.GitLFSFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{proxy}}},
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
			"[credential]\n\thelper = \"!f() { test \\\"$1\\\" = get && echo username=lfs && echo password=" + token + "; }; f\"\n"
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
	lifecycle := func(data []byte, action string) {
		t.Helper()
		path := store.GitLFSObjectPath(crypt.Digest(data))
		state, err := s.DB.ArtifactState(ctx, admin, proxy, path)
		if err != nil {
			t.Fatal(err)
		}
		if w := api("PUT", "/api/v1/repositories/"+proxy+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: path, Digest: crypt.Digest(data),
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned Git LFS proxy lifecycle proof"}, "git-lfs-proxy-"+action); w.Code != 200 {
			t.Fatalf("%s: %d %.250s", action, w.Code, w.Body.String())
		}
	}
	lifecycle(texture, "delete")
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
	lifecycle(texture, "restore")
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
	mavenRepositories(t, s, otherIdentity, store.Repository{Name: proxy, Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"})
	if got := single(other, proxy, model); got.Error == nil || got.Error.Code != 404 {
		t.Fatal("another tenant saw this tenant's cached object", got)
	}
	if n := foreignAuth.Load(); n != 0 {
		t.Fatal("the remote's credential went to another authority, or a request lacked it", n)
	}
}
