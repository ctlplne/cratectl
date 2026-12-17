//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/hfhub"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock hf uploads a model to a hosted Hub repository in a source tenant; a
// proxy of that Hub in another tenant resolves main to the upstream commit,
// records its tree, and stock hf downloads every inline and LFS file through
// the proxy with exact bytes. A new upstream commit is served after the
// catalog refreshes, the pinned earlier commit stays downloadable, a denial
// of a cached object refuses it, uploads are refused, an expired catalog is
// served stale through an outage, and it is not served once the upstream
// rejects the proxy's credential.
func TestHuggingFaceProxyServesVerifiedUpstreamRevisionsWithStockHF(t *testing.T) {
	hfCLI, err := exec.LookPath("hf")
	if err != nil {
		t.Fatal("stock hf (huggingface_hub) is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "hf-proxy-site")
	defer done()
	ctx := context.Background()
	const hosted, proxy = "hub", "hub-proxy"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: hosted, Format: store.HuggingFaceFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: proxy, Format: store.HuggingFaceFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: p.base + "/huggingface/" + hosted + "/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-hub"},
			Cache: store.CacheSettings{FreshSeconds: 60, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	private := t.TempDir()
	runs := 0
	hf := func(endpoint, token string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		var out bytes.Buffer
		cmd := exec.Command(hfCLI, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(hfCLI) + ":/usr/bin:/bin", "HOME=" + home, "HF_HOME=" + filepath.Join(home, "hf"),
			"HF_ENDPOINT=" + p.base + "/huggingface/" + endpoint, "HF_HUB_DISABLE_XET=1", "HF_HUB_DISABLE_TELEMETRY=1", "DO_NOT_TRACK=1",
			"HF_HUB_DISABLE_UPDATE_CHECK=1", "HF_HUB_DISABLE_PROGRESS_BARS=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8", "HF_TOKEN=" + token}
		err := cmd.Run()
		return out.String(), err
	}
	write := func(files map[string][]byte) string {
		dir := filepath.Join(private, "model-"+strconv.Itoa(runs))
		for name, body := range files {
			path := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, body, 0600) != nil {
				t.Fatal("model file", name, err)
			}
		}
		return dir
	}
	first := map[string][]byte{"config.json": []byte(`{"layers": 2}` + "\n"), "README.md": []byte("# demo/tiny\n"), "weights/model.safetensors": hfBytes(5, 300<<10)}
	if out, err := hf(hosted, p.sourceOwner, "repos", "create", "demo/tiny", "--repo-type", "model"); err != nil {
		t.Fatal("repos create", err, out)
	}
	if out, err := hf(hosted, p.sourceOwner, "upload", "demo/tiny", write(first), ".", "--commit-message", "first weights"); err != nil {
		t.Fatal("upload", err, out)
	}
	firstCommit, err := p.s.DB.HFHead(ctx, p.source, hosted, "model", "demo/tiny", hfhub.Branch)
	if err != nil {
		t.Fatal(err)
	}
	downloads := 0
	download := func(args ...string) (string, string, error) {
		downloads++
		dir := filepath.Join(private, "download", strconv.Itoa(downloads))
		out, err := hf(proxy, p.replicaReader, append([]string{"download", "demo/tiny", "--local-dir", dir}, args...)...)
		return dir, out, err
	}
	same := func(dir string, files map[string][]byte) {
		t.Helper()
		for name, body := range files {
			if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(got, body) {
				t.Fatal("proxied bytes differ", name, err)
			}
		}
	}
	dir, out, err := download()
	if err != nil {
		t.Fatal("download through the proxy", err, out)
	}
	same(dir, first)
	if out, err := hf(proxy, p.replicaReader, "upload", "demo/tiny", write(first), ".", "--commit-message", "into a proxy"); err == nil {
		t.Fatal("upload to a proxy accepted", out)
	}

	// A new upstream commit is served once the catalog refreshes; the earlier
	// commit stays downloadable by its ID.
	second := map[string][]byte{"config.json": []byte(`{"layers": 3}` + "\n"), "README.md": first["README.md"], "weights/model.safetensors": hfBytes(7, 310<<10)}
	if out, err := hf(hosted, p.sourceOwner, "upload", "demo/tiny", write(second), ".", "--commit-message", "second weights"); err != nil {
		t.Fatal("second upload", err, out)
	}
	expireProxyCache(t, p, proxy)
	dir, out, err = download()
	if err != nil {
		t.Fatal("download of the new commit", err, out)
	}
	same(dir, second)
	dir, out, err = download("--revision", firstCommit.ID)
	if err != nil {
		t.Fatal("download of the pinned earlier commit", err, out)
	}
	same(dir, first)

	// A denial of the cached new weights refuses them through the proxy.
	weights := store.HFProxyObjectPath("model", "demo/tiny", hfhub.File{LFS: true, SHA256: crypt.Digest(second["weights/model.safetensors"])})
	if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.replica, proxy, weights, crypt.Digest(second["weights/model.safetensors"]), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, out, err := download(); err == nil {
		t.Fatal("downloaded denied weights through the proxy", out)
	}

	// A group may list the proxy (ADR 0111): a hosted member owns the
	// repositories it holds although the proxy is listed first, and the proxy
	// serves the rest through the group.
	const local, mix = "hub-local", "hub-mix"
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: local, Format: store.HuggingFaceFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: mix, Format: store.HuggingFaceFormat, Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{proxy, local}}})
	localFiles := map[string][]byte{"config.json": []byte(`{"layers": 9}` + "\n"), "README.md": []byte("# local demo/tiny\n")}
	remoteFiles := map[string][]byte{"config.json": []byte(`{"layers": 4}` + "\n"), "README.md": []byte("# demo/remote\n")}
	for _, step := range []struct {
		endpoint, token, repo string
		files                 map[string][]byte
	}{{local, p.replicaAdmin, "demo/tiny", localFiles}, {hosted, p.sourceOwner, "demo/remote", remoteFiles}} {
		if out, err := hf(step.endpoint, step.token, "repos", "create", step.repo, "--repo-type", "model"); err != nil {
			t.Fatal("repos create", step.repo, err, out)
		}
		if out, err := hf(step.endpoint, step.token, "upload", step.repo, write(step.files), ".", "--commit-message", "group fixture"); err != nil {
			t.Fatal("upload", step.repo, err, out)
		}
	}
	viaGroup := func(repoID string) string {
		t.Helper()
		downloads++
		dir := filepath.Join(private, "download", strconv.Itoa(downloads))
		if out, err := hf(mix, p.replicaReader, "download", repoID, "--local-dir", dir); err != nil {
			t.Fatal("download through the group", repoID, err, out)
		}
		return dir
	}
	same(viaGroup("demo/tiny"), localFiles)
	same(viaGroup("demo/remote"), remoteFiles)
	// A namespace owner pinning a repository to the hosted member confines
	// it there: the group never falls through to the proxy for it.
	remotePrefix, _ := store.HFPrefix("model", "demo/remote")
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "hub-pinned", Format: store.HuggingFaceFormat, Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{proxy, local}, NamespaceOwners: map[string]string{remotePrefix: local}}})
	if out, err := hf("hub-pinned", p.replicaReader, "download", "demo/remote", "--local-dir", filepath.Join(private, "pinned")); err == nil {
		t.Fatal("a repository pinned to the hosted member came through the proxy", out)
	}
	// A reviewed group's review applies to what its proxy member serves.
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "hub-mix-reviewed", Format: store.HuggingFaceFormat, Mode: "group", Access: "tenant", RequireReview: true,
		Settings: store.RepositorySettings{Members: []string{proxy, local}}})
	if out, err := hf("hub-mix-reviewed", p.replicaReader, "download", "demo/remote", "--local-dir", filepath.Join(private, "reviewed")); err == nil {
		t.Fatal("a reviewed group served unreviewed proxy files", out)
	}

	// An outage: through a relay that can go offline, an expired catalog and
	// its cached objects are served stale, after the proxy asked the remote;
	// a repository never cached is unavailable.
	var offline atomic.Bool
	var calls atomic.Int64
	relay := func(w http.ResponseWriter, r *http.Request) bool {
		rest, ok := strings.CutPrefix(r.URL.Path, "/relay/")
		if !ok {
			return false
		}
		calls.Add(1)
		if offline.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		forwarded := r.Clone(r.Context())
		forwarded.URL.Path, forwarded.URL.RawPath, forwarded.RequestURI = "/"+rest, "", ""
		p.s.ServeHTTP(w, forwarded)
		return true
	}
	p.intercept.Store(&relay)
	defer p.intercept.Store(nil)
	p.s.UpstreamCredentials[p.replica.Tenant+"/relay-hub"] = UpstreamCredential{Value: p.s.UpstreamCredentials[p.replica.Tenant+"/source-hub"].Value,
		AllowedURL: p.base + "/relay/huggingface/"}
	const relayed = "hub-relay"
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: relayed, Format: store.HuggingFaceFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: p.base + "/relay/huggingface/" + hosted + "/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "relay-hub"},
			Cache: store.CacheSettings{FreshSeconds: 60, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	viaRelay := func(repoID string) (string, string, error) {
		downloads++
		dir := filepath.Join(private, "download", strconv.Itoa(downloads))
		out, err := hf(relayed, p.replicaReader, "download", repoID, "--local-dir", dir)
		return dir, out, err
	}
	dir, out, err = viaRelay("demo/remote")
	if err != nil {
		t.Fatal("download through the relayed proxy", err, out)
	}
	same(dir, remoteFiles)
	expireProxyCache(t, p, relayed)
	offline.Store(true)
	before := calls.Load()
	dir, out, err = viaRelay("demo/remote")
	if err != nil {
		t.Fatal("download a cached repository while the remote is down", err, out)
	}
	same(dir, remoteFiles)
	if calls.Load() == before {
		t.Fatal("the outage was not exercised: the proxy never asked the remote")
	}
	if _, out, err := viaRelay("demo/never"); err == nil {
		t.Fatal("downloaded an uncached repository while the remote is down", out)
	}
	offline.Store(false)

	// A rejected source is not an outage: once the catalog expires, the
	// proxy refuses rather than serving stale content (only transient
	// failures are served stale).
	if err := store.Revoke(ctx, p.ownerDSN, p.s.UpstreamCredentials[p.replica.Tenant+"/source-hub"].Value); err != nil {
		t.Fatal(err)
	}
	expireProxyCache(t, p, proxy)
	if _, out, err := download("--revision", firstCommit.ID); err == nil {
		t.Fatal("served content from a source that rejects the proxy", out)
	}
}

// expireProxyCache makes every cached entry of a proxy stale, as time would.
func expireProxyCache(t *testing.T, p *replicationPair, repo string) {
	t.Helper()
	ctx := context.Background()
	if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE cratectl.retrievals SET fresh_until=clock_timestamp()-interval '1 second' WHERE repository=$1`, repo)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// Stock hf downloads a public model from the Hugging Face Hub
// (https://huggingface.co) through a cratectl proxy. The Hub answers resolve
// for large files with redirects to signed storage (its CDN and Xet bridge),
// which the proxy follows only to configured download sources. Every file's
// size and every LFS file's SHA-256 match the Hub's own tree, and a local
// denial of a cached object stops a fresh download until it is lifted.
func TestHuggingFaceProxyOfThePublicHubWithStockHF(t *testing.T) {
	hfCLI, err := exec.LookPath("hf")
	if err != nil {
		t.Fatal("stock hf (huggingface_hub) is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "hf-public-site")
	defer done()
	ctx := context.Background()
	const model, proxy = "hf-internal-testing/tiny-random-BertModel", "hub-public"
	public := []string{"0.0.0.0/0", "::/0"}
	// Small files redirect to the Hub's own resolve cache with a query, and
	// large ones to signed storage on its CDN or Xet bridge.
	sources := []upstream.Config{{URL: "https://huggingface.co/api/resolve-cache/", Networks: public, AllowSignedQuery: true}}
	for _, host := range []string{"us.aws.cdn.hf.co", "eu.aws.cdn.hf.co", "cas-bridge.xethub.hf.co", "cdn-lfs.hf.co", "cdn-lfs-us-1.hf.co", "cdn-lfs-eu-1.hf.co", "cdn-lfs.huggingface.co"} {
		sources = append(sources, upstream.Config{URL: "https://" + host + "/", Networks: public, AllowSignedQuery: true})
	}
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: proxy, Format: store.HuggingFaceFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: "https://huggingface.co/", Networks: public}, DownloadSources: sources,
			Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60, AllowNoStore: true}}})
	private := t.TempDir()
	runs := 0
	download := func() (string, string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		dir := filepath.Join(private, "download", strconv.Itoa(runs))
		var out bytes.Buffer
		cmd := exec.Command(hfCLI, "download", model, "--local-dir", dir)
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(hfCLI) + ":/usr/bin:/bin", "HOME=" + home, "HF_HOME=" + filepath.Join(home, "hf"),
			"HF_ENDPOINT=" + p.base + "/huggingface/" + proxy, "HF_HUB_DISABLE_XET=1", "HF_HUB_DISABLE_TELEMETRY=1", "DO_NOT_TRACK=1",
			"HF_HUB_DISABLE_UPDATE_CHECK=1", "HF_HUB_DISABLE_PROGRESS_BARS=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8", "HF_TOKEN=" + p.replicaReader}
		err := cmd.Run()
		return dir, out.String(), err
	}
	dir, out, err := download()
	if err != nil {
		t.Fatal("download a public model through the proxy", err, out)
	}
	// The Hub's own tree is the reference for sizes and LFS digests.
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://huggingface.co/api/models/"+model+"/tree/main?recursive=true", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal("the Hub's tree", err)
	}
	var tree []struct {
		Type string `json:"type"`
		Path string `json:"path"`
		Size int64  `json:"size"`
		LFS  *struct {
			OID string `json:"oid"`
		} `json:"lfs"`
	}
	err = json.NewDecoder(response.Body).Decode(&tree)
	response.Body.Close()
	if err != nil || len(tree) == 0 {
		t.Fatal("the Hub's tree", err)
	}
	lfsObjects := 0
	var denied string
	for _, entry := range tree {
		if entry.Type != "file" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Path))
		if err != nil || int64(len(data)) != entry.Size {
			t.Fatal("downloaded file size differs from the Hub's", entry.Path, len(data), entry.Size, err)
		}
		if entry.LFS != nil {
			lfsObjects++
			if crypt.Digest(data) != entry.LFS.OID {
				t.Fatal("downloaded LFS file differs from the Hub's digest", entry.Path)
			}
			denied = entry.LFS.OID
		}
	}
	if lfsObjects == 0 {
		t.Fatal("the model has no LFS file, so no redirect was exercised")
	}
	objectPath := store.HFProxyObjectPath("model", model, hfhub.File{LFS: true, SHA256: denied})
	cached, err := p.s.DB.ArtifactForPublication(ctx, p.replica, proxy, objectPath)
	if err != nil || cached.Digest != denied {
		t.Fatal("the proxy did not cache the LFS object at its digest", objectPath, err)
	}
	decide := func(decision string) {
		t.Helper()
		if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, p.replica, proxy, objectPath, denied, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	if _, out, err := download(); err == nil {
		t.Fatal("downloaded a denied object through the proxy", out)
	}
	decide("allowed")
	if _, out, err := download(); err != nil {
		t.Fatal("download after the denial was lifted", err, out)
	}
}
