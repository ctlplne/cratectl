//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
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
// of a cached object refuses it, uploads are refused, and an expired catalog
// is not served once the upstream rejects the proxy's credential.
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
