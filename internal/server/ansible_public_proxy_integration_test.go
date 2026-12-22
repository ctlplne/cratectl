//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock ansible-galaxy installs public collections from Ansible Galaxy
// (https://galaxy.ansible.com, a Galaxy NG server) through a cratectl proxy.
// Galaxy NG redirects its v3 listings and details to its distribution's
// path, which the proxy follows only inside the source and with its own page
// query, and redirects each artifact to a signed URL on its content path
// and then to object storage, which the proxy follows only into configured
// download sources. The cached artifacts are byte-identical to Galaxy's, a
// proxy without those sources refuses the artifact, and a local denial of
// the dependency's newest version makes a fresh install fall back to the
// version before it until the denial is lifted.
func TestAnsibleProxyOfThePublicGalaxyWithStockGalaxy(t *testing.T) {
	galaxyCLI, err := exec.LookPath("ansible-galaxy")
	if err != nil {
		t.Fatal("stock ansible-galaxy is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "galaxy-public-site")
	defer done()
	ctx := context.Background()
	// community.docker is about 600 KB; the harness's store keeps at most 1 MiB
	// per object, so the public listings and details get room too.
	if p.s.Blobs, err = blob.New(t.TempDir(), 64<<20); err != nil {
		t.Fatal(err)
	}
	public := []string{"0.0.0.0/0", "::/0"}
	const proxy = "galaxy-public"
	settings := func(sources ...upstream.Config) store.RepositorySettings {
		return store.RepositorySettings{Upstream: &upstream.Config{URL: "https://galaxy.ansible.com/api/", Networks: public}, DownloadSources: sources,
			Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}
	}
	mavenRepositories(t, p.s, p.replica,
		store.Repository{Name: proxy, Format: store.AnsibleFormat, Mode: "proxy", Access: "tenant", Settings: settings(
			upstream.Config{URL: "https://galaxy.ansible.com/api/pulp/content/published/", Networks: public, AllowSignedQuery: true},
			upstream.Config{URL: "https://ansible-galaxy-ng.s3.dualstack.us-east-1.amazonaws.com/artifact/", Networks: public, AllowSignedQuery: true})},
		store.Repository{Name: "galaxy-unsourced", Format: store.AnsibleFormat, Mode: "proxy", Access: "tenant", Settings: settings()})

	private := t.TempDir()
	runs := 0
	install := func(requirement string) (string, string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "runs", strconv.Itoa(runs))
		config := filepath.Join(home, "ansible.cfg")
		if err := os.MkdirAll(home, 0700); err != nil || os.WriteFile(config, []byte("[galaxy]\nserver_list = cratectl\n\n[galaxy_server.cratectl]\nurl = "+
			p.base+"/ansible/"+proxy+"/\ntoken = "+p.replicaReader+"\n"), 0600) != nil {
			t.Fatal("client configuration", err)
		}
		dest := filepath.Join(home, "collections")
		var out bytes.Buffer
		cmd := exec.Command(galaxyCLI, "collection", "install", "--no-cache", "-p", dest, requirement)
		cmd.Dir, cmd.Stdout, cmd.Stderr = home, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(galaxyCLI) + ":/usr/bin:/bin", "HOME=" + home, "ANSIBLE_CONFIG=" + config,
			"ANSIBLE_HOME=" + filepath.Join(home, "ansible-home"), "ANSIBLE_LOCAL_TEMP=" + filepath.Join(home, "tmp"),
			"ANSIBLE_GALAXY_DISPLAY_PROGRESS=false", "ANSIBLE_NOCOLOR=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8",
			// The full ansible package bundles collections in site-packages;
			// the client must fetch every dependency through the proxy.
			"ANSIBLE_COLLECTIONS_SCAN_SYS_PATH=False"}
		err := cmd.Run()
		return out.String(), filepath.Join(dest, "ansible_collections"), err
	}
	installed := func(root, namespace, name string) string {
		t.Helper()
		var manifest struct {
			Info struct{ Version string } `json:"collection_info"`
		}
		data, err := os.ReadFile(filepath.Join(root, namespace, name, "MANIFEST.json"))
		if err != nil || json.Unmarshal(data, &manifest) != nil {
			return ""
		}
		return manifest.Info.Version
	}
	// publicGet reads Galaxy directly, following its redirects as clients do.
	publicGet := func(raw string, limit int64) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal("Galaxy", raw, err)
		}
		defer response.Body.Close()
		data, err := io.ReadAll(io.LimitReader(response.Body, limit))
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatal("Galaxy", raw, response.StatusCode, err)
		}
		return data
	}
	const dependency = "library_inventory_filtering_v1"
	out, root, err := install("community.docker:==5.4.2")
	newest := installed(root, "community", dependency)
	if err != nil || installed(root, "community", "docker") != "5.4.2" || newest == "" {
		t.Fatal("ansible-galaxy install of public collections through the proxy", err, out)
	}
	// Each cached artifact is the exact archive Galaxy serves, pinned to the
	// SHA-256 its detail advertises.
	for name, version := range map[string]string{"docker": "5.4.2", dependency: newest} {
		raw := publicGet("https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/index/community/"+name+"/versions/"+version+"/", galaxy.MaxPageBytes)
		detail, err := galaxy.ParseVersionDetail(raw, "community", name, version)
		if err != nil {
			t.Fatal("Galaxy's detail", name, version, err)
		}
		data := publicGet(detail.URL, 16<<20)
		cached, err := p.s.DB.ArtifactForPublication(ctx, p.replica, proxy, galaxy.PinnedPath("community", name, version, detail.Digest))
		if crypt.Digest(data) != detail.Digest || err != nil || cached.Digest != detail.Digest {
			t.Fatal("the proxy's cached artifact differs from Galaxy's", name, version, err)
		}
	}

	// causes are the failures recorded for the unsourced proxy.
	causes := func() []string {
		t.Helper()
		var out []string
		if err := p.s.DB.Tx(ctx, p.replica, false, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT COALESCE(array_agg(DISTINCT last_error ORDER BY last_error),'{}') FROM cratectl.retrievals WHERE repository='galaxy-unsourced' AND last_error<>''`).Scan(&out)
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	// Without the download sources the signed redirect is not followed. This
	// one request reaches the public Galaxy without a client that retries, so
	// it is made again only while the recorded cause is a transient failure
	// there; a failure is kept for two seconds.
	detailPath := "/ansible/galaxy-unsourced/v3/collections/community/" + dependency + "/versions/" + newest + "/"
	detail := mavenHTTP(t, p.s, p.replicaReader, "GET", detailPath, "")
	for try := 1; detail.Code == http.StatusBadGateway && try < 3 && slices.Equal(causes(), []string{"transient_upstream_failure"}); try++ {
		t.Log("the public Galaxy failed for a moment; attempt", try)
		time.Sleep(3 * time.Second)
		detail = mavenHTTP(t, p.s, p.replicaReader, "GET", detailPath, "")
	}
	var advertised struct {
		DownloadURL string `json:"download_url"`
	}
	if detail.Code != http.StatusOK || json.Unmarshal(detail.Body.Bytes(), &advertised) != nil || !strings.HasPrefix(advertised.DownloadURL, p.s.PublicURL+"/ansible/galaxy-unsourced/sha256/") {
		t.Fatal("detail through the unsourced proxy", detail.Code, detail.Body.String(), causes())
	}
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", strings.TrimPrefix(advertised.DownloadURL, p.s.PublicURL), ""); w.Code != http.StatusBadGateway || !slices.Equal(causes(), []string{"upstream_authority_failure"}) {
		t.Fatal("a proxy did not refuse Galaxy's storage redirect to an unconfigured source", w.Code, w.Body.String(), causes())
	}

	// A local denial of the dependency's newest version withdraws it: a fresh
	// install takes the version before it, also fetched from Galaxy.
	pinned := func(version string) (string, string) {
		t.Helper()
		raw := publicGet("https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/index/community/"+dependency+"/versions/"+version+"/", galaxy.MaxPageBytes)
		d, err := galaxy.ParseVersionDetail(raw, "community", dependency, version)
		if err != nil {
			t.Fatal("Galaxy's detail", version, err)
		}
		return galaxy.PinnedPath("community", dependency, version, d.Digest), d.Digest
	}
	path, digest := pinned(newest)
	decide := func(decision string) {
		t.Helper()
		if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, p.replica, proxy, path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	out, root, err = install("community.docker:==5.4.2")
	previous := installed(root, "community", dependency)
	if err != nil || previous == "" || previous == newest {
		t.Fatal("install after denying the dependency's newest version", err, previous, out)
	}
	previousPath, previousDigest := pinned(previous)
	if cached, err := p.s.DB.ArtifactForPublication(ctx, p.replica, proxy, previousPath); err != nil || cached.Digest != previousDigest {
		t.Fatal("the fallback version was not cached from Galaxy", previous, err)
	}
	decide("allowed")
	if out, root, err := install("community.docker:==5.4.2"); err != nil || installed(root, "community", dependency) != newest {
		t.Fatal("install after the denial was lifted", err, out)
	}
}
