//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// miniforgeImage is Miniforge 26.9.4 with stock conda 26.9.4 and mamba 2.
const miniforgeImage = "docker.io/condaforge/miniforge3@sha256:006e761a6dcdb6e19e885c54616cad054c960a1191ce92fdf6fbbb9b34e9a279"

// Stock conda searches channels, creates environments from them and updates
// them, over HTTPS, with the credential in the address of the channel. It takes
// a native package and what that depends on from a hosted channel, from a proxy
// of it and through a group whose members own a package each. Grants, denials,
// tenants and wrong credentials hold for it, and mamba reads the same channel.
func TestCondaChannelsWithStockConda(t *testing.T) {
	docker := stockTool(t, "docker")
	p, done := newReplicationPairWith(t, "conda-client-other", true)
	defer done()
	base := strings.Replace(p.base, "127.0.0.1", "example.com", 1)
	p.s.PublicURL = base
	p.s.UpstreamCredentials[p.source.Tenant+"/vault-reader"] = UpstreamCredential{Value: p.sourceOwner, AllowedURL: p.base + "/conda/vault/"}
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "vault", Format: "conda", Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "lab", Format: "conda", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "mirror", Format: "conda", Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
			Upstream: &upstream.Config{URL: p.base + "/conda/vault/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "vault-reader"},
			Cache:    store.CacheSettings{FreshSeconds: 600, NegativeSeconds: 1, AllowNoStore: true, RequireChecksum: true}}},
		store.Repository{Name: "all", Format: "conda", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"lab", "mirror"}}})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "vault", Format: "conda", Mode: "hosted", Access: "tenant"})
	reader, stranger := provisionReader(t, p, "conda-reader"), provisionReader(t, p, "conda-stranger")
	galleryGrant(t, p.s, p.source, "vault", "conda-reader", true, false)

	run := func(args ...string) (string, error) {
		out, err := exec.CommandContext(t.Context(), docker, args...).CombinedOutput()
		return string(out), err
	}
	must := func(args ...string) string {
		t.Helper()
		out, err := run(args...)
		if err != nil {
			t.Fatal("docker", args[:min(len(args), 3)], err, out)
		}
		return out
	}
	if out, err := run("images", "-q", miniforgeImage); err != nil || strings.TrimSpace(out) == "" {
		must("pull", "--quiet", miniforgeImage)
	}
	suffix, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	name := "cratectl-conda-" + strings.ToLower(strings.Trim(suffix[:12], "-_"))
	must("run", "--detach", "--rm", "--name", name, "--add-host", "example.com:host-gateway", miniforgeImage, "sleep", "1800")
	t.Cleanup(func() { exec.Command(docker, "stop", "--time", "1", name).Run() })
	must("cp", p.caFile, name+":/root/ca.pem")
	t.Log(strings.TrimSpace(must("exec", name, "sh", "-c", "conda --version; mamba --version")))
	native := map[string]string{"x86_64": "linux-64", "aarch64": "linux-aarch64"}[strings.TrimSpace(must("exec", name, "uname", "-m"))]

	digests := map[string]string{}
	publish := func(token, repo, subdir, pkg, version, text string, dependencies ...string) string {
		t.Helper()
		path, body := condaModernFixture(t, subdir, pkg, version, "h0_0", 0, text, dependencies...)
		if w := mavenHTTP(t, p.s, token, "PUT", "/conda/"+repo+"/"+path, string(body)); w.Code != 201 {
			t.Fatal("publish", repo, path, w.Code, w.Body.String())
		}
		digests[path] = crypt.Digest(body)
		return path
	}
	publish(p.replicaAdmin, "vault", "noarch", "cratectl-words", "1.1.0", "the other tenant's words")
	publish(p.sourceOwner, "vault", "noarch", "cratectl-words", "1.0.0", "words one")
	newest := publish(p.sourceOwner, "vault", "noarch", "cratectl-words", "1.1.0", "words two")
	publish(p.sourceOwner, "vault", native, "cratectl-app", "1.0.0", "app one", "cratectl-words >=1.0")
	publish(p.sourceOwner, "lab", "noarch", "cratectl-lab", "3.0.0", "lab three", "cratectl-app")

	// channel is what a person writes into the configuration. A proxy, and a
	// group with one, name the channel of the catalogs that they serve now.
	channel := func(token, repo string) string {
		t.Helper()
		address := base + "/conda/" + repo
		if repo == "mirror" || repo == "all" {
			w := mavenHTTP(t, p.s, token, "GET", "/conda/"+repo+"/snapshot.json?subdir="+native, "")
			var snapshot struct{ Channel string }
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &snapshot) != nil || !strings.HasPrefix(snapshot.Channel, address) {
				t.Fatal("snapshot", repo, w.Code, w.Body.String())
			}
			address = snapshot.Channel
		}
		return strings.Replace(address, "https://", "https://token:"+url.QueryEscape(token)+"@", 1)
	}
	homes := 0
	// machine runs commands for one person in a home of its own. The image's own
	// configuration names a public channel, which $only leaves out.
	machine := func(token, address string) func(script string) (string, error) {
		t.Helper()
		homes++
		dir := "/w/" + strconv.Itoa(homes)
		must("exec", name, "mkdir", "-p", dir)
		must("cp", lifecycleFile(t, t.TempDir(), "condarc", []byte("channels:\n  - "+address+"\nchannel_priority: strict\nssl_verify: /root/ca.pem\nauto_update_conda: false\nnotify_outdated_conda: false\nreport_errors: false\nanaconda_upload: false\n")), name+":"+dir+"/condarc")
		return func(script string) (string, error) {
			t.Helper()
			out, err := run("exec", "--workdir", dir, "--env", "HOME="+dir, "--env", "CONDARC="+dir+"/condarc", "--env", "CONDA_PKGS_DIRS="+dir+"/pkgs", "--env", "CONDA_ENVS_PATH="+dir+"/envs", name, "sh", "-c", "only=\"--override-channels --channel $(sed -n 's/^  - //p' condarc)\"\n"+script)
			return strings.ReplaceAll(out, token, "[redacted]"), err
		}
	}
	// failures are what the proxies could not fetch, and why.
	failures := func() []string {
		var out []string
		if err := p.s.DB.Tx(t.Context(), p.source, false, func(tx pgx.Tx) error {
			rows, err := tx.Query(t.Context(), `SELECT repository||' '||path||' '||state||' '||last_status||' '||last_error FROM cratectl.retrievals WHERE state<>'ready' ORDER BY repository,path LIMIT 50`)
			if err != nil {
				return err
			}
			out, err = pgx.CollectRows(rows, pgx.RowTo[string])
			return err
		}); err != nil {
			t.Error(err)
		}
		return out
	}
	const words = "/share/cratectl-words/version.txt"
	for _, repo := range []string{"vault", "mirror", "all"} {
		sh := machine(reader, channel(reader, repo))
		if out, err := sh("conda search $only cratectl-words"); err != nil || !strings.Contains(out, "1.0.0") || !strings.Contains(out, "1.1.0") {
			t.Fatal("conda search", repo, err, out)
		}
		if out, err := sh("conda create $only --yes --quiet --name app cratectl-app >log 2>&1 || { cat log; exit 1; }; cat envs/app" + words); err != nil || out != "words two" {
			t.Fatal("conda create with a dependency", repo, err, out, failures())
		}
		if out, err := sh("conda create $only --yes --quiet --name old cratectl-words=1.0.0 >log 2>&1 || { cat log; exit 1; }; cat envs/old" + words + "; conda update $only --yes --quiet --name old cratectl-words >log 2>&1 || { cat log; exit 1; }; cat envs/old" + words); err != nil || out != "words onewords two" {
			t.Fatal("conda update", repo, err, out)
		}
	}
	if out, err := machine(reader, channel(reader, "all"))("conda create $only --yes --quiet --name lab cratectl-lab >log 2>&1 || { cat log; exit 1; }; cat envs/lab/share/*/version.txt; conda list --name lab"); err != nil ||
		!strings.HasPrefix(out, "app onelab threewords two") || !strings.Contains(out, "cratectl-lab") {
		t.Fatal("packages of two members in one environment", err, out)
	}
	if out, err := machine(reader, channel(reader, "vault"))("mamba create $only --yes --quiet --name app cratectl-app >log 2>&1 || { cat log; exit 1; }; cat envs/app" + words); err != nil || out != "words two" {
		t.Fatal("mamba create", err, out)
	}

	for who, token := range map[string]string{"a stranger": stranger, "a wrong credential": "not-a-valid-token-for-this-channel-00"} {
		if out, err := machine(token, channel(token, "vault"))("conda create $only --yes --name app cratectl-app"); err == nil {
			t.Fatal(who, "installed", out)
		}
	}
	if out, err := machine(p.replicaReader, channel(p.replicaReader, "vault"))("conda create $only --yes --quiet --name app cratectl-words >log 2>&1 || { cat log; exit 1; }; cat envs/app" + words); err != nil || out != "the other tenant's words" {
		t.Fatal("the other tenant's package of the same name", err, out)
	}
	decide := func(repo, decision string) {
		t.Helper()
		if err := p.s.DB.Tx(t.Context(), p.source, true, func(tx pgx.Tx) error {
			// A proxy keeps the package below the digest of its catalog.
			var path string
			if err := tx.QueryRow(t.Context(), `SELECT path FROM cratectl.artifacts WHERE repository=$1 AND digest=$2`, repo, digests[newest]).Scan(&path); err != nil {
				return err
			}
			_, err := store.Decide(t.Context(), tx, p.source, repo, path, digests[newest], decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, repo := range []string{"vault", "mirror"} {
		decide(repo, "denied")
		if out, err := machine(reader, channel(reader, repo))("conda create $only --yes --quiet --name app cratectl-app >log 2>&1 || { cat log; exit 1; }; cat envs/app" + words); err != nil || out != "words one" {
			t.Fatal("after a denial", repo, err, out)
		}
	}
	if err := store.Revoke(t.Context(), p.ownerDSN, reader); err != nil {
		t.Fatal(err)
	}
	if out, err := machine(reader, base+"/conda/vault")("conda create $only --yes --name app cratectl-app"); err == nil {
		t.Fatal("a revoked credential installed", out)
	}
}
