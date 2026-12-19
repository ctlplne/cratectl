//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Stock Helm packages charts that are published to a source tenant; a
// replica in another tenant pulls them, and stock Helm adds the replica as a
// chart repository and pulls each chart with the source's exact bytes. The
// replica refuses uploads, and a source denial removes the chart from the
// replica's index.
func TestReplicationPullsHelmChartsWithStockHelm(t *testing.T) {
	replicationHelmChartsJourney(t, false, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsHelmChartsWithStockHelm(t *testing.T) {
	replicationHelmChartsJourney(t, false, true)
}

// The same journey with push replication: the source pushes its feed to a
// push replica in the other tenant.
func TestReplicationPushesHelmChartsWithStockHelm(t *testing.T) {
	replicationHelmChartsJourney(t, true, false)
}

func replicationHelmChartsJourney(t *testing.T, push, installations bool) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Fatal("stock helm is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "helm-replica", false, installations)
	defer done()
	p.pushMode = push
	const repo = "charts"
	p.replicaRepositories(repo, store.HelmFormat)
	private := t.TempDir()
	run := func(stdin string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(helm, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(helm), "HOME=" + private, "HELM_CONFIG_HOME=" + filepath.Join(private, "config"),
			"HELM_CACHE_HOME=" + filepath.Join(private, "cache"), "HELM_DATA_HOME=" + filepath.Join(private, "data"), "NO_PROXY=*", "no_proxy=*"}
		cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.Stdin = private, &out, &out, strings.NewReader(stdin)
		err := cmd.Run()
		return out.String(), err
	}
	must := func(args ...string) string {
		t.Helper()
		out, err := run("", args...)
		if err != nil {
			t.Fatal("helm", args, err, out)
		}
		return out
	}
	t.Logf("stock helm %s", strings.TrimSpace(must("version", "--short")))
	pack := func(name, version string) string {
		t.Helper()
		dir := filepath.Join(private, "src", name+"-"+version, name)
		for file, body := range map[string]string{
			"Chart.yaml":               "apiVersion: v2\nname: " + name + "\nversion: " + version + "\nappVersion: \"" + version + "\"\ndescription: replicated " + name + "\ntype: application\n",
			"values.yaml":              "replicas: 1\n",
			"templates/configmap.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\ndata:\n  chart: {{ .Chart.Name }}-{{ .Chart.Version }}\n",
		} {
			path := filepath.Join(dir, file)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
				t.Fatal("chart source", path, err)
			}
		}
		must("package", dir, "--destination", filepath.Dir(dir))
		return filepath.Join(filepath.Dir(dir), name+"-"+version+".tgz")
	}
	charts := map[string][]byte{}
	for _, c := range [][2]string{{"web", "1.0.0"}, {"web", "2.0.0"}, {"cache", "0.1.0"}} {
		file := pack(c[0], c[1])
		raw := mustRead(t, file)
		path := "charts/" + filepath.Base(file)
		if w := nugetHTTP(t, p.s, p.sourceOwner, "PUT", "/helm/"+repo+"/"+path, raw, "application/gzip"); w.Code != 201 {
			t.Fatal("publish", path, w.Code, w.Body.String())
		}
		charts[path] = raw
	}
	if got := p.sync(repo); got["copied"] != 3 {
		t.Fatal("first pass", got)
	}
	if out, err := run(p.replicaReader, "repo", "add", "replica", p.rbase+"/helm/"+repo, "--username", "token", "--password-stdin"); err != nil {
		t.Fatal("helm repo add", err, out)
	}
	pull := func(chart, version string) (string, error) {
		destination, err := os.MkdirTemp(private, "pull-*")
		if err != nil {
			t.Fatal(err)
		}
		if out, err := run("", "pull", "replica/"+chart, "--version", version, "--destination", destination); err != nil {
			return out, err
		}
		return filepath.Join(destination, chart+"-"+version+".tgz"), nil
	}
	for path, raw := range charts {
		name := strings.TrimSuffix(strings.TrimPrefix(path, "charts/"), ".tgz")
		cut := strings.LastIndex(name, "-")
		pulled, err := pull(name[:cut], name[cut+1:])
		if err != nil || !bytes.Equal(mustRead(t, pulled), raw) {
			t.Fatal("pulled chart differs", path, err, pulled)
		}
	}
	if w := nugetHTTP(t, p.rs, p.replicaAdmin, "PUT", "/helm/"+repo+"/charts/extra-1.0.0.tgz", charts["charts/cache-0.1.0.tgz"], "application/gzip"); w.Code != 405 {
		t.Fatal("upload to a replica", w.Code, w.Body.String())
	}

	// A source denial removes the chart from the replica's index.
	p.deny(repo, "charts/web-2.0.0.tgz", crypt.Digest(charts["charts/web-2.0.0.tgz"]))
	if got := p.sync(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	must("repo", "update", "replica")
	if out, err := pull("web", "2.0.0"); err == nil {
		t.Fatal("pulled a chart withdrawn at the source", out)
	}
	if pulled, err := pull("web", "1.0.0"); err != nil || !bytes.Equal(mustRead(t, pulled), charts["charts/web-1.0.0.tgz"]) {
		t.Fatal("remaining chart", err)
	}
}

// A Helm proxy's cached charts replicate to a hosted replica (ADR 0197).
// Stock helm pulls a signed chart from an origin through the source tenant's
// proxy, verifying its provenance, which caches both files at digest-pinned
// paths; a replica in another tenant pulls the proxy's feed, which names the
// cached files at their hosted paths, and stock helm verifies and pulls the
// chart from the replica with the origin's bytes. A chart the proxy has not
// fetched is not replicated until a client pulls it through the proxy; a
// denial at the proxy withdraws it from the replica.
func TestReplicationPullsHelmProxyChartsWithStockHelm(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Fatal("stock helm is required; integration never silently skips", err)
	}
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Fatal("stock gpg is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "helm-proxy-replica", false, false)
	defer done()
	p.s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	private := t.TempDir()
	// The publisher's key; gpg-agent's socket needs a short home path and
	// the agent stops with the test.
	home, err := os.MkdirTemp("", "gpg")
	if err != nil {
		t.Fatal(err)
	}
	gpgEnv := []string{"PATH=/usr/bin:/bin:" + filepath.Dir(gpg), "GNUPGHOME=" + home, "HOME=" + home}
	defer func() {
		cmd := exec.Command(filepath.Join(filepath.Dir(gpg), "gpgconf"), "--kill", "gpg-agent")
		cmd.Env = gpgEnv
		_ = cmd.Run()
		os.RemoveAll(home)
	}()
	if err := os.Chmod(home, 0700); err != nil {
		t.Fatal(err)
	}
	runGPG := func(output string, args ...string) {
		t.Helper()
		var out, stderr bytes.Buffer
		cmd := exec.Command(gpg, append([]string{"--batch", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...)
		cmd.Env, cmd.Stdout, cmd.Stderr = gpgEnv, &out, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatal("gpg", args, err, stderr.String())
		}
		if output != "" {
			if err := os.WriteFile(output, out.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	const signer = "Chart Publisher <chart@example.invalid>"
	secret, public := filepath.Join(private, "chart-secret.gpg"), filepath.Join(private, "chart.gpg")
	runGPG("", "--quick-gen-key", signer, "rsa3072", "sign", "1d")
	runGPG(secret, "--export-secret-keys", signer)
	runGPG(public, "--export", signer)
	run := func(stdin string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(helm, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(helm), "HOME=" + private, "HELM_CONFIG_HOME=" + filepath.Join(private, "config"),
			"HELM_CACHE_HOME=" + filepath.Join(private, "cache"), "HELM_DATA_HOME=" + filepath.Join(private, "data"), "NO_PROXY=*", "no_proxy=*"}
		cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.Stdin = private, &out, &out, strings.NewReader(stdin)
		err := cmd.Run()
		return out.String(), err
	}
	must := func(stdin string, args ...string) string {
		t.Helper()
		out, err := run(stdin, args...)
		if err != nil {
			t.Fatal("helm", args, err, out)
		}
		return out
	}
	// The origin is a stock-Helm index of a signed chart and an unsigned one.
	origin := filepath.Join(private, "origin")
	charts := map[string][]byte{}
	for _, c := range [][2]string{{"web", "1.0.0"}, {"cache", "0.1.0"}} {
		dir := filepath.Join(private, "src", c[0])
		for file, body := range map[string]string{"Chart.yaml": "apiVersion: v2\nname: " + c[0] + "\nversion: " + c[1] + "\ndescription: proxied " + c[0] + "\ntype: application\n", "values.yaml": "replicas: 1\n"} {
			if err := os.MkdirAll(dir, 0700); err != nil || os.WriteFile(filepath.Join(dir, file), []byte(body), 0600) != nil {
				t.Fatal("chart source", file, err)
			}
		}
		args := []string{"package", dir, "--destination", origin}
		if c[0] == "web" {
			args = append(args, "--sign", "--key", "Chart Publisher", "--keyring", secret)
		}
		must("", args...)
		charts[c[0]] = mustRead(t, filepath.Join(origin, c[0]+"-"+c[1]+".tgz"))
	}
	provenance := mustRead(t, filepath.Join(origin, "web-1.0.0.tgz.prov"))
	must("", "repo", "index", origin)
	upstreamServer := httptest.NewServer(http.FileServer(http.Dir(origin)))
	defer upstreamServer.Close()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "mirror", Format: store.HelmFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: upstreamServer.URL + "/", Networks: []string{"127.0.0.1/32"}},
			Cache: store.CacheSettings{FreshSeconds: 180, StaleSeconds: 120, NegativeSeconds: 20}}})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: "edge", Format: store.HelmFormat, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
			Source: upstream.Config{URL: p.base + "/api/v1/repositories/mirror/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}}}})
	pull := func(repo, chart, version string, verify bool) ([]byte, error) {
		destination, err := os.MkdirTemp(private, "pull-*")
		if err != nil {
			t.Fatal(err)
		}
		args := []string{"pull", repo + "/" + chart, "--version", version, "--destination", destination}
		if verify {
			args = append(args, "--verify", "--keyring", public)
		}
		if out, err := run("", args...); err != nil {
			return nil, errors.New(out)
		}
		if verify {
			if got := mustRead(t, filepath.Join(destination, chart+"-"+version+".tgz.prov")); !bytes.Equal(got, provenance) {
				t.Fatal("pulled provenance differs", repo)
			}
		}
		return os.ReadFile(filepath.Join(destination, chart+"-"+version+".tgz"))
	}
	// Stock helm fills the proxy's cache with the signed chart and its
	// provenance file.
	must(p.sourceOwner, "repo", "add", "mirror", p.base+"/helm/mirror", "--username", "token", "--password-stdin")
	if got, err := pull("mirror", "web", "1.0.0", true); err != nil || !bytes.Equal(got, charts["web"]) {
		t.Fatal("verified pull through the proxy", err)
	}
	if got := p.replicate("edge"); got["copied"] != 2 {
		t.Fatal("first pass copies only the cached chart and its provenance", got)
	}
	must(p.replicaReader, "repo", "add", "edge", p.rbase+"/helm/edge", "--username", "token", "--password-stdin")
	if got, err := pull("edge", "web", "1.0.0", true); err != nil || !bytes.Equal(got, charts["web"]) {
		t.Fatal("verified pull from the replica", err)
	}
	if _, err := pull("edge", "cache", "0.1.0", false); err == nil {
		t.Fatal("a chart the proxy never fetched reached the replica")
	}
	// A chart pulled through the proxy later reaches the replica on the next
	// pass; the proxy's catalog is never replicated.
	if got, err := pull("mirror", "cache", "0.1.0", false); err != nil || !bytes.Equal(got, charts["cache"]) {
		t.Fatal("second pull through the proxy", err)
	}
	if got := p.replicate("edge"); got["copied"] != 1 || got["unchanged"] != 2 {
		t.Fatal("second pass", got)
	}
	must("", "repo", "update", "edge")
	if got, err := pull("edge", "cache", "0.1.0", false); err != nil || !bytes.Equal(got, charts["cache"]) {
		t.Fatal("pull of the second chart from the replica", err)
	}
	for path := range p.artifacts("mirror") {
		if !strings.HasPrefix(path, "charts/") {
			t.Fatal("the proxy's feed names a path a hosted repository would not serve", path)
		}
	}
	// A denial at the proxy withdraws the chart from the replica.
	digest := crypt.Digest(charts["web"])
	p.deny("mirror", "sha256/"+digest+"/web-1.0.0.tgz", digest)
	if got := p.replicate("edge"); got["withdrawn"] < 1 {
		t.Fatal("denial pass", got)
	}
	must("", "repo", "update", "edge")
	if _, err := pull("edge", "web", "1.0.0", false); err == nil {
		t.Fatal("a chart denied at the proxy stayed on the replica")
	}
	if w := nugetHTTP(t, p.rs, p.replicaReader, "GET", "/helm/edge/charts/web-1.0.0.tgz.prov", nil, ""); w.Code == 200 {
		t.Fatal("the replica served the provenance of a withdrawn chart", w.Code)
	}
}
