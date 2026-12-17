//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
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
