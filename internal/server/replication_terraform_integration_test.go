//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Terraform modules published to a source tenant replicate to a replica in
// another tenant, and stock OpenTofu resolves, downloads and applies the
// nested module graph from the replica. The replica refuses publication, and
// a source denial of the inner module makes a fresh init fail.
func TestReplicationPullsTerraformModulesWithStockTofu(t *testing.T) {
	replicationTerraformModulesJourney(t, false, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsTerraformModulesWithStockTofu(t *testing.T) {
	replicationTerraformModulesJourney(t, false, true)
}

// The same journey with push replication: the source pushes its feed to a
// push replica in the other tenant.
func TestReplicationPushesTerraformModulesWithStockTofu(t *testing.T) {
	replicationTerraformModulesJourney(t, true, false)
}

func replicationTerraformModulesJourney(t *testing.T, push, installations bool) {
	tofu, err := exec.LookPath("tofu")
	if err != nil {
		if tofu, err = exec.LookPath("terraform"); err != nil {
			t.Fatal("stock tofu or terraform is required; integration never silently skips", err)
		}
	}
	p, done := newReplicationPairOn(t, "tf-replica", false, installations)
	defer done()
	p.pushMode = push
	const repo = "modules"
	p.replicaRepositories(repo, store.TerraformFormat)
	host := strings.TrimPrefix(p.base, "http://")
	if strings.HasPrefix(host, "[") {
		// OpenTofu refuses an IPv6 address. The consumer's configuration maps
		// this name to the replica, so any host name serves.
		host = "source.example.test"
	}
	module := func(files map[string]string) []byte {
		t.Helper()
		var out bytes.Buffer
		z := gzip.NewWriter(&out)
		w := tar.NewWriter(z)
		for _, name := range []string{"main.tf", "outputs.tf", "README.md"} {
			body, ok := files[name]
			if !ok {
				continue
			}
			if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write([]byte(body))
		}
		if w.Close() != nil || z.Close() != nil {
			t.Fatal("module archive")
		}
		return out.Bytes()
	}
	words := module(map[string]string{"main.tf": "output \"salutation\" {\n  value = \"Hello from a replica\"\n}\n", "README.md": "# words\n"})
	greeter := module(map[string]string{
		"main.tf":    "module \"words\" {\n  source  = \"" + host + "/" + repo + "__example/words/null\"\n  version = \"~> 1.0\"\n}\n",
		"outputs.tf": "output \"greeting\" {\n  value = module.words.salutation\n}\n",
	})
	for address, archive := range map[string][]byte{"example/words/null": words, "example/greeter/null": greeter} {
		if w := nugetHTTP(t, p.s, p.sourceOwner, http.MethodPut, "/terraform/"+repo+"/v1/modules/"+address+"/1.0.0", archive, "application/gzip"); w.Code != 201 {
			t.Fatal("publish", address, w.Code, w.Body.String())
		}
	}
	if got := p.sync(repo); got["copied"] != 2 {
		t.Fatal("first pass", got)
	}
	private := t.TempDir()
	config := filepath.Join(private, "tofurc")
	// Module sources name the source's host; the consumer's configuration
	// maps that host to the replica's registry, as for any registry mirror.
	if err := os.WriteFile(config, []byte("host \""+host+"\" {\n  services = {\n    \"modules.v1\" = \""+p.rbase+"/terraform/_/modules/\"\n  }\n}\n"+
		"credentials \""+host+"\" {\n  token = \""+p.replicaReader+"\"\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	apps := 0
	init := func() (string, string, error) {
		apps++
		app := filepath.Join(private, "app", strings.Repeat("x", apps))
		if err := os.MkdirAll(app, 0700); err != nil || os.WriteFile(filepath.Join(app, "main.tf"), []byte("module \"greeter\" {\n  source  = \""+host+"/"+repo+
			"__example/greeter/null\"\n  version = \"~> 1.0\"\n}\noutput \"greeting\" {\n  value = module.greeter.greeting\n}\n"), 0600) != nil {
			t.Fatal("configuration", err)
		}
		var out bytes.Buffer
		cmd := exec.Command(tofu, "init", "-input=false", "-no-color")
		cmd.Dir, cmd.Stdout, cmd.Stderr = app, &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(tofu), "HOME=" + private, "TMPDIR=" + private, "TF_CLI_CONFIG_FILE=" + config,
			"TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1", "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		return app, out.String(), err
	}
	app, out, err := init()
	if err != nil {
		t.Fatal("tofu init from the replica", err, out)
	}
	apply := exec.Command(tofu, "apply", "-auto-approve", "-input=false", "-no-color")
	apply.Dir = app
	apply.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(tofu), "HOME=" + private, "TMPDIR=" + private, "TF_CLI_CONFIG_FILE=" + config,
		"TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1", "NO_PROXY=*", "no_proxy=*"}
	if applied, err := apply.CombinedOutput(); err != nil || !strings.Contains(string(applied), `greeting = "Hello from a replica"`) {
		t.Fatal("tofu apply from the replica", err, string(applied))
	}
	if w := nugetHTTP(t, p.rs, p.replicaAdmin, http.MethodPut, "/terraform/"+repo+"/v1/modules/example/extra/null/1.0.0", words, "application/gzip"); w.Code != 405 {
		t.Fatal("publish to a replica", w.Code, w.Body.String())
	}

	// A source denial of the inner module withdraws it from the replica.
	denied := false
	for path, digest := range p.artifacts(repo) {
		if digest == crypt.Digest(words) {
			p.deny(repo, path, digest)
			denied = true
		}
	}
	if !denied {
		t.Fatal("source holds no words module", p.artifacts(repo))
	}
	if got := p.sync(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if _, out, err := init(); err == nil {
		t.Fatal("tofu init resolved a module withdrawn at the source", out)
	}
	t.Log("stock", strings.SplitN(func() string { v, _ := exec.Command(tofu, "version").Output(); return string(v) }(), "\n", 2)[0])
}
