//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock OpenTofu against a real cratectld process: a module publication
// cut off midway lists no version; after a full publication the daemon is
// killed and restarted, and stock tofu resolves the newest version, downloads
// it and applies it, while a different archive for a published version is
// refused.
func TestTerraformSurviveDaemonRestartAndInterruptedPublication(t *testing.T) {
	for _, client := range iacClients(t) {
		t.Run(client.name, func(t *testing.T) { terraformRestartJourney(t, client.path) })
	}
}

func terraformRestartJourney(t *testing.T, tofu string) {
	const tenant, repo = "tf-process", "modules"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-tofu")
	if code, out := f.request("POST", "/api/v1/repositories", "tf-process-repository", map[string]any{"name": repo, "format": "terraform", "mode": "hosted"}); code != 0 {
		t.Fatal("create the Terraform repository", string(out))
	}
	if code, out := f.request("POST", "/api/v1/repositories", "tf-process-group", map[string]any{"name": repo + "-all", "format": "terraform", "mode": "group",
		"settings": map[string]any{"members": []string{repo}}}); code != 0 {
		t.Fatal("create the Terraform group", string(out))
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), f.database.OwnerDSN, tenant, "tf-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(reclaimPublicURL, "http://")
	archive := func(salutation string) []byte {
		t.Helper()
		var out bytes.Buffer
		z := gzip.NewWriter(&out)
		w := tar.NewWriter(z)
		body := "output \"salutation\" {\n  value = \"" + salutation + "\"\n}\n"
		if err := w.WriteHeader(&tar.Header{Name: "main.tf", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
		if w.Close() != nil || z.Close() != nil {
			t.Fatal("module archive")
		}
		return out.Bytes()
	}
	publish := func(version string, data []byte) int {
		t.Helper()
		code, _ := f.hosted("PUT", "/terraform/"+repo+"/v1/modules/example/words/null/"+version, data)
		return code
	}
	if code := publish("1.0.0", archive("Hello from 1.0.0")); code != 201 {
		t.Fatal("publish 1.0.0", code)
	}
	versions := func() []string {
		t.Helper()
		code, raw := f.hosted("GET", "/terraform/"+repo+"/v1/modules/example/words/null/versions", nil)
		var listing struct {
			Modules []struct{ Versions []struct{ Version string } }
		}
		if code != 200 || json.Unmarshal(raw, &listing) != nil || len(listing.Modules) != 1 {
			t.Fatal("versions", code, string(raw))
		}
		out := []string{}
		for _, v := range listing.Modules[0].Versions {
			out = append(out, v.Version)
		}
		return out
	}

	// A publication cut off midway lists no version.
	second := archive("Hello from 1.1.0")
	conn, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "PUT /terraform/%s/v1/modules/example/words/null/1.1.0 HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nContent-Type: application/gzip\r\nContent-Length: %d\r\n\r\n", repo, host, f.admin, len(second))
	conn.Write(second[:len(second)/2])
	conn.Close()
	if got := versions(); strings.Join(got, ",") != "1.0.0" {
		t.Fatal("an interrupted publication listed a version", got)
	}

	// A full publication, then the daemon restarts; tofu applies 1.1.0.
	if code := publish("1.1.0", second); code != 201 {
		t.Fatal("publish 1.1.0", code)
	}
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-tofu-restarted")
	private := t.TempDir()
	config := filepath.Join(private, "tofurc")
	if err := os.WriteFile(config, []byte("host \""+host+"\" {\n  services = {\n    \"modules.v1\" = \""+reclaimPublicURL+"/terraform/_/modules/\"\n  }\n}\n"+
		"credentials \""+host+"\" {\n  token = \""+reader+"\"\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configure := func(name, source string) string {
		t.Helper()
		dir := filepath.Join(private, name)
		if err := os.MkdirAll(dir, 0o700); err != nil || os.WriteFile(filepath.Join(dir, "main.tf"), []byte("module \"words\" {\n  source  = \""+host+"/"+source+
			"__example/words/null\"\n  version = \"~> 1.0\"\n}\noutput \"salutation\" {\n  value = module.words.salutation\n}\n"), 0o600) != nil {
			t.Fatal("configuration", err)
		}
		return dir
	}
	app := configure("app", repo)
	runTofuIn := func(dir string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(tofu, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(tofu), "HOME=" + private, "TMPDIR=" + private, "TF_CLI_CONFIG_FILE=" + config,
			"TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1", "NO_PROXY=*", "no_proxy=*"}
		if err := cmd.Run(); err != nil {
			t.Fatal("tofu", args, err, out.String())
		}
		return out.String()
	}
	runTofu := func(args ...string) string { t.Helper(); return runTofuIn(app, args...) }
	runTofu("init", "-input=false", "-no-color")
	runTofu("apply", "-auto-approve", "-input=false", "-no-color")
	if got := strings.TrimSpace(runTofu("output", "-raw", "salutation")); got != "Hello from 1.1.0" {
		t.Fatal("tofu output after restart", got)
	}
	// The group over the repository serves the same module after the
	// restart.
	grouped := configure("group-app", repo+"-all")
	runTofuIn(grouped, "init", "-input=false", "-no-color")
	runTofuIn(grouped, "apply", "-auto-approve", "-input=false", "-no-color")
	if got := strings.TrimSpace(runTofuIn(grouped, "output", "-raw", "salutation")); got != "Hello from 1.1.0" {
		t.Fatal("tofu output through the group after restart", got)
	}
	if code := publish("1.1.0", archive("Replaced")); code < 400 {
		t.Fatal("a different archive replaced a published version after restart", code)
	}
}
