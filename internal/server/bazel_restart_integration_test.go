//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"strings"
	"testing"
)

// Stock Bazel against a real cratectld process: a module archive upload cut
// off midway publishes nothing; after a full publication the daemon is
// killed and restarted, and stock Bazel builds against the newest version
// and the earlier one with their exact files, while a published version is
// refused other bytes.
func TestBazelSurviveDaemonRestartAndInterruptedPublication(t *testing.T) {
	const tenant, repo = "bazel-process", "modules"
	p := newReclaimProcesses(t, tenant)
	serve := p.serve("cratectld-bazel")
	if code, out := p.request("POST", "/api/v1/repositories", "bazel-process-repository", map[string]any{"name": repo, "format": "bazel", "mode": "hosted"}); code != 0 {
		t.Fatal("create the Bazel registry", string(out))
	}
	reader := processReader(t, p, tenant, "bazel-reader")
	f := newBazelClients(t, reclaimPublicURL+"/bazel/"+repo+"/")
	module := func(version, greeting string) []byte {
		return bazelModuleArchive(t, "greet-"+version, map[string]string{
			"MODULE.bazel": "module(name = \"greet\", version = \"" + version + "\")\n",
			"BUILD.bazel":  "exports_files([\"greeting.txt\"])\n",
			"greeting.txt": greeting,
		})
	}
	archive := func(version string) string { return "archives/greet/" + version + "/greet-" + version + ".tar.gz" }
	if code, body := f.request(p.admin, "PUT", f.registry+f.archive, f.greet); code != "201" {
		t.Fatal("publish 1.0.0", code, body)
	}
	versions := func() string {
		t.Helper()
		code, body := f.request(p.admin, "GET", f.registry+"modules/greet/metadata.json", nil)
		if code != "200" {
			t.Fatal("metadata", code, body)
		}
		return body
	}

	// An archive upload cut off midway publishes nothing.
	next := module("1.1.0", "Hello from greet 1.1.0\n")
	interruptUpload(t, p, "/bazel/"+repo+"/"+archive("1.1.0"), next)
	if listed := versions(); strings.Contains(listed, `"1.1.0"`) || !strings.Contains(listed, `"1.0.0"`) {
		t.Fatal("an interrupted upload listed a version", listed)
	}

	// A full publication, then the daemon restarts.
	if code, body := f.request(p.admin, "PUT", f.registry+archive("1.1.0"), next); code != "201" {
		t.Fatal("publish 1.1.0", code, body)
	}
	_ = serve.Process.Kill()
	_ = serve.Wait()
	p.serve("cratectld-bazel-restarted")

	f.module, f.version, f.file = "greet", "1.1.0", "greeting.txt"
	if out, err := f.build(reader); err != nil || out != "Hello from greet 1.1.0\n" {
		t.Fatal("stock Bazel after the restart", err, out)
	}
	f.version = "1.0.0"
	if out, err := f.build(reader); err != nil || out != bazelGreeting {
		t.Fatal("the earlier version after the restart", err, out)
	}
	if code, raw := p.hosted("GET", "/bazel/"+repo+"/"+archive("1.1.0"), nil); code != 200 || !bytes.Equal(raw, next) {
		t.Fatal("the restarted daemon served other bytes", code)
	}
	if code, _ := f.request(p.admin, "PUT", f.registry+archive("1.1.0"), module("1.1.0", "Other bytes\n")); code != "409" {
		t.Fatal("a published version took other bytes", code)
	}
}
