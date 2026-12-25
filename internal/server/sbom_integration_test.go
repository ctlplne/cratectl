//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

func syftTool(t *testing.T) string {
	t.Helper()
	if found, err := exec.LookPath("syft"); err == nil {
		return found
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(root, ".cache/cratectl-syft-1.57.2/syft")
	if _, err := os.Stat(local); err != nil {
		t.Fatal("stock syft is required; integration never silently skips", err)
	}
	return local
}

// npmProject writes a small npm project with a lockfile naming exact
// dependency versions and licenses.
func npmProject(t *testing.T, dir string, deps map[string]string, licenses ...map[string]string) {
	t.Helper()
	license := func(name string) string {
		if len(licenses) > 0 && licenses[0][name] != "" {
			return licenses[0][name]
		}
		return "MIT"
	}
	packages := map[string]any{"": map[string]any{"name": "acme-app", "version": "1.0.0", "license": "Apache-2.0", "dependencies": deps}}
	for name, version := range deps {
		packages["node_modules/"+name] = map[string]any{"version": version, "resolved": "https://registry.npmjs.org/" + name + "/-/" + name + "-" + version + ".tgz",
			"integrity": "sha512-" + strings.Repeat("A", 86) + "==", "license": license(name)}
	}
	lock, _ := json.MarshalIndent(map[string]any{"name": "acme-app", "version": "1.0.0", "lockfileVersion": 3, "requires": true, "packages": packages}, "", "  ")
	manifest, _ := json.MarshalIndent(map[string]any{"name": "acme-app", "version": "1.0.0", "license": "Apache-2.0", "dependencies": deps}, "", "  ")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), manifest, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), lock, 0600); err != nil {
		t.Fatal(err)
	}
}

// Stock syft generates SPDX 2.3, SPDX 3.0 JSON-LD and CycloneDX SBOMs for an
// npm project offline; stock curl attaches each to a published artifact's
// exact bytes and reads back the normalized components and the original
// documents. Readers cannot attach, malformed documents are refused, and
// another tenant sees nothing.
func TestSBOMsFromStockSyftAttachToArtifacts(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	syft := syftTool(t)
	p, done := newReplicationPair(t, "sbom-other")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "apps", Format: "generic", Mode: "hosted", Access: "tenant"})
	mavenPut(t, p.s, p.sourceOwner, "apps", "acme-app/1.0.0/acme-app.tgz", "acme app bundle\n")
	mavenPut(t, p.s, p.sourceOwner, "apps", "acme-app/1.1.0/acme-app.tgz", "acme app bundle 1.1\n")
	reader := provisionReader(t, p, "sbom-reader")
	private := t.TempDir()
	project := filepath.Join(private, "project")
	npmProject(t, project, map[string]string{"lodash": "4.17.20", "minimist": "1.2.5"})
	var out bytes.Buffer
	cmd := exec.Command(syft, "scan", "dir:"+project, "-o", "spdx-json="+filepath.Join(private, "sbom.spdx.json"), "-o", "cyclonedx-json="+filepath.Join(private, "sbom.cdx.json"),
		"-o", "spdx-json@3.0="+filepath.Join(private, "sbom.spdx3.json"))
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + private, "SYFT_CHECK_FOR_APP_UPDATE=false", "XDG_CACHE_HOME=" + filepath.Join(private, "cache")}
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatal("syft", err, out.String())
	}
	calls := 0
	call := func(token, method, target, file string) (int, string) {
		t.Helper()
		calls++
		header := filepath.Join(private, "h"+strconv.Itoa(calls))
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: attach-sbom-"+strconv.Itoa(calls)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + header, "--request", method}
		if file != "" {
			args = append(args, "--header", "Content-Type: application/json", "--data-binary", "@"+file)
		}
		var o bytes.Buffer
		c := exec.Command(curl, append(args, p.base+target)...)
		c.Env, c.Stdout = []string{"PATH=/usr/bin:/bin"}, &o
		if err := c.Run(); err != nil {
			t.Fatal("curl", err)
		}
		text := o.String()
		n := strings.LastIndexByte(text, '\n')
		code, _ := strconv.Atoi(text[n+1:])
		return code, text[:n]
	}
	target := "/api/v1/repositories/apps/sbom?path=" + url.QueryEscape("acme-app/1.0.0/acme-app.tgz")
	if code, _ := call(reader, "PUT", target, filepath.Join(private, "sbom.spdx.json")); code != 403 {
		t.Fatal("a reader attached an SBOM", code)
	}
	bad := filepath.Join(private, "bad.json")
	os.WriteFile(bad, []byte(`{"bomFormat":"NotABom"}`), 0600)
	if code, _ := call(p.sourceOwner, "PUT", target, bad); code != 400 {
		t.Fatal("a malformed SBOM was accepted", code)
	}
	if code, _ := call(p.sourceOwner, "PUT", "/api/v1/repositories/apps/sbom?path="+url.QueryEscape("missing/1.0/x.tgz"), filepath.Join(private, "sbom.spdx.json")); code != 404 {
		t.Fatal("an SBOM attached to a missing artifact", code)
	}
	// SPDX 3.0 JSON-LD attaches to a second artifact, so each format's
	// SBOM of the first stays as attached.
	target3 := "/api/v1/repositories/apps/sbom?path=" + url.QueryEscape("acme-app/1.1.0/acme-app.tgz")
	for _, f := range []struct{ file, format, target, artifact, spec string }{
		{"sbom.spdx.json", "spdx", target, "acme app bundle\n", "SPDX-2.3"},
		{"sbom.cdx.json", "cyclonedx", target, "acme app bundle\n", ""},
		{"sbom.spdx3.json", "spdx", target3, "acme app bundle 1.1\n", "SPDX-3.0.1"},
	} {
		target, digest := f.target, crypt.Digest([]byte(f.artifact))
		code, body := call(p.sourceOwner, "PUT", target, filepath.Join(private, f.file))
		if code != 201 || !strings.Contains(body, `"format":"`+f.format+`"`) || !strings.Contains(body, digest) {
			t.Fatal("attach", f.file, code, body)
		}
		code, body = call(reader, "GET", target+"&format="+f.format, "")
		var sbom store.SBOM
		if code != 200 || json.Unmarshal([]byte(body), &sbom) != nil || f.spec != "" && sbom.SpecVersion != f.spec {
			t.Fatal("read", f.file, code, body)
		}
		found := map[string]bool{}
		for _, c := range sbom.Components {
			found[c.PURL] = true
			if c.PURL == "pkg:npm/lodash@4.17.20" && (len(c.Licenses) == 0 || c.Licenses[0] != "MIT") {
				t.Fatal("license not normalized", f.format, c)
			}
		}
		if !found["pkg:npm/lodash@4.17.20"] || !found["pkg:npm/minimist@1.2.5"] || sbom.ArtifactDigest != digest {
			t.Fatal("components", f.file, sbom.Components, sbom.ArtifactDigest)
		}
		original, err := os.ReadFile(filepath.Join(private, f.file))
		if err != nil {
			t.Fatal(err)
		}
		code, body = call(reader, "GET", target+"&format="+f.format+"&document=1", "")
		if code != 200 || body != string(original) {
			t.Fatal("original document", f.format, code)
		}
	}
	if code, _ := call(p.replicaAdmin, "GET", target+"&format=spdx", ""); code != 404 {
		t.Fatal("another tenant read the SBOM", code)
	}
}
