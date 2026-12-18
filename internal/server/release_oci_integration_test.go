//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// An OCI release: stock curl pushes two images to a hosted OCI repository.
// Stock cosign 3 signs and attests the first, storing OCI referrers, and
// stock cosign 2 signs the second, storing a legacy .sig tag. A release
// names an image by tag and records its digest together with that
// signature evidence. Promotion records each image's whole graph and its
// evidence at the stage's repository, whose signature policy requires the
// trusted key, and tags the image with the release version and latest.
// Stock curl pulls the promoted images and stock cosign verifies them
// there. A later release moves latest, a rollback moves it back, and
// removing promoted evidence puts the stage's release at risk.
func TestReleasesPromoteOCIImagesWithStockCosign(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	cosign, cosign2 := cosignTool(t), cosign2Tool(t)
	p, done := newReplicationPair(t, "oci-releases-other")
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "oci-builds", Format: "oci", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "oci-prod", Format: "oci", Mode: "hosted", Access: "tenant"})
	ctx := context.Background()
	provision := func(actor, role string) string {
		token, err := crypt.Token()
		if err == nil {
			err = store.Provision(ctx, p.ownerDSN, p.source.Tenant, actor, role, token, time.Now().Add(time.Hour))
		}
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	builder, qa, reader := provision("oci-builder", "writer"), provision("oci-qa", "writer"), provision("oci-reader", "reader")
	first := ociPushWithCurl(t, curl, p.base, builder, "oci-builds", "app", "1.0.0", "first release layer\n")
	second := ociPushWithCurl(t, curl, p.base, builder, "oci-builds", "app", "1.1.0", "second release layer\n")

	private := t.TempDir()
	host := strings.TrimPrefix(p.base, "http://")
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + private, "COSIGN_PASSWORD=", "NO_PROXY=*", "no_proxy=*", "COSIGN_YES=true", "SIGSTORE_NO_CACHE=true", "TUF_ROOT=" + filepath.Join(private, "tuf")}
	run := func(tool string, want bool, dir string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(tool, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, dir, &out, &out
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatal(filepath.Base(tool), args, err, out.String())
		}
		return out.String()
	}
	trusted := filepath.Join(private, "trusted")
	if err := os.MkdirAll(trusted, 0700); err != nil {
		t.Fatal(err)
	}
	run(cosign2, true, trusted, "generate-key-pair")
	signing := filepath.Join(private, "signing-config.json")
	provenance := filepath.Join(private, "provenance.json")
	if os.WriteFile(signing, []byte(`{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json","caUrls":[],"oidcUrls":[],"rekorTlogUrls":[],"tsaUrls":[],"rekorTlogConfig":{"selector":"ANY"},"tsaConfig":{"selector":"ANY"}}`), 0600) != nil ||
		os.WriteFile(provenance, []byte(`{"buildDefinition":{"buildType":"https://example.test/ci/v1","externalParameters":{"repository":"acme/app"}},"runDetails":{"builder":{"id":"https://ci.example.test"}}}`), 0600) != nil {
		t.Fatal("cosign inputs")
	}
	registry := []string{"--allow-http-registry", "--registry-username", "token"}
	writer, consumer := append(registry, "--registry-password", builder), append(registry, "--registry-password", reader)
	ref := func(repo, digest string) string { return host + "/" + repo + "/app@" + digest }
	run(cosign, true, trusted, append(append([]string{"sign", "--key", "cosign.key", "--signing-config", signing}, writer...), ref("oci-builds", first))...)
	run(cosign, true, trusted, append(append([]string{"attest", "--key", "cosign.key", "--signing-config", signing, "--type", "slsaprovenance1", "--predicate", provenance}, writer...), ref("oci-builds", first))...)
	run(cosign2, true, trusted, append(append([]string{"sign", "--key", "cosign.key", "--tlog-upload=false"}, writer...), ref("oci-builds", second))...)
	legacyTag := "sha256-" + strings.TrimPrefix(second, "sha256:") + ".sig"

	calls := 0
	pull := func(token, repo, kind, reference string) (int, []byte) {
		t.Helper()
		calls++
		header, body := filepath.Join(private, "h"+strconv.Itoa(calls)), filepath.Join(private, "b"+strconv.Itoa(calls))
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nAccept: application/vnd.oci.image.manifest.v1+json\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--output", body, "--write-out", "%{http_code}", "--header", "@"+header, p.base+"/v2/"+repo+"/app/"+kind+"/"+reference)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		code, _ := strconv.Atoi(out.String())
		raw, _ := os.ReadFile(body)
		return code, raw
	}
	pulled := func(reference, want string) {
		t.Helper()
		code, raw := pull(reader, "oci-prod", "manifests", reference)
		if code != 200 || "sha256:"+crypt.Digest(raw) != want {
			t.Fatal("pull oci-prod/app:"+reference, code, string(raw))
		}
		var manifest struct {
			Config struct {
				Digest string `json:"digest"`
			} `json:"config"`
			Layers []struct {
				Digest string `json:"digest"`
			} `json:"layers"`
		}
		if json.Unmarshal(raw, &manifest) != nil || len(manifest.Layers) != 1 {
			t.Fatal("promoted manifest", string(raw))
		}
		for _, blob := range []string{manifest.Config.Digest, manifest.Layers[0].Digest} {
			if code, raw := pull(reader, "oci-prod", "blobs", blob); code != 200 || "sha256:"+crypt.Digest(raw) != blob {
				t.Fatal("promoted blob", blob, code)
			}
		}
	}
	call := func(token, method, target, body string) (int, string) {
		w := mavenHTTP(t, p.s, token, method, target, body, "Idempotency-Key", "oci-release-"+strconv.FormatInt(time.Now().UnixNano(), 10))
		return w.Code, w.Body.String()
	}
	public, err := os.ReadFile(filepath.Join(trusted, "cosign.pub"))
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := json.Marshal(map[string]any{"policy": map[string]any{"public_keys": []string{string(public)}, "required_predicates": []string{"https://sigstore.dev/cosign/sign/v1"}}})
	if code, out := call(p.sourceOwner, "PUT", "/api/v1/repositories/oci-prod/signature-policy", string(policy)); code != 200 {
		t.Fatal("stage signature policy", code, out)
	}
	if code, out := call(p.sourceOwner, "PUT", "/api/v1/release-stages/prod", `{"position": 1, "required_approvals": 1, "targets": {"oci-builds": "oci-prod"}}`); code != 200 {
		t.Fatal("stage", code, out)
	}
	release := func(version string) store.Release {
		t.Helper()
		code, out := call(builder, "POST", "/api/v1/releases", `{"name": "app", "version": "`+version+`", "artifacts": [{"repository": "oci-builds", "path": "app/manifests/`+version+`"}]}`)
		var created store.Release
		if code != 201 || json.Unmarshal([]byte(out), &created) != nil {
			t.Fatal("release", version, code, out)
		}
		return created
	}
	promote := func(version string) {
		t.Helper()
		if code, out := call(qa, "POST", "/api/v1/releases/app/"+version+"/approvals", `{"stage": "prod", "decision": "approve", "reason": "checked"}`); code != 200 {
			t.Fatal("approve", version, code, out)
		}
		if code, out := call(builder, "POST", "/api/v1/releases/app/"+version+"/promote", `{"stage": "prod"}`); code != 200 {
			t.Fatal("promote", version, code, out)
		}
	}

	// The release names the image by tag. It records the digest, and the
	// cosign signature and attestation come along as its evidence.
	if code, _ := pull(reader, "oci-prod", "manifests", "1.0.0"); code != 404 {
		t.Fatal("the stage served the image before promotion", code)
	}
	firstRelease := release("1.0.0")
	image := "app/manifests/" + first
	evidence := 0
	for _, a := range firstRelease.Manifest {
		switch {
		case a.Path == image && a.EvidenceFor == "" && "sha256:"+a.Digest == first:
		case a.EvidenceFor == image && a.Tag == "":
			evidence++
		default:
			t.Fatal("unexpected release entry", a)
		}
	}
	if len(firstRelease.Manifest) != 3 || evidence != 2 {
		t.Fatal("release 1.0.0 manifest", firstRelease.Manifest)
	}
	promote("1.0.0")
	pulled("1.0.0", first)
	pulled("latest", first)
	run(cosign, true, private, append(append([]string{"verify", "--key", filepath.Join(trusted, "cosign.pub"), "--insecure-ignore-tlog"}, consumer...), ref("oci-prod", first))...)
	run(cosign, true, private, append(append([]string{"verify-attestation", "--key", filepath.Join(trusted, "cosign.pub"), "--insecure-ignore-tlog", "--type", "slsaprovenance1"}, consumer...), ref("oci-prod", first))...)

	// The second release carries cosign 2's legacy signature tag, which
	// promotion recreates; latest moves to the second image.
	secondRelease := release("1.1.0")
	if len(secondRelease.Manifest) != 2 || !strings.Contains(secondRelease.Manifest[0].Tag+secondRelease.Manifest[1].Tag, legacyTag) {
		t.Fatal("release 1.1.0 manifest", secondRelease.Manifest)
	}
	promote("1.1.0")
	pulled("1.1.0", second)
	pulled("latest", second)
	pulled("1.0.0", first)
	run(cosign2, true, private, append(append([]string{"verify", "--key", filepath.Join(trusted, "cosign.pub"), "--insecure-ignore-tlog"}, consumer...), ref("oci-prod", second))...)

	// Rolling back moves latest back to the first image.
	if code, out := call(builder, "POST", "/api/v1/releases/app/stages/prod/rollback", `{"version": "1.0.0"}`); code != 200 {
		t.Fatal("rollback", code, out)
	}
	pulled("latest", first)
	if code, out := call(reader, "GET", "/api/v1/releases/app/stages/prod", ""); code != 200 || !strings.Contains(out, `"state":"verified"`) {
		t.Fatal("current release", code, out)
	}

	// Removing promoted evidence at the stage puts its release at risk.
	signature := ""
	for _, a := range firstRelease.Manifest {
		if a.EvidenceFor != "" {
			signature = a.Path
		}
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "DELETE", "/v2/oci-prod/"+signature, ""); w.Code != 202 {
		t.Fatal("delete promoted evidence", w.Code, w.Body.String())
	}
	if code, out := call(reader, "GET", "/api/v1/releases/app/stages/prod", ""); code != 200 || !strings.Contains(out, `"state":"at_risk"`) || !strings.Contains(out, "oci-prod/"+signature) {
		t.Fatal("current release after removing its evidence", code, out)
	}
}
