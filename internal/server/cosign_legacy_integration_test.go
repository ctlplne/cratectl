//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// cosign2Tool finds stock cosign 2, which stores signatures and attestations
// under legacy sha256-DIGEST.sig and .att tags.
func cosign2Tool(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(root, ".cache/cratectl-cosign-2.6.6/cosign")
	if found := os.Getenv("CRATECTL_COSIGN2"); found != "" {
		local = found
	}
	if _, err := os.Stat(local); err != nil {
		t.Fatal("stock cosign 2 is required; integration never silently skips", err)
	}
	return local
}

// Legacy cosign tag signatures. Stock cosign 2 signs and attests images
// under sha256-DIGEST.sig and .att tags, as most images signed before
// cosign 3 are. A signature policy counts them as it counts bundles: an
// image signed with the trusted key is served, directly and through a group,
// and one signed with another key or not at all is refused. SLSA provenance
// attested with the trusted key satisfies a required predicate, and a
// signature made with a certificate from a trusted root satisfies a
// certificate policy. The legacy signature manifests themselves stay
// readable, so stock cosign verifies against the repository under the policy.
func TestCosignLegacyTagSignaturePolicyWithStockCosign2(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	cosign := cosign2Tool(t)
	p, done := newReplicationPair(t, "cosign-legacy-other")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "images", Format: "oci", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "images-group", Format: "oci", Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{"images"}}})
	reader := provisionReader(t, p, "legacy-consumer")
	signed := ociPushWithCurl(t, curl, p.base, p.sourceOwner, "images", "app", "1.0", "legacy signed layer\n")
	rogue := ociPushWithCurl(t, curl, p.base, p.sourceOwner, "images", "app", "2.0", "rogue signed layer\n")
	ociPushWithCurl(t, curl, p.base, p.sourceOwner, "images", "app", "3.0", "unsigned layer\n")
	certified := ociPushWithCurl(t, curl, p.base, p.sourceOwner, "images", "app", "4.0", "certified layer\n")
	private := t.TempDir()
	host := strings.TrimPrefix(p.base, "http://")
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + private, "COSIGN_PASSWORD=", "NO_PROXY=*", "no_proxy=*", "COSIGN_YES=true", "SIGSTORE_NO_CACHE=true", "TUF_ROOT=" + filepath.Join(private, "tuf")}
	run := func(want bool, dir string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(cosign, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, dir, &out, &out
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatal("cosign", args, err, out.String())
		}
		return out.String()
	}
	registry := []string{"--allow-http-registry", "--registry-username", "token"}
	writer, consumer := append(registry, "--registry-password", p.sourceOwner), append(registry, "--registry-password", reader)
	ref := func(digest string) string { return host + "/images/app@" + digest }
	keys := map[string]string{}
	for _, name := range []string{"trusted", "rogue"} {
		dir := filepath.Join(private, name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		run(true, dir, "generate-key-pair")
		keys[name] = dir
	}
	run(true, keys["trusted"], append(append([]string{"sign", "--key", "cosign.key", "--tlog-upload=false"}, writer...), ref(signed))...)
	run(true, keys["rogue"], append(append([]string{"sign", "--key", "cosign.key", "--tlog-upload=false"}, writer...), ref(rogue))...)
	provenance := filepath.Join(private, "provenance.json")
	if err := os.WriteFile(provenance, []byte(`{"buildDefinition":{"buildType":"https://example.test/ci/v1","externalParameters":{"repository":"acme/app"}},"runDetails":{"builder":{"id":"https://ci.example.test"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	run(true, keys["trusted"], append(append([]string{"attest", "--key", "cosign.key", "--tlog-upload=false", "--type", "slsaprovenance1", "--predicate", provenance}, writer...), ref(signed))...)
	// A publisher whose key a test root certified signs the fourth image.
	fixture, err := crypt.NewCodeSigningFixtureFor("acme release", "release@acme.test")
	if err != nil {
		t.Fatal(err)
	}
	publisher := filepath.Join(private, "publisher")
	if err := os.MkdirAll(publisher, 0700); err != nil {
		t.Fatal(err)
	}
	for file, raw := range map[string][]byte{"leaf.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.LeafDER}), "root.pem": []byte(fixture.RootPEM),
		"key.pem": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: fixture.KeyPKCS8})} {
		if err := os.WriteFile(filepath.Join(publisher, file), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	run(true, publisher, "import-key-pair", "--key", "key.pem", "--output-key-prefix", "release")
	run(true, publisher, append(append([]string{"sign", "--key", "release.key", "--certificate", "leaf.pem", "--certificate-chain", "root.pem", "--tlog-upload=false"}, writer...), ref(certified))...)
	tags := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/v2/images/app/tags/list", "")
	if !strings.Contains(tags.Body.String(), "sha256-"+strings.TrimPrefix(signed, "sha256:")+".sig") || !strings.Contains(tags.Body.String(), "sha256-"+strings.TrimPrefix(signed, "sha256:")+".att") {
		t.Fatal("cosign 2 did not store legacy tag signatures", tags.Body.String())
	}

	calls := 0
	request := func(token, method, target, body string) (int, string) {
		t.Helper()
		calls++
		header := filepath.Join(private, "h"+strconv.Itoa(calls))
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: legacy-"+strconv.Itoa(calls)+"\nAccept: application/vnd.oci.image.manifest.v1+json\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + header, "--request", method}
		if body != "" {
			args = append(args, "--header", "Content-Type: application/json", "--data-binary", body)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, p.base+target)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		text := out.String()
		n := strings.LastIndexByte(text, '\n')
		code, _ := strconv.Atoi(text[n+1:])
		return code, text[:n]
	}
	trustedPEM, err := os.ReadFile(filepath.Join(keys["trusted"], "cosign.pub"))
	if err != nil {
		t.Fatal(err)
	}
	setPolicy := func(policy map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"policy": policy})
		if code, out := request(p.sourceOwner, "PUT", "/api/v1/repositories/images/signature-policy", string(raw)); code != 200 {
			t.Fatal("policy", code, out)
		}
	}
	pull := func(repo, ref string) int {
		code, _ := request(reader, "GET", "/v2/"+repo+"/app/manifests/"+ref, "")
		return code
	}
	const signature, slsa = "https://sigstore.dev/cosign/sign/v1", "https://slsa.dev/provenance/v1"
	setPolicy(map[string]any{"public_keys": []string{string(trustedPEM)}, "required_predicates": []string{signature, slsa}})
	for _, repo := range []string{"images", "images-group"} {
		for ref, want := range map[string]int{"1.0": 200, signed: 200, "2.0": 403, "3.0": 403, "4.0": 403} {
			if code := pull(repo, ref); code != want {
				t.Fatal("pull under the key policy", repo, ref, code, "want", want)
			}
		}
	}
	code, out := request(reader, "GET", "/api/v1/repositories/images/signatures?image=app&digest="+signed, "")
	var report SignatureReport
	if code != 200 || json.Unmarshal([]byte(out), &report) != nil || !report.Satisfied || len(report.Verified) != 2 || !strings.HasSuffix(report.Verified[0].Referrer+report.Verified[1].Referrer, ".att") {
		t.Fatal("legacy verification report", code, out)
	}
	// The legacy signature manifests stay readable under the policy, so the
	// consumer's own cosign verifies, and refuses the rogue signature.
	run(true, private, append(append([]string{"verify", "--key", filepath.Join(keys["trusted"], "cosign.pub"), "--insecure-ignore-tlog"}, consumer...), ref(signed))...)
	run(false, private, append(append([]string{"verify", "--key", filepath.Join(keys["trusted"], "cosign.pub"), "--insecure-ignore-tlog"}, consumer...), ref(rogue))...)
	// A certificate policy counts the certified legacy signature only.
	setPolicy(map[string]any{"public_keys": []string{}, "certificate_roots": []string{fixture.RootPEM}, "certificate_identities": []string{"release@acme.test"},
		"required_predicates": []string{signature}})
	for ref, want := range map[string]int{"4.0": 200, "1.0": 403, "2.0": 403} {
		if code := pull("images-group", ref); code != want {
			t.Fatal("pull under the certificate policy", ref, code, "want", want)
		}
	}
	t.Log("cosign", strings.TrimSpace(strings.Split(run(true, private, "version"), "GitVersion:")[1][:20]))
}
