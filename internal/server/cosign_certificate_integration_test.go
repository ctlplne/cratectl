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

// Private PKI for cosign. A signature policy can trust root certificates
// instead of bare keys. Stock cosign signs with a key whose code-signing
// certificate a customer root issued, attaching that certificate. A reader's
// pull is served when the certificate chains to the trusted root and names
// the required identity, directly and through a group. It is refused for an
// unsigned image, for a certificate from another root naming the same
// identity, and once the policy requires another identity.
func TestCosignCertificateChainPolicyWithStockCosign(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	cosign := cosignTool(t)
	p, done := newReplicationPair(t, "cosign-certificate-other")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "images", Format: "oci", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "images-group", Format: "oci", Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{"images"}}})
	reader := provisionReader(t, p, "certificate-consumer")
	certified := ociPushWithCurl(t, curl, p.base, p.sourceOwner, "images", "app", "1.0", "certified layer\n")
	foreign := ociPushWithCurl(t, curl, p.base, p.sourceOwner, "images", "app", "2.0", "foreign-certified layer\n")
	ociPushWithCurl(t, curl, p.base, p.sourceOwner, "images", "app", "3.0", "unsigned layer\n")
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
	signing := filepath.Join(private, "signing-config.json")
	if err := os.WriteFile(signing, []byte(`{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json","caUrls":[],"oidcUrls":[],"rekorTlogUrls":[],"tsaUrls":[],"rekorTlogConfig":{"selector":"ANY"},"tsaConfig":{"selector":"ANY"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	writer := []string{"--allow-http-registry", "--registry-username", "token", "--registry-password", p.sourceOwner}
	// Two publishers whose certificates name the same identity, issued by
	// different roots; each imports its key into cosign.
	publisher := func(name string) (string, crypt.CodeSigningFixture) {
		t.Helper()
		fixture, err := crypt.NewCodeSigningFixtureFor(name, "release@acme.test")
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(private, strings.ReplaceAll(name, " ", "-"))
		files := map[string][]byte{
			"leaf.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.LeafDER}),
			"root.pem": []byte(fixture.RootPEM),
			"key.pem":  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: fixture.KeyPKCS8}),
		}
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for file, raw := range files {
			if err := os.WriteFile(filepath.Join(dir, file), raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		run(true, dir, "import-key-pair", "--key", "key.pem", "--output-key-prefix", "release")
		return dir, fixture
	}
	acme, acmeFixture := publisher("acme release")
	elsewhere, _ := publisher("other publisher")
	sign := func(dir, digest string) {
		t.Helper()
		run(true, dir, append([]string{"sign", "--key", "release.key", "--certificate", "leaf.pem", "--certificate-chain", "root.pem", "--signing-config", signing},
			append(writer, host+"/images/app@"+digest)...)...)
	}
	sign(acme, certified)
	sign(elsewhere, foreign)

	calls := 0
	request := func(token, method, target, body string) (int, string) {
		t.Helper()
		calls++
		header := filepath.Join(private, "h"+strconv.Itoa(calls))
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: certificate-"+strconv.Itoa(calls)+"\nAccept: application/vnd.oci.image.manifest.v1+json\n"), 0600); err != nil {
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
	const signature, slsa, review = "https://sigstore.dev/cosign/sign/v1", "https://slsa.dev/provenance/v1", "https://example.test/release-review/v1"
	required := []string{signature}
	policy := func(identities ...string) string {
		raw, _ := json.Marshal(map[string]any{"policy": map[string]any{"public_keys": []string{}, "certificate_roots": []string{acmeFixture.RootPEM},
			"certificate_identities": identities, "required_predicates": required}})
		return string(raw)
	}
	for name, body := range map[string]string{
		"identities without roots": `{"policy": {"public_keys": [], "certificate_identities": ["release@acme.test"], "required_predicates": ["https://sigstore.dev/cosign/sign/v1"]}}`,
		"a root that is not PEM":   `{"policy": {"public_keys": [], "certificate_roots": ["not a certificate"], "required_predicates": ["https://sigstore.dev/cosign/sign/v1"]}}`,
	} {
		if code, out := request(p.sourceOwner, "PUT", "/api/v1/repositories/images/signature-policy", body); code < 400 {
			t.Fatal("accepted a policy with", name, code, out)
		}
	}
	if code, out := request(p.sourceOwner, "PUT", "/api/v1/repositories/images/signature-policy", policy("release@acme.test")); code != 200 {
		t.Fatal("certificate policy", code, out)
	}
	pull := func(repo, ref string) int {
		code, _ := request(reader, "GET", "/v2/"+repo+"/app/manifests/"+ref, "")
		return code
	}
	for _, repo := range []string{"images", "images-group"} {
		for ref, want := range map[string]int{"1.0": 200, certified: 200, "2.0": 403, "3.0": 403} {
			if code := pull(repo, ref); code != want {
				t.Fatal("pull", repo, ref, code, "want", want)
			}
		}
	}
	code, out := request(reader, "GET", "/api/v1/repositories/images/signatures?image=app&digest="+certified, "")
	var report SignatureReport
	if code != 200 || json.Unmarshal([]byte(out), &report) != nil || !report.Satisfied || len(report.Verified) != 1 || report.Verified[0].Identity != "release@acme.test" || report.Verified[0].KeyIndex != -1 {
		t.Fatal("verification report", code, out)
	}
	code, out = request(reader, "GET", "/api/v1/repositories/images/signatures?image=app&digest="+foreign, "")
	if code != 200 || json.Unmarshal([]byte(out), &report) != nil || report.Satisfied || report.Rejected != 1 {
		t.Fatal("foreign root report", code, out)
	}
	// Attestations signed with the certificate satisfy required predicates:
	// SLSA provenance and a custom in-toto predicate.
	required = []string{signature, slsa, review}
	if code, out := request(p.sourceOwner, "PUT", "/api/v1/repositories/images/signature-policy", policy("release@acme.test")); code != 200 {
		t.Fatal("attestation policy", code, out)
	}
	if code := pull("images", "1.0"); code != 403 {
		t.Fatal("an image without attestations was served", code)
	}
	provenance, reviewed := filepath.Join(private, "provenance.json"), filepath.Join(private, "review.json")
	if os.WriteFile(provenance, []byte(`{"buildDefinition":{"buildType":"https://example.test/ci/v1","externalParameters":{"repository":"acme/app"}},"runDetails":{"builder":{"id":"https://ci.example.test"}}}`), 0600) != nil ||
		os.WriteFile(reviewed, []byte(`{"reviewer":"qa","decision":"approved"}`), 0600) != nil {
		t.Fatal("predicates")
	}
	for _, attestation := range [][]string{{"slsaprovenance1", provenance}, {review, reviewed}} {
		run(true, acme, append([]string{"attest", "--key", "release.key", "--certificate", "leaf.pem", "--certificate-chain", "root.pem", "--signing-config", signing,
			"--type", attestation[0], "--predicate", attestation[1]}, append(writer, host+"/images/app@"+certified)...)...)
	}
	for _, repo := range []string{"images", "images-group"} {
		if code := pull(repo, "1.0"); code != 200 {
			t.Fatal("a certified and attested image was refused", repo, code)
		}
	}
	code, out = request(reader, "GET", "/api/v1/repositories/images/signatures?image=app&digest="+certified, "")
	if code != 200 || json.Unmarshal([]byte(out), &report) != nil || !report.Satisfied || len(report.Verified) != 3 {
		t.Fatal("attested report", code, out)
	}
	// Requiring another identity refuses the certified image too.
	if code, out := request(p.sourceOwner, "PUT", "/api/v1/repositories/images/signature-policy", policy("deploy@acme.test")); code != 200 {
		t.Fatal("identity policy", code, out)
	}
	if code := pull("images", "1.0"); code != 403 {
		t.Fatal("a certificate naming another identity satisfied the policy", code)
	}
	t.Log("cosign", strings.TrimSpace(strings.Split(run(true, private, "version"), "GitVersion:")[1][:20]))
}
