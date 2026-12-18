//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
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

func cosignTool(t *testing.T) string {
	t.Helper()
	if found, err := exec.LookPath("cosign"); err == nil {
		return found
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(root, ".cache/cratectl-cosign-3.1.6/cosign")
	if _, err := os.Stat(local); err != nil {
		t.Fatal("stock cosign is required; integration never silently skips", err)
	}
	return local
}

// ociPushWithCurl uploads a minimal single-layer image with the distribution
// API and returns its manifest digest.
func ociPushWithCurl(t *testing.T, curl, base, token, repo, image, tag, layer string) string {
	t.Helper()
	private := t.TempDir()
	header := filepath.Join(private, "auth")
	if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	send := func(method, target, contentType string, body []byte) (int, string) {
		t.Helper()
		file := filepath.Join(private, "body")
		if err := os.WriteFile(file, body, 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--noproxy", "*", "--output", "/dev/null", "--dump-header", "-", "--write-out", "%{http_code}", "--header", "@" + header, "--request", method, "--data-binary", "@" + file}
		if contentType != "" {
			args = append(args, "--header", "Content-Type: "+contentType)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, base+target)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		text := out.String()
		code, _ := strconv.Atoi(text[len(text)-3:])
		return code, text
	}
	blob := func(body []byte) string {
		digest := "sha256:" + crypt.Digest(body)
		code, headers := send("POST", "/v2/"+repo+"/"+image+"/blobs/uploads/", "", nil)
		if code != 202 {
			t.Fatal("start upload", code, headers)
		}
		location := ""
		for _, line := range strings.Split(headers, "\r\n") {
			if strings.HasPrefix(strings.ToLower(line), "location:") {
				location = strings.TrimSpace(line[len("location:"):])
			}
		}
		location = strings.TrimPrefix(location, base)
		separator := "?"
		if strings.Contains(location, "?") {
			separator = "&"
		}
		if code, headers := send("PUT", location+separator+"digest="+digest, "application/octet-stream", body); code != 201 {
			t.Fatal("finish upload", code, headers)
		}
		return digest
	}
	config := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	configDigest, layerDigest := blob(config), blob([]byte(layer))
	manifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"` + configDigest + `","size":` + strconv.Itoa(len(config)) +
		`},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"` + layerDigest + `","size":` + strconv.Itoa(len(layer)) + `}]}`)
	if code, headers := send("PUT", "/v2/"+repo+"/"+image+"/manifests/"+tag, "application/vnd.oci.image.manifest.v1+json", manifest); code != 201 {
		t.Fatal("manifest", code, headers)
	}
	return "sha256:" + crypt.Digest(manifest)
}

// Stock cosign signs and attests images in a hosted OCI repository with
// customer keys and no public Sigstore services. The repository's signature
// policy serves image manifests only when bundles verify offline under its
// own trusted keys for every required predicate: unsigned images, rogue-key
// signatures and missing SLSA or in-toto attestations are refused while HEAD
// and the signature artifacts stay available. Stock cosign verifies offline,
// the verification report names what verified, and another tenant sees
// nothing.
func TestCosignSignaturePolicyWithStockCosign(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	cosign := cosignTool(t)
	p, done := newReplicationPair(t, "cosign-other")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "images", Format: "oci", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "images-group", Format: "oci", Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{"images"}}})
	reader := provisionReader(t, p, "image-consumer")
	signed := ociPushWithCurl(t, curl, p.base, p.sourceOwner, "images", "app", "1.0", "signed layer\n")
	unsigned := ociPushWithCurl(t, curl, p.base, p.sourceOwner, "images", "app", "2.0", "unsigned layer\n")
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
	trusted, rogue := filepath.Join(private, "trusted"), filepath.Join(private, "rogue")
	for _, dir := range []string{trusted, rogue} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		run(true, dir, "generate-key-pair")
	}
	t.Log(strings.TrimSpace(strings.Split(run(true, private, "version"), "GitVersion:")[1][:20]))
	signing := filepath.Join(private, "signing-config.json")
	if err := os.WriteFile(signing, []byte(`{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json","caUrls":[],"oidcUrls":[],"rekorTlogUrls":[],"tsaUrls":[],"rekorTlogConfig":{"selector":"ANY"},"tsaConfig":{"selector":"ANY"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	registry := []string{"--allow-http-registry", "--registry-username", "token"}
	writer := append(registry, "--registry-password", p.sourceOwner)
	consumer := append(registry, "--registry-password", reader)
	calls := 0
	call := func(token, method, target, body string, headers ...string) (int, string) {
		t.Helper()
		calls++
		header := filepath.Join(private, "h"+strconv.Itoa(calls))
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: cosign-"+strconv.Itoa(calls)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + header, "--request", method}
		if method == "HEAD" {
			args = append(args[:len(args)-2], "--head")
		}
		for _, h := range headers {
			args = append(args, "--header", h)
		}
		if body != "" {
			file := filepath.Join(private, "b"+strconv.Itoa(calls))
			if err := os.WriteFile(file, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--header", "Content-Type: application/json", "--data-binary", "@"+file)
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
	pull := func(ref string) int {
		code, _ := call(reader, "GET", "/v2/images/app/manifests/"+ref, "", "Accept: application/vnd.oci.image.manifest.v1+json")
		return code
	}
	// A group applies the policy of the member that holds the image.
	pullGroup := func(ref string) int {
		code, _ := call(reader, "GET", "/v2/images-group/app/manifests/"+ref, "", "Accept: application/vnd.oci.image.manifest.v1+json")
		return code
	}
	pem := func(dir string) string {
		raw, err := os.ReadFile(filepath.Join(dir, "cosign.pub"))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	setPolicy := func(token string, required ...string) int {
		t.Helper()
		body := `{"policy": null}`
		if len(required) > 0 {
			raw, _ := json.Marshal(map[string]any{"policy": map[string]any{"public_keys": []string{pem(trusted)}, "required_predicates": required}})
			body = string(raw)
		}
		code, _ := call(token, "PUT", "/api/v1/repositories/images/signature-policy", body)
		return code
	}
	const signature, slsa, review = "https://sigstore.dev/cosign/sign/v1", "https://slsa.dev/provenance/v1", "https://example.test/release-review/v1"
	if code := setPolicy(reader, signature); code != 403 {
		t.Fatal("a reader set a signature policy", code)
	}
	if code, _ := call(p.sourceOwner, "PUT", "/api/v1/repositories/images/signature-policy", `{"policy": {"public_keys": [], "required_predicates": ["x"]}}`); code < 400 {
		t.Fatal("a policy without keys was accepted", code)
	}
	if code := setPolicy(p.sourceOwner, signature); code != 200 {
		t.Fatal("set policy", code)
	}
	// Unsigned images are refused for pulls but HEAD still resolves them.
	if code := pull("1.0"); code != 403 {
		t.Fatal("an unsigned image was served", code)
	}
	if code := pullGroup("1.0"); code != 403 {
		t.Fatal("an unsigned image was served through a group", code)
	}
	if code, _ := call(reader, "HEAD", "/v2/images/app/manifests/1.0", "", "Accept: application/vnd.oci.image.manifest.v1+json"); code != 200 {
		t.Fatal("HEAD refused", code)
	}
	ref := func(digest string) string { return host + "/images/app@" + digest }
	run(true, trusted, append(append([]string{"sign", "--key", "cosign.key", "--signing-config", signing}, writer...), ref(signed))...)
	run(true, rogue, append(append([]string{"sign", "--key", "cosign.key", "--signing-config", signing}, writer...), ref(unsigned))...)
	for _, r := range []string{"1.0", signed} {
		if code := pull(r); code != 200 {
			t.Fatal("a signed image was refused", r, code)
		}
		if code := pullGroup(r); code != 200 {
			t.Fatal("a signed image was refused through a group", r, code)
		}
	}
	if code := pull("2.0"); code != 403 {
		t.Fatal("a rogue-key signature satisfied the policy", code)
	}
	if code := pullGroup("2.0"); code != 403 {
		t.Fatal("a rogue-key signature satisfied the policy through a group", code)
	}
	run(true, private, append(append([]string{"verify", "--key", filepath.Join(trusted, "cosign.pub"), "--insecure-ignore-tlog"}, consumer...), ref(signed))...)
	run(false, private, append(append([]string{"verify", "--key", filepath.Join(trusted, "cosign.pub"), "--insecure-ignore-tlog"}, consumer...), ref(unsigned))...)

	// Attestations: SLSA provenance and a custom in-toto predicate.
	if code := setPolicy(p.sourceOwner, signature, slsa, review); code != 200 {
		t.Fatal("require attestations", code)
	}
	if code := pull("1.0"); code != 403 {
		t.Fatal("an image without attestations was served", code)
	}
	provenance := filepath.Join(private, "provenance.json")
	os.WriteFile(provenance, []byte(`{"buildDefinition":{"buildType":"https://example.test/ci/v1","externalParameters":{"repository":"acme/app","ref":"refs/heads/main"}},"runDetails":{"builder":{"id":"https://ci.example.test/runner"}}}`), 0600)
	reviewed := filepath.Join(private, "review.json")
	os.WriteFile(reviewed, []byte(`{"reviewer":"qa","decision":"approved"}`), 0600)
	run(true, trusted, append(append([]string{"attest", "--key", "cosign.key", "--signing-config", signing, "--type", "slsaprovenance1", "--predicate", provenance}, writer...), ref(signed))...)
	if code := pull("1.0"); code != 403 {
		t.Fatal("served with one required attestation missing", code)
	}
	if code := pullGroup("1.0"); code != 403 {
		t.Fatal("served through a group with one required attestation missing", code)
	}
	run(true, trusted, append(append([]string{"attest", "--key", "cosign.key", "--signing-config", signing, "--type", review, "--predicate", reviewed}, writer...), ref(signed))...)
	if code := pull("1.0"); code != 200 {
		t.Fatal("a fully attested image was refused", code)
	}
	if code := pullGroup("1.0"); code != 200 {
		t.Fatal("a fully attested image was refused through a group", code)
	}
	run(true, private, append(append([]string{"verify-attestation", "--key", filepath.Join(trusted, "cosign.pub"), "--insecure-ignore-tlog", "--type", "slsaprovenance1"}, consumer...), ref(signed))...)
	code, out := call(reader, "GET", "/api/v1/repositories/images/signatures?image=app&digest="+signed, "")
	var report SignatureReport
	if code != 200 || json.Unmarshal([]byte(out), &report) != nil || !report.Satisfied || len(report.Verified) != 3 {
		t.Fatal("verification report", code, out)
	}
	code, out = call(reader, "GET", "/api/v1/repositories/images/signatures?image=app&digest="+unsigned, "")
	if code != 200 || json.Unmarshal([]byte(out), &report) != nil || report.Satisfied || report.Rejected != 1 || len(report.Missing) != 3 {
		t.Fatal("rogue report", code, out)
	}
	// Removing the policy serves unsigned images again; another tenant sees nothing.
	if code := setPolicy(p.sourceOwner); code != 200 {
		t.Fatal("remove policy", code)
	}
	if code := pull("2.0"); code != 200 {
		t.Fatal("unsigned pull after removing the policy", code)
	}
	if code := pullGroup("2.0"); code != 200 {
		t.Fatal("unsigned pull through a group after removing the policy", code)
	}
	if code, _ := call(p.replicaAdmin, "GET", "/api/v1/repositories/images/signatures?image=app&digest="+signed, ""); code != 404 {
		t.Fatal("another tenant read verification", code)
	}
}

func notationTool(t *testing.T) string {
	t.Helper()
	if found, err := exec.LookPath("notation"); err == nil {
		return found
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(root, ".cache/cratectl-notation-1.3.2/notation")
	if _, err := os.Stat(local); err != nil {
		t.Fatal("stock notation is required; integration never silently skips", err)
	}
	return local
}

// Stock notation signs images with a customer code-signing certificate. With
// that root trusted, a reader's pull is served only for images whose
// Notary Project signature chains to it and verifies offline; an image signed
// under another certificate stays refused, and notation verifies against the
// same repository with its own trust policy.
func TestNotationSignaturePolicyWithStockNotation(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	notation := notationTool(t)
	p, done := newReplicationPair(t, "notation-other")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "images", Format: "oci", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "notation-consumer")
	signed := ociPushWithCurl(t, curl, p.base, p.sourceOwner, "images", "app", "1.0", "notation signed\n")
	other := ociPushWithCurl(t, curl, p.base, p.sourceOwner, "images", "app", "2.0", "rogue signed\n")
	cose := ociPushWithCurl(t, curl, p.base, p.sourceOwner, "images", "app", "3.0", "notation signed in COSE\n")
	rogueCOSE := ociPushWithCurl(t, curl, p.base, p.sourceOwner, "images", "app", "4.0", "rogue signed in COSE\n")
	private := t.TempDir()
	host := strings.TrimPrefix(p.base, "http://")
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + private, "XDG_CONFIG_HOME=" + filepath.Join(private, ".config"), "NO_PROXY=*", "no_proxy=*"}
	run := func(want bool, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(notation, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, private, &out, &out
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatal("notation", args, err, out.String())
		}
		return out.String()
	}
	t.Log(strings.TrimSpace(run(true, "version")))
	run(true, "cert", "generate-test", "--default", "acme-release")
	run(true, "cert", "generate-test", "rogue-signer")
	certificate := func(name string) string {
		t.Helper()
		var found string
		filepath.Walk(private, func(path string, info os.FileInfo, err error) error {
			if err == nil && filepath.Base(path) == name+".crt" && strings.Contains(path, "localkeys") {
				found = path
			}
			return nil
		})
		raw, err := os.ReadFile(found)
		if found == "" || err != nil {
			t.Fatal("notation test certificate", name, err)
		}
		return string(raw)
	}
	header := filepath.Join(private, "auth")
	pull := func(ref string) int {
		t.Helper()
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+reader+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--output", "/dev/null", "--write-out", "%{http_code}", "--header", "@"+header, "--header", "Accept: application/vnd.oci.image.manifest.v1+json", p.base+"/v2/images/app/manifests/"+ref)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		code, _ := strconv.Atoi(out.String())
		return code
	}
	policy, _ := json.Marshal(map[string]any{"policy": map[string]any{"public_keys": []string{}, "notation_certificates": []string{certificate("acme-release")}, "required_predicates": []string{store.NotationSignaturePredicate}}})
	w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/repositories/images/signature-policy", string(policy), "Idempotency-Key", "notation-policy")
	if w.Code != 200 {
		t.Fatal("set notation policy", w.Code, w.Body.String())
	}
	if code := pull("1.0"); code != 403 {
		t.Fatal("an unsigned image was served", code)
	}
	login := []string{"--insecure-registry", "--username", "token", "--password", p.sourceOwner}
	run(true, append(append([]string{"sign"}, login...), host+"/images/app@"+signed)...)
	run(true, append(append([]string{"sign", "--key", "rogue-signer"}, login...), host+"/images/app@"+other)...)
	// The same trust applies to COSE envelopes.
	run(true, append(append([]string{"sign", "--signature-format", "cose"}, login...), host+"/images/app@"+cose)...)
	run(true, append(append([]string{"sign", "--signature-format", "cose", "--key", "rogue-signer"}, login...), host+"/images/app@"+rogueCOSE)...)
	if code := pull("1.0"); code != 200 {
		t.Fatal("a notation-signed image was refused", code)
	}
	if code := pull("2.0"); code != 403 {
		t.Fatal("a signature under an untrusted certificate satisfied the policy", code)
	}
	if code := pull("3.0"); code != 200 {
		t.Fatal("an image with a COSE notation signature was refused", code)
	}
	if code := pull("4.0"); code != 403 {
		t.Fatal("a COSE signature under an untrusted certificate satisfied the policy", code)
	}
	trust := filepath.Join(private, "trustpolicy.json")
	os.WriteFile(trust, []byte(`{"version":"1.0","trustPolicies":[{"name":"acme","registryScopes":["*"],"signatureVerification":{"level":"strict"},"trustStores":["ca:acme-release"],"trustedIdentities":["*"]}]}`), 0600)
	run(true, "policy", "import", "--force", trust)
	consumer := []string{"--insecure-registry", "--username", "token", "--password", reader}
	run(true, append(append([]string{"verify"}, consumer...), host+"/images/app@"+signed)...)
	run(false, append(append([]string{"verify"}, consumer...), host+"/images/app@"+other)...)
	run(true, append(append([]string{"verify"}, consumer...), host+"/images/app@"+cose)...)
	run(false, append(append([]string{"verify"}, consumer...), host+"/images/app@"+rogueCOSE)...)
	w = mavenHTTP(t, p.s, reader, "GET", "/api/v1/repositories/images/signatures?image=app&digest="+other, "")
	var report SignatureReport
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &report) != nil || report.Satisfied || report.Rejected != 1 {
		t.Fatal("rogue notation report", w.Code, w.Body.String())
	}
	w = mavenHTTP(t, p.s, reader, "GET", "/api/v1/repositories/images/signatures?image=app&digest="+signed, "")
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &report) != nil || !report.Satisfied || report.Verified[0].PredicateType != store.NotationSignaturePredicate {
		t.Fatal("notation report", w.Code, w.Body.String())
	}
}

// Revocation lists for Notation signatures (ADR 0184). Stock OpenSSL is a
// customer authority: it issues a code-signing certificate and publishes
// revocation lists. Stock notation signs one image in JWS and another in
// COSE with that certificate. A policy trusting the authority serves both
// while its current list names nothing, refuses both once a current list
// revokes the certificate or the only list has passed its next update, and
// serves both again without lists. Lists need Notation roots to apply to.
func TestNotationRevocationListsWithStockNotation(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
	notation := notationTool(t)
	p, done := newReplicationPair(t, "notation-revocation-other")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "images", Format: "oci", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "notation-revocation-consumer")
	jwsImage := ociPushWithCurl(t, curl, p.base, p.sourceOwner, "images", "app", "5.0", "signed by an issued certificate\n")
	coseImage := ociPushWithCurl(t, curl, p.base, p.sourceOwner, "images", "app", "6.0", "signed by an issued certificate in COSE\n")
	private := t.TempDir()
	host := strings.TrimPrefix(p.base, "http://")
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + private, "XDG_CONFIG_HOME=" + filepath.Join(private, ".config"), "NO_PROXY=*", "no_proxy=*"}
	command := func(program string, want bool, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, private, &out, &out
		if err := cmd.Run(); (err == nil) != want {
			t.Fatal(filepath.Base(program), args, err, out.String())
		}
		return out.String()
	}
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(private, name)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(private, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	// The authority, and the code-signing certificate it issues.
	caConfig := write("ca-req.cnf", "[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=v3_ca\n[dn]\nCN=Acme Release Authority\n"+
		"[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n")
	command(openssl, true, "req", "-x509", "-new", "-config", caConfig, "-newkey", "rsa:2048", "-noenc", "-keyout", "ca.key", "-out", "ca.crt", "-days", "2", "-sha256")
	leafConfig := write("leaf-req.cnf", "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nC=US\nO=Acme\nCN=Acme Release Signer\n")
	command(openssl, true, "req", "-new", "-config", leafConfig, "-newkey", "rsa:2048", "-noenc", "-keyout", "issued.key", "-out", "issued.csr")
	extensions := write("issued.ext", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n")
	command(openssl, true, "x509", "-req", "-in", "issued.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-set_serial", "4242", "-days", "1", "-sha256", "-extfile", extensions, "-out", "issued.crt")
	chain := write("issued-chain.crt", read("issued.crt")+read("ca.crt"))
	// notation keeps its signing keys where the platform keeps configuration:
	// let it create the file, then add the issued key beside its test key.
	command(notation, true, "cert", "generate-test", "--default", "placeholder")
	var keysFile string
	filepath.Walk(private, func(path string, info os.FileInfo, err error) error {
		if err == nil && info.Name() == "signingkeys.json" {
			keysFile = path
		}
		return nil
	})
	var keys map[string]any
	if raw, err := os.ReadFile(keysFile); keysFile == "" || err != nil || json.Unmarshal(raw, &keys) != nil {
		t.Fatal("notation signing keys", keysFile, err)
	}
	keys["keys"] = append(keys["keys"].([]any), map[string]any{"name": "issued", "keyPath": filepath.Join(private, "issued.key"), "certPath": chain})
	raw, _ := json.Marshal(keys)
	os.WriteFile(keysFile, raw, 0600)
	login := []string{"--insecure-registry", "--username", "token", "--password", p.sourceOwner}
	command(notation, true, append(append([]string{"sign", "--key", "issued"}, login...), host+"/images/app@"+jwsImage)...)
	command(notation, true, append(append([]string{"sign", "--key", "issued", "--signature-format", "cose"}, login...), host+"/images/app@"+coseImage)...)

	// The authority's revocation lists: current and stale ones naming
	// nothing, then a current one revoking the issued certificate.
	ca := filepath.Join(private, "ca")
	os.MkdirAll(ca, 0700)
	write("ca/index.txt", "")
	write("ca/crlnumber", "01\n")
	caAuthority := write("ca.cnf", "[ca]\ndefault_ca=acme\n[acme]\ndatabase="+ca+"/index.txt\ncrlnumber="+ca+"/crlnumber\ndefault_md=sha256\n"+
		"certificate="+filepath.Join(private, "ca.crt")+"\nprivate_key="+filepath.Join(private, "ca.key")+"\n")
	stamp := func(at time.Time) string { return at.UTC().Format("20060102150405Z") }
	now := time.Now()
	list := func(name string, last, next time.Time) string {
		t.Helper()
		command(openssl, true, "ca", "-config", caAuthority, "-gencrl", "-crl_lastupdate", stamp(last), "-crl_nextupdate", stamp(next), "-out", name)
		return read(name)
	}
	current := list("current.crl", now.Add(-time.Hour), now.Add(24*time.Hour))
	stale := list("stale.crl", now.Add(-2*time.Hour), now.Add(-time.Minute))
	command(openssl, true, "ca", "-config", caAuthority, "-revoke", "issued.crt")
	revoking := list("revoking.crl", now.Add(-time.Hour), now.Add(24*time.Hour))
	if !strings.Contains(command(openssl, true, "crl", "-in", "revoking.crl", "-noout", "-text"), "1092") {
		t.Fatal("the revoking list does not name serial 4242 (0x1092)")
	}

	policies := 0
	put := func(body map[string]any) int {
		t.Helper()
		policies++
		raw, _ := json.Marshal(map[string]any{"policy": body})
		return mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/repositories/images/signature-policy", string(raw), "Idempotency-Key", "notation-revocation-"+strconv.Itoa(policies)).Code
	}
	policy := func(lists ...string) {
		t.Helper()
		if code := put(map[string]any{"public_keys": []string{}, "notation_certificates": []string{read("ca.crt")}, "notation_crls": lists,
			"required_predicates": []string{store.NotationSignaturePredicate}}); code != 200 {
			t.Fatal("signature policy", code)
		}
	}
	served := func(want int) {
		t.Helper()
		for _, image := range []string{jwsImage, coseImage} {
			w := mavenHTTP(t, p.s, reader, "GET", "/v2/images/app/manifests/"+image, "", "Accept", "application/vnd.oci.image.manifest.v1+json")
			if w.Code != want {
				t.Fatal("pull", image, w.Code, want, w.Body.String())
			}
		}
	}
	policy(current)
	served(200)
	policy(revoking)
	served(403)
	policy(stale)
	served(403)
	policy()
	served(200)
	publicKey := command(openssl, true, "x509", "-in", "ca.crt", "-pubkey", "-noout")
	if code := put(map[string]any{"public_keys": []string{publicKey}, "notation_crls": []string{current}, "required_predicates": []string{store.CosignSignaturePredicate}}); code != 409 {
		t.Fatal("revocation lists without Notation roots", code)
	}
}
