//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// Notation signatures timestamped by an RFC 3161 authority (ADR 0213).
// Stock OpenSSL is two customer time-stamping authorities, each with its own
// root, answering time-stamp requests over loopback HTTP. Stock notation
// signs one image in JWS and one in COSE with timestamps from the owned
// authority, one without a timestamp and one with a timestamp from the rogue
// authority. A policy naming the owned authority's root serves the two
// images it timestamped and refuses the unstamped one and the one the rogue
// authority stamped; without timestamp roots the unstamped image is served
// again. Stock notation verifies the timestamped signature with the owned
// authority in its own trust store.
func TestNotationTimestampsWithStockNotationAndOpenSSL(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
	notation := notationTool(t)
	p, done := newReplicationPair(t, "notation-timestamp-other")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "images", Format: "oci", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "notation-timestamp-consumer")
	images := map[string]string{}
	for tag, layer := range map[string]string{"1.0": "timestamped in JWS\n", "2.0": "not timestamped\n", "3.0": "timestamped by a rogue authority\n", "4.0": "timestamped in COSE\n"} {
		images[tag] = ociPushWithCurl(t, curl, p.base, p.sourceOwner, "images", "app", tag, layer)
	}
	private := t.TempDir()
	host := strings.TrimPrefix(p.base, "http://")
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + private, "XDG_CONFIG_HOME=" + filepath.Join(private, ".config"), "NO_PROXY=*", "no_proxy=*"}
	command := func(program, dir string, want bool, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, dir, &out, &out
		if err := cmd.Run(); (err == nil) != want {
			t.Fatal(filepath.Base(program), args, err, out.String())
		}
		return out.String()
	}
	// Each authority: a root, a time-stamping certificate whose only
	// extended key usage is a critical timeStamping, and an OpenSSL ts
	// configuration.
	authority := func(name string) string {
		t.Helper()
		dir := filepath.Join(private, "tsa-"+name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		files := map[string]string{
			"ext.cnf": "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\n",
			"tsa.cnf": "[ tsa ]\ndefault_tsa = tsa_config\n[ tsa_config ]\ndir = .\nserial = ./tsaserial\ncrypto_device = builtin\nsigner_cert = ./tsa.pem\nsigner_key = ./tsa.key\n" +
				"signer_digest = sha256\ndefault_policy = 1.3.6.1.4.1.32473.1\nother_policies = 1.3.6.1.4.1.32473.2\ndigests = sha256, sha384, sha512\naccuracy = millisecs:1\nordering = no\ntsa_name = no\n" +
				"ess_cert_id_chain = no\ness_cert_id_alg = sha256\n",
			"tsaserial": "01\n",
		}
		for file, body := range files {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		command(openssl, dir, true, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "root.key", "-out", "root.pem",
			"-days", "30", "-subj", "/CN="+name+" timestamp root", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
		command(openssl, dir, true, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "tsa.key", "-out", "tsa.csr", "-subj", "/CN="+name+" timestamp authority")
		command(openssl, dir, true, "x509", "-req", "-in", "tsa.csr", "-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial", "-out", "tsa.pem", "-days", "30", "-extfile", "ext.cnf")
		return dir
	}
	authorities := map[string]string{"owned": authority("owned"), "rogue": authority("rogue")}
	var mu sync.Mutex
	stamped := map[string]int{}
	tsa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dir, ok := authorities[strings.TrimPrefix(r.URL.Path, "/")]
		query, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if !ok || err != nil || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/timestamp-query" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if os.WriteFile(filepath.Join(dir, "request.tsq"), query, 0600) != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		reply := exec.Command(openssl, "ts", "-reply", "-config", "tsa.cnf", "-queryfile", "request.tsq", "-out", "response.tsr")
		reply.Dir, reply.Env = dir, env
		response, err := []byte(nil), reply.Run()
		if err == nil {
			response, err = os.ReadFile(filepath.Join(dir, "response.tsr"))
		}
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		stamped[strings.TrimPrefix(r.URL.Path, "/")]++
		w.Header().Set("Content-Type", "application/timestamp-reply")
		_, _ = w.Write(response)
	}))
	defer tsa.Close()

	t.Log(strings.TrimSpace(command(notation, private, true, "version")))
	command(notation, private, true, "cert", "generate-test", "--default", "acme-release")
	// Stock notation requires the signing certificate to be valid across a
	// timestamp's accuracy, so signing waits past the second the
	// certificate was made in.
	time.Sleep(1100 * time.Millisecond)
	signer := ""
	filepath.Walk(private, func(path string, info os.FileInfo, err error) error {
		if err == nil && filepath.Base(path) == "acme-release.crt" && strings.Contains(path, "localkeys") {
			signer = path
		}
		return nil
	})
	signerPEM, err := os.ReadFile(signer)
	if signer == "" || err != nil {
		t.Fatal("notation test certificate", err)
	}
	login := []string{"--insecure-registry", "--username", "token", "--password", p.sourceOwner}
	sign := func(tag, by string, extra ...string) {
		t.Helper()
		args := append(append([]string{"sign"}, login...), extra...)
		if by != "" {
			args = append(args, "--timestamp-url", tsa.URL+"/"+by, "--timestamp-root-cert", filepath.Join(authorities[by], "root.pem"))
		}
		command(notation, private, true, append(args, host+"/images/app@"+images[tag])...)
	}
	sign("1.0", "owned")
	sign("2.0", "")
	sign("3.0", "rogue")
	sign("4.0", "owned", "--signature-format", "cose")
	if stamped["owned"] != 2 || stamped["rogue"] != 1 {
		t.Fatal("time-stamp requests", stamped)
	}
	policy := func(timestamps ...string) {
		t.Helper()
		roots := []string{}
		for _, by := range timestamps {
			roots = append(roots, string(mustRead(t, filepath.Join(authorities[by], "root.pem"))))
		}
		body, _ := json.Marshal(map[string]any{"policy": map[string]any{"public_keys": []string{}, "notation_certificates": []string{string(signerPEM)},
			"notation_timestamp_certificates": roots, "required_predicates": []string{store.NotationSignaturePredicate}}})
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/repositories/images/signature-policy", string(body), "Idempotency-Key", "notation-timestamps-"+strconv.Itoa(len(roots))); w.Code != 200 {
			t.Fatal("set the signature policy", w.Code, w.Body.String())
		}
	}
	header := filepath.Join(private, "auth")
	if err := os.WriteFile(header, []byte("Authorization: Bearer "+reader+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	pull := func(tag string) string {
		t.Helper()
		return command(curl, private, true, "--silent", "--noproxy", "*", "--output", "/dev/null", "--write-out", "%{http_code}", "--header", "@"+header,
			"--header", "Accept: application/vnd.oci.image.manifest.v1+json", p.base+"/v2/images/app/manifests/"+tag)
	}
	policy("owned")
	for tag, want := range map[string]string{"1.0": "200", "2.0": "403", "3.0": "403", "4.0": "200"} {
		if got := pull(tag); got != want {
			t.Fatal("under the owned authority's root", tag, got, want)
		}
	}
	policy()
	for tag, want := range map[string]string{"1.0": "200", "2.0": "200", "3.0": "200", "4.0": "200"} {
		if got := pull(tag); got != want {
			t.Fatal("without timestamp roots", tag, got, want)
		}
	}
	// Stock notation verifies the owned timestamp with that authority in
	// its own trust store.
	command(notation, private, true, "cert", "add", "--type", "tsa", "--store", "owned", filepath.Join(authorities["owned"], "root.pem"))
	trust := filepath.Join(private, "trustpolicy.json")
	if err := os.WriteFile(trust, []byte(`{"version":"1.0","trustPolicies":[{"name":"acme","registryScopes":["*"],"signatureVerification":{"level":"strict"},`+
		`"trustStores":["ca:acme-release","tsa:owned"],"trustedIdentities":["*"]}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	command(notation, private, true, "policy", "import", "--force", trust)
	consumer := []string{"--insecure-registry", "--username", "token", "--password", reader}
	command(notation, private, true, append(append([]string{"verify"}, consumer...), host+"/images/app@"+images["1.0"])...)
	command(notation, private, true, append(append([]string{"verify"}, consumer...), host+"/images/app@"+images["4.0"])...)
}
