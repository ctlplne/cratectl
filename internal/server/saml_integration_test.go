//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// The browser half: stock Chromium signs in through Keycloak's own login
// page.
const samlBrowserScript = `
import {chromium} from 'PLAYWRIGHT';
const [login, password, ...users] = process.argv.slice(2);
const browser = await chromium.launch({headless: true, args: ['--host-resolver-rules=MAP localhost 127.0.0.1']});
const out = {};
try {
  for (const user of users) {
    const context = await browser.newContext();
    const page = await context.newPage();
    page.on('request', r => { if (r.url().endsWith('/acs') && user === 'kilgore' && !out.acs) out.acs = r.postData(); });
    await page.goto(login);
    await page.locator('#username').fill(user);
    await page.locator('#password').fill(password);
    await page.locator('#kc-login').click();
    if (user === 'kilgore') {
      await page.locator('.topbar').waitFor({timeout: 60000});
      out.signedIn = await page.locator('.topbar').innerText();
      out.address = page.url();
    } else {
      await page.waitForURL(/\/acs$/, {timeout: 60000});
      out.unmapped = await page.locator('body').innerText();
    }
    await context.close();
  }
} catch (e) {
  const pages = browser.contexts().flatMap(c => c.pages());
  if (pages.length) console.error('PAGE:', pages[0].url(), (await pages[0].locator('body').innerText()).slice(0, 2000));
  throw e;
} finally {
  await browser.close();
}
console.log(JSON.stringify(out));
`

func javaHome(t *testing.T, root string) string {
	t.Helper()
	for _, candidate := range []string{os.Getenv("CRATECTL_JAVA21_HOME"), os.Getenv("JAVA_HOME_21_X64"), os.Getenv("JAVA_HOME_21_ARM64"), filepath.Join(root, ".cache/cratectl-temurin-21/Contents/Home"), filepath.Join(root, ".cache/cratectl-temurin-21")} {
		if candidate != "" {
			if _, err := os.Stat(filepath.Join(candidate, "bin", "java")); err == nil {
				return candidate
			}
		}
	}
	t.Fatal("a Java 21 runtime is required for stock Keycloak; set CRATECTL_JAVA21_HOME")
	return ""
}

// SAML sign-in through stock Keycloak 26.8.3 in stock Chromium: kilgore,
// in group "authors", signs in on Keycloak's login page and the console
// receives a writer credential; trout, in no mapped group, is refused. The
// captured response cannot be replayed, and a tampered one does not
// verify.
func TestSAMLSignInWithStockKeycloak(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock Node.js is required to drive Chromium; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	keycloak := filepath.Join(root, ".cache/cratectl-keycloak-26.8.3")
	if _, err := os.Stat(filepath.Join(keycloak, "bin", "kc.sh")); err != nil {
		t.Fatal("stock Keycloak 26.8.3 is required at", keycloak, err)
	}
	java := javaHome(t, root)
	playwright := filepath.Join(root, "web/node_modules/@playwright/test/index.mjs")
	p, done := newReplicationPairWith(t, "saml-other", false)
	defer done()
	port := p.base[strings.LastIndex(p.base, ":")+1:]
	base := "http://localhost:" + port
	p.s.PublicURL = base
	tenant := p.source.Tenant
	entity, acs := base+"/auth/saml/"+tenant+"/metadata", base+"/auth/saml/"+tenant+"/acs"
	// The second tenant requires assertions encrypted to cratectl's SP
	// encryption certificate, which the operator supplies.
	sealed := p.replica.Tenant
	sealedEntity, sealedACS := base+"/auth/saml/"+sealed+"/metadata", base+"/auth/saml/"+sealed+"/acs"
	encryptionKey, encryptionCertificate, err := crypt.NewSAMLEncryptionFixture("cratectl SP encryption")
	if err != nil {
		t.Fatal(err)
	}
	spKey, err := crypt.LoadSAMLEncryptionKey(encryptionKey, encryptionCertificate, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	password, _ := crypt.Token()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	kc := listener.Addr().String()
	listener.Close()
	user := func(name string, groups []string) map[string]any {
		return map[string]any{"username": name, "enabled": true, "email": name + "@example.com", "emailVerified": true, "firstName": name, "lastName": "Trout",
			"credentials": []map[string]any{{"type": "password", "value": password, "temporary": false}}, "groups": groups}
	}
	client := func(id, consumer string, encrypt bool) map[string]any {
		attributes := map[string]string{"saml.client.signature": "false", "saml.server.signature": "true", "saml.assertion.signature": "true", "saml_force_name_id_format": "true",
			"saml_name_id_format": "username", "saml.signature.algorithm": "RSA_SHA256", "saml_assertion_consumer_url_post": consumer, "saml.authnstatement": "true"}
		if encrypt {
			attributes["saml.encrypt"] = "true"
			attributes["saml.encryption.certificate"] = spKey.Certificate()
			attributes["saml.encryption.algorithm"] = "http://www.w3.org/2009/xmlenc11#aes256-gcm"
			attributes["saml.encryption.keyAlgorithm"] = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
			attributes["saml.encryption.digestMethod"] = "http://www.w3.org/2000/09/xmldsig#sha1"
		}
		return map[string]any{"clientId": id, "protocol": "saml", "enabled": true, "redirectUris": []string{consumer}, "frontchannelLogout": false,
			"attributes": attributes,
			"protocolMappers": []map[string]any{{"name": "groups", "protocol": "saml", "protocolMapper": "saml-group-membership-mapper",
				"config": map[string]string{"attribute.name": "groups", "full.path": "false", "single": "false", "attribute.nameformat": "Basic"}}}}
	}
	realm, _ := json.Marshal(map[string]any{"realm": "cratectl", "enabled": true, "sslRequired": "none",
		"groups":  []map[string]any{{"name": "authors"}},
		"users":   []map[string]any{user("kilgore", []string{"/authors"}), user("trout", []string{})},
		"clients": []map[string]any{client(entity, acs, false), client(sealedEntity, sealedACS, true)}})
	importDir := filepath.Join(keycloak, "data", "import")
	os.MkdirAll(importDir, 0700)
	os.WriteFile(filepath.Join(importDir, "cratectl-realm.json"), realm, 0600)
	defer os.RemoveAll(filepath.Join(keycloak, "data"))
	var kcLog bytes.Buffer
	server := exec.Command(filepath.Join(keycloak, "bin", "kc.sh"), "start-dev", "--http-host=127.0.0.1", "--http-port="+kc[strings.LastIndex(kc, ":")+1:], "--db=dev-mem", "--import-realm")
	server.Env = []string{"PATH=" + filepath.Join(java, "bin") + ":/usr/bin:/bin", "JAVA_HOME=" + java, "HOME=" + t.TempDir()}
	server.Stdout, server.Stderr = &kcLog, &kcLog
	server.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { syscall.Kill(-server.Process.Pid, syscall.SIGKILL); server.Wait() }()
	metadata := "http://" + kc + "/realms/cratectl/protocol/saml/descriptor"
	ready := false
	for deadline := time.Now().Add(4 * time.Minute); time.Now().Before(deadline); time.Sleep(time.Second) {
		if r, err := http.Get(metadata); err == nil {
			r.Body.Close()
			if r.StatusCode == 200 {
				ready = true
				break
			}
		}
	}
	if !ready {
		t.Fatal("Keycloak did not start", kcLog.String())
	}
	configure, _ := json.Marshal(map[string]any{"idp_metadata_url": metadata, "groups_attribute": "groups", "role_mappings": map[string]string{"authors": "writer"},
		"max_session_seconds": 900, "networks": []string{"127.0.0.1/32"}, "enabled": true})
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/saml", string(configure)); w.Code != 200 {
		t.Fatal("configure", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, "", "GET", "/auth/saml/"+tenant+"/metadata", ""); w.Code != 200 || !strings.Contains(w.Body.String(), acs) {
		t.Fatal("service provider metadata", w.Code, w.Body.String())
	}
	script := filepath.Join(t.TempDir(), "saml.mjs")
	os.WriteFile(script, []byte(strings.Replace(samlBrowserScript, "PLAYWRIGHT", playwright, 1)), 0600)
	type browserResult struct {
		SignedIn string `json:"signedIn"`
		Address  string `json:"address"`
		Unmapped string `json:"unmapped"`
		ACS      string `json:"acs"`
	}
	browse := func(tenant string, users ...string) browserResult {
		t.Helper()
		var out, errOut bytes.Buffer
		cmd := exec.Command(node, append([]string{script, base + "/auth/saml/" + tenant + "/login", password}, users...)...)
		cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "PLAYWRIGHT_BROWSERS_PATH=" + filepath.Join(root, ".cache/playwright-browsers")}, &out, &errOut
		if err := cmd.Run(); err != nil {
			t.Fatal("browser journey", tenant, err, errOut.String(), out.String())
		}
		var result browserResult
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatal(err, out.String())
		}
		return result
	}
	result := browse(tenant, "kilgore", "trout")
	if !strings.Contains(result.SignedIn, "kilgore") || !strings.Contains(result.SignedIn, "Writer") || strings.Contains(result.Address, "sso_token") {
		t.Fatal("SAML sign-in", result.SignedIn, result.Address)
	}
	if !strings.Contains(result.Unmapped, "no group mapped") {
		t.Fatal("unmapped account", result.Unmapped)
	}
	post := func(form url.Values) (int, string) {
		r, err := http.PostForm(p.base+"/auth/saml/"+tenant+"/acs", form)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var b bytes.Buffer
		b.ReadFrom(r.Body)
		return r.StatusCode, b.String()
	}
	form, err := url.ParseQuery(result.ACS)
	if err != nil || form.Get("SAMLResponse") == "" {
		t.Fatal("captured response", err, result.ACS)
	}
	if code, body := post(form); code != 403 || !strings.Contains(body, "already used") {
		t.Fatal("a replayed response was accepted", code, body)
	}
	decoded, _ := base64.StdEncoding.DecodeString(form.Get("SAMLResponse"))
	tampered := strings.Replace(string(decoded), ">kilgore<", ">admin<", 1)
	if tampered == string(decoded) {
		t.Fatal("the response carries no kilgore NameID to tamper with")
	}
	form.Set("SAMLResponse", base64.StdEncoding.EncodeToString([]byte(tampered)))
	if code, body := post(form); code != 403 || !strings.Contains(body, "does not verify") {
		t.Fatal("a tampered response was accepted", code, body)
	}
	t.Log("SAML journey:", runtime.GOOS, strings.ReplaceAll(result.SignedIn, "\n", " "))

	// Encrypted assertions. Requiring them is refused until cratectld has
	// its SAML encryption key; then the SP metadata publishes the
	// certificate, Keycloak encrypts the second tenant's assertions to it,
	// and stock Chromium signs in through them.
	sealedSettings, _ := json.Marshal(map[string]any{"idp_metadata_url": metadata, "groups_attribute": "groups", "role_mappings": map[string]string{"authors": "writer"},
		"max_session_seconds": 900, "networks": []string{"127.0.0.1/32"}, "enabled": true, "require_encrypted_assertions": true})
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/api/v1/saml", string(sealedSettings)); w.Code != 409 || !strings.Contains(w.Body.String(), "saml_encryption_unavailable") {
		t.Fatal("required encryption without a key", w.Code, w.Body.String())
	}
	p.s.SAMLEncryption = spKey
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/api/v1/saml", string(sealedSettings)); w.Code != 200 {
		t.Fatal("configure encrypted assertions", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, "", "GET", "/auth/saml/"+sealed+"/metadata", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `use="encryption"`) ||
		!strings.Contains(w.Body.String(), spKey.Certificate()) {
		t.Fatal("SP metadata without the encryption certificate", w.Code, w.Body.String())
	}
	encrypted := browse(sealed, "kilgore")
	if !strings.Contains(encrypted.SignedIn, "kilgore") || !strings.Contains(encrypted.SignedIn, "Writer") {
		t.Fatal("encrypted SAML sign-in", encrypted.SignedIn, encrypted.Address)
	}
	sealedForm, err := url.ParseQuery(encrypted.ACS)
	if err != nil || sealedForm.Get("SAMLResponse") == "" {
		t.Fatal("captured encrypted response", err, encrypted.ACS)
	}
	if isEncrypted, isPlaintext, err := samlEncryption(sealedForm.Get("SAMLResponse")); err != nil || !isEncrypted || isPlaintext {
		t.Fatal("Keycloak did not encrypt the assertion", isEncrypted, isPlaintext, err)
	}
	postTo := func(consumer string, form url.Values) (int, string) {
		r, err := http.PostForm(p.base+"/auth/saml/"+consumer+"/acs", form)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var b bytes.Buffer
		b.ReadFrom(r.Body)
		return r.StatusCode, b.String()
	}
	if code, body := postTo(sealed, sealedForm); code != 403 || !strings.Contains(body, "already used") {
		t.Fatal("a replayed encrypted response was accepted", code, body)
	}
	sealedDecoded, _ := base64.StdEncoding.DecodeString(sealedForm.Get("SAMLResponse"))
	cipher := strings.Index(string(sealedDecoded), "CipherValue>")
	if cipher < 0 {
		t.Fatal("the encrypted response carries no cipher value")
	}
	flipped := []byte(string(sealedDecoded))
	at := cipher + len("CipherValue>") + 8
	if flipped[at] == 'A' {
		flipped[at] = 'B'
	} else {
		flipped[at] = 'A'
	}
	sealedForm.Set("SAMLResponse", base64.StdEncoding.EncodeToString(flipped))
	if code, body := postTo(sealed, sealedForm); code != 403 || !strings.Contains(body, "does not verify") {
		t.Fatal("a response with altered ciphertext was accepted", code, body)
	}
	t.Log("encrypted SAML journey:", runtime.GOOS, strings.ReplaceAll(encrypted.SignedIn, "\n", " "))
}
