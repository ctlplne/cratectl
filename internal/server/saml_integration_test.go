//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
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
	"ctlplne.dev/cratectl/internal/store"
)

// The browser half: stock Chromium signs in through the identity provider's
// own login page, whose form fields and button the arguments name.
const samlBrowserScript = `
import {chromium} from 'PLAYWRIGHT';
const [login, password, userField, passwordField, submit, ...users] = process.argv.slice(2);
const browser = await chromium.launch({headless: true, args: ['--host-resolver-rules=MAP localhost 127.0.0.1']});
const out = {};
try {
  for (const user of users) {
    const context = await browser.newContext();
    const page = await context.newPage();
    page.on('request', r => { if (r.url().endsWith('/acs') && user === 'kilgore' && !out.acs) out.acs = r.postData(); });
    await page.goto(login);
    await page.locator(userField).fill(user);
    await page.locator(passwordField).fill(password);
    await page.locator(submit).click();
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
	realm := keycloakSAMLRealm(password, spKey.Certificate(), entity, acs, sealedEntity, sealedACS)
	keycloak := keycloakCopyWithRealm(t, root, realm)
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
		cmd := exec.Command(node, append([]string{script, base + "/auth/saml/" + tenant + "/login", password, "#username", "#password", "#kc-login"}, users...)...)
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

// SAML sign-in through stock SimpleSAMLphp 2.5.6, a second identity provider
// product, in stock Chromium: its metadata, signed assertions and groups
// attribute work as Keycloak's do. kilgore signs in as a writer, an account
// in no mapped group is refused and a used response is refused again; a
// second tenant requires assertions SimpleSAMLphp encrypts to cratectl's SP
// certificate.
func TestSAMLSignInWithStockSimpleSAMLphp(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock Node.js is required to drive Chromium; integration never silently skips", err)
	}
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal("stock php is required for SimpleSAMLphp; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	simplesamlphp := filepath.Join(root, ".cache/cratectl-simplesamlphp-2.5.6")
	if _, err := os.Stat(filepath.Join(simplesamlphp, "public", "module.php")); err != nil {
		t.Fatal("stock SimpleSAMLphp 2.5.6 is required at", simplesamlphp, err)
	}
	playwright := filepath.Join(root, "web/node_modules/@playwright/test/index.mjs")
	p, done := newReplicationPairWith(t, "ssp-other", false)
	defer done()
	port := p.base[strings.LastIndex(p.base, ":")+1:]
	base := "http://localhost:" + port
	p.s.PublicURL = base
	tenant, sealed := p.source.Tenant, p.replica.Tenant
	password, _ := crypt.Token()
	spKeyPEM, spCertificatePEM, err := crypt.NewSAMLEncryptionFixture("cratectl SP encryption")
	if err != nil {
		t.Fatal(err)
	}
	if p.s.SAMLEncryption, err = crypt.LoadSAMLEncryptionKey(spKeyPEM, spCertificatePEM, time.Now()); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	idp := "http://" + listener.Addr().String()
	listener.Close()
	metadata := idp + "/module.php/saml/idp/metadata"
	dir := simpleSAMLConfig(t, base, metadata, tenant, sealed, password, spCertificatePEM)
	var idpLog bytes.Buffer
	server := exec.Command(php, "-S", strings.TrimPrefix(idp, "http://"), "-t", filepath.Join(simplesamlphp, "public"))
	server.Env = []string{"PATH=" + filepath.Dir(php) + ":/usr/bin:/bin", "HOME=" + dir, "SIMPLESAMLPHP_CONFIG_DIR=" + filepath.Join(dir, "config")}
	server.Stdout, server.Stderr = &idpLog, &idpLog
	server.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { syscall.Kill(-server.Process.Pid, syscall.SIGKILL); server.Wait() }()
	ready := false
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if r, err := http.Get(metadata); err == nil {
			r.Body.Close()
			if r.StatusCode == 200 {
				ready = true
				break
			}
		}
	}
	if !ready {
		t.Fatal("SimpleSAMLphp did not start", idpLog.String())
	}
	configure := func(admin string, encrypted bool) {
		t.Helper()
		// SimpleSAMLphp names the subject with a transient NameID, so the
		// actor comes from its uid attribute.
		settings, _ := json.Marshal(map[string]any{"idp_metadata_url": metadata, "actor_attribute": "uid", "groups_attribute": "groups",
			"role_mappings": map[string]string{"authors": "writer"}, "max_session_seconds": 900, "networks": []string{"127.0.0.1/32"}, "enabled": true,
			"require_encrypted_assertions": encrypted})
		if w := mavenHTTP(t, p.s, admin, "PUT", "/api/v1/saml", string(settings)); w.Code != 200 {
			t.Fatal("configure", w.Code, w.Body.String())
		}
	}
	configure(p.sourceOwner, false)
	configure(p.replicaAdmin, true)
	script := filepath.Join(t.TempDir(), "saml.mjs")
	os.WriteFile(script, []byte(strings.Replace(samlBrowserScript, "PLAYWRIGHT", playwright, 1)), 0600)
	browse := func(tenant string, users ...string) (signedIn, unmapped string, form url.Values) {
		t.Helper()
		var out, errOut bytes.Buffer
		cmd := exec.Command(node, append([]string{script, base + "/auth/saml/" + tenant + "/login", password,
			`input[name="username"]`, `input[name="password"]`, `button[type="submit"]`}, users...)...)
		cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "PLAYWRIGHT_BROWSERS_PATH=" + filepath.Join(root, ".cache/playwright-browsers")}, &out, &errOut
		if err := cmd.Run(); err != nil {
			t.Fatal("browser journey", tenant, err, errOut.String(), out.String(), idpLog.String())
		}
		var result struct {
			SignedIn string `json:"signedIn"`
			Unmapped string `json:"unmapped"`
			ACS      string `json:"acs"`
		}
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatal(err, out.String())
		}
		form, err := url.ParseQuery(result.ACS)
		if err != nil || form.Get("SAMLResponse") == "" {
			t.Fatal("captured response", tenant, err, result.ACS)
		}
		return result.SignedIn, result.Unmapped, form
	}
	post := func(tenant string, form url.Values) (int, string) {
		r, err := http.PostForm(p.base+"/auth/saml/"+tenant+"/acs", form)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var b bytes.Buffer
		b.ReadFrom(r.Body)
		return r.StatusCode, b.String()
	}
	for _, c := range []struct {
		tenant    string
		users     []string
		encrypted bool
	}{{tenant, []string{"kilgore", "trout"}, false}, {sealed, []string{"kilgore"}, true}} {
		signedIn, unmapped, form := browse(c.tenant, c.users...)
		if !strings.Contains(signedIn, "kilgore") || !strings.Contains(signedIn, "Writer") {
			t.Fatal("SAML sign-in through SimpleSAMLphp", c.tenant, signedIn)
		}
		if len(c.users) > 1 && !strings.Contains(unmapped, "no group mapped") {
			t.Fatal("unmapped account", unmapped)
		}
		if encrypted, plaintext, err := samlEncryption(form.Get("SAMLResponse")); err != nil || encrypted != c.encrypted || plaintext == c.encrypted {
			t.Fatal("SimpleSAMLphp's assertion encryption", c.tenant, encrypted, plaintext, err)
		}
		if code, body := post(c.tenant, form); code != 403 || !strings.Contains(body, "already used") {
			t.Fatal("a replayed response was accepted", c.tenant, code, body)
		}
		t.Log("SimpleSAMLphp journey:", c.tenant, "encrypted:", c.encrypted, strings.ReplaceAll(signedIn, "\n", " "))
	}
}

func simpleSAMLConfig(t *testing.T, base, metadata, tenant, sealed, password string, spCertificatePEM []byte) string {
	t.Helper()
	// The identity provider's own signing key, which SimpleSAMLphp holds.
	idpKey, idpCertificate, err := crypt.NewSAMLEncryptionFixture("SimpleSAMLphp IdP")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, sub := range []string{"config", "metadata", "cert", "cache", "tmp", "sessions"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	quote := func(v string) string {
		return "'" + strings.ReplaceAll(strings.ReplaceAll(v, `\`, `\\`), "'", `\'`) + "'"
	}
	spEntry := func(tenant string, encrypt bool) string {
		entry := `$metadata[` + quote(base+"/auth/saml/"+tenant+"/metadata") + `] = ['AssertionConsumerService' => [['Binding' => ` + quote(samlPost) +
			`, 'Location' => ` + quote(base+"/auth/saml/"+tenant+"/acs") +
			`]], 'NameIDFormat' => 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified', 'simplesaml.nameidattribute' => 'uid'`
		if encrypt {
			entry += `, 'assertion.encryption' => true, 'certificate' => 'sp.crt'`
		}
		return entry + "];\n"
	}
	for path, body := range map[string]string{
		"cert/idp.key": string(idpKey), "cert/idp.crt": string(idpCertificate), "cert/sp.crt": string(spCertificatePEM),
		"config/config.php": "<?php\n$config = ['baseurlpath' => '/', 'certdir' => " + quote(filepath.Join(dir, "cert")+"/") + ", 'metadatadir' => " +
			quote(filepath.Join(dir, "metadata")) + ", 'cachedir' => " + quote(filepath.Join(dir, "cache")) + ", 'tempdir' => " + quote(filepath.Join(dir, "tmp")) +
			", 'session.phpsession.savepath' => " + quote(filepath.Join(dir, "sessions")) + ", 'loggingdir' => null, 'logging.handler' => 'stderr'," +
			" 'technicalcontact_email' => 'na@example.invalid', 'secretsalt' => " + quote(password) + ", 'auth.adminpassword' => " + quote(password+"-admin") +
			", 'enable.saml20-idp' => true, 'module.enable' => ['core' => true, 'admin' => false, 'saml' => true, 'exampleauth' => true]," +
			" 'store.type' => 'phpsession', 'timezone' => 'UTC'];\n",
		"config/authsources.php": "<?php\n$config = ['example-userpass' => ['exampleauth:UserPass', 'users' => [" +
			quote("kilgore:"+password) + " => ['uid' => ['kilgore'], 'groups' => ['authors']], " +
			quote("reader:"+password) + " => ['uid' => ['reader'], 'groups' => ['subscribers']], " + quote("trout:"+password) + " => ['uid' => ['trout']]]]];\n",
		"metadata/saml20-idp-hosted.php": "<?php\n$metadata[" + quote(metadata) + "] = ['host' => '__DEFAULT__', 'privatekey' => 'idp.key', 'certificate' => 'idp.crt'," +
			" 'auth' => 'example-userpass', 'attributes.NameFormat' => 'urn:oasis:names:tc:SAML:2.0:attrname-format:basic'];\n",
		"metadata/saml20-sp-remote.php": "<?php\n" + spEntry(tenant, false) + spEntry(sealed, true),
	} {
		if err := os.WriteFile(filepath.Join(dir, path), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func keycloakSAMLRealm(password, certificate, entity, acs, sealedEntity, sealedACS string) []byte {
	user := func(name string, groups []string) map[string]any {
		return map[string]any{"username": name, "enabled": true, "email": name + "@example.com", "emailVerified": true, "firstName": name, "lastName": "Trout",
			"credentials": []map[string]any{{"type": "password", "value": password, "temporary": false}}, "groups": groups}
	}
	client := func(id, consumer string, encrypt bool) map[string]any {
		attributes := map[string]string{"saml.client.signature": "false", "saml.server.signature": "true", "saml.assertion.signature": "true", "saml_force_name_id_format": "true",
			"saml_name_id_format": "username", "saml.signature.algorithm": "RSA_SHA256", "saml_assertion_consumer_url_post": consumer, "saml.authnstatement": "true"}
		if encrypt {
			attributes["saml.encrypt"] = "true"
			attributes["saml.encryption.certificate"] = certificate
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
		"groups":  []map[string]any{{"name": "authors"}, {"name": "subscribers"}},
		"users":   []map[string]any{user("kilgore", []string{"/authors"}), user("trout", []string{}), user("reader", []string{"/subscribers"})},
		"clients": []map[string]any{client(entity, acs, false), client(sealedEntity, sealedACS, true)}})
	return realm
}

// Use a private copy so the provider has a disposable import directory,
// build state and database. Never put test accounts in the cached distribution.
func keycloakCopyWithRealm(t *testing.T, root string, realm []byte) string {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, "cratectl-keycloak")
	distribution := filepath.Join(root, ".cache/cratectl-keycloak-26.8.3")
	for _, name := range []string{"bin", "conf", "lib", "providers", "themes"} {
		if err := os.CopyFS(filepath.Join(dir, name), os.DirFS(filepath.Join(distribution, name))); err != nil {
			t.Fatal("copy Keycloak distribution", err)
		}
	}
	imports := filepath.Join(dir, "data", "import")
	if err := os.MkdirAll(imports, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imports, "cratectl-realm.json"), realm, 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func restartKeycloak(t *testing.T, root, base, first, second, password string, key, certificate []byte) *exec.Cmd {
	t.Helper()
	sp, err := crypt.LoadSAMLEncryptionKey(key, certificate, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	java := javaHome(t, root)
	a, b := base+"/auth/saml/"+first, base+"/auth/saml/"+second
	realm := keycloakSAMLRealm(password, sp.Certificate(), a+"/metadata", a+"/acs", b+"/metadata", b+"/acs")
	home := t.TempDir()
	dir := keycloakCopyWithRealm(t, root, realm)
	cmd := exec.Command(filepath.Join(dir, "bin", "kc.sh"), "start-dev", "--http-host=::1", "--http-port=38443",
		"--hostname="+samlRestartIDP, "--db=dev-mem", "--import-realm")
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + filepath.Join(java, "bin") + ":/usr/bin:/bin", "JAVA_HOME=" + java, "HOME=" + home,
		"JAVA_OPTS_APPEND=-Djava.net.preferIPv4Stack=false -Djava.net.preferIPv6Addresses=true -Djava.io.tmpdir=" + home}
	return cmd
}

// Every sign-in starts in a fresh browser context and follows the normal
// provider form. Only the result labels leave the browser. No credentials
// or assertions are retained between sign-ins.
const samlTenantBrowser = `
import {chromium} from 'PLAYWRIGHT';
import fs from 'node:fs';
const [base, idp, first, second, submit] = process.argv.slice(2);
const password = fs.readFileSync(0, 'utf8');
const browser = await chromium.launch({headless: true});
console.log(browser.version());
let stage = 'browser';
try {
  for (const [tenant, account, role] of [
    [first, 'kilgore', 'Writer'], [second, 'kilgore', ''],
    [second, 'reader', 'Reader'], [first, 'reader', '']
  ]) {
    const context = await browser.newContext();
    const page = await context.newPage();
    const prefix = base + '/auth/saml/' + tenant;
    stage = tenant + ' provider page';
    const start = await page.goto(prefix + '/login');
    if (new URL(page.url()).origin !== idp || !start.ok()) {
      throw new Error('identity provider not ready for ' + tenant + ' (' + start.status() + ')');
    }
    stage = tenant + ' provider form';
    await page.locator('input[name="username"]').fill(account);
    await page.locator('input[name="password"]').fill(password);
    const result = page.waitForResponse(r => r.url() === prefix + '/acs');
    await page.locator(submit).click();
    const status = (await result).status();
    stage = tenant + ' role check, HTTP ' + status;
    if (role) {
      if (status !== 303) throw new Error('expected console redirect for ' + tenant + ' (' + status + ')');
      const top = page.locator('.topbar');
      await top.waitFor({timeout: 30000});
      const text = await top.innerText();
      if (!text.includes(account) || !text.includes(role)) throw new Error('wrong console identity or role');
    } else {
      if (status !== 403 || !(await page.locator('body').innerText()).includes('no group mapped')) {
        throw new Error('expected unmapped role refusal for ' + tenant + ' (' + status + ')');
      }
    }
    console.log(tenant, account, role || 'unmapped');
    await context.close();
  }
} catch {
  console.log('Failed at ' + stage);
  process.exitCode = 1;
} finally {
  await browser.close();
}
`

const samlRestartIDP = "http://[::1]:38443"

func TestSAMLRoleMappingsSurviveDaemonRestartWithSimpleSAMLphp(t *testing.T) {
	samlRestartJourney(t, false)
}

func TestSAMLRoleMappingsSurviveDaemonRestartWithKeycloak(t *testing.T) {
	samlRestartJourney(t, true)
}

// Two tenants trust the same provider but map different groups. The second
// requires encrypted assertions. A new daemon must use the persisted mapping
// and the configured SP key without reconfiguration.
func samlRestartJourney(t *testing.T, keycloak bool) {
	const first, second = "cratectl-authors", "cratectl-subscribers"
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("Node.js is required to drive Chromium", err)
	}
	f := newReclaimProcesses(t, first)
	password, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	key, certificate, err := crypt.NewSAMLEncryptionFixture("cratectl restart SP")
	if err != nil {
		t.Fatal(err)
	}
	var provider *exec.Cmd
	metadata, actor, submit := samlRestartIDP+"/module.php/saml/idp/metadata", "uid", `button[type="submit"]`
	wait := 15 * time.Second
	if keycloak {
		metadata, actor, submit = samlRestartIDP+"/realms/cratectl/protocol/saml/descriptor", "", "#kc-login"
		wait = 4 * time.Minute
		provider = restartKeycloak(t, root, f.url(), first, second, password, key, certificate)
	} else {
		php, err := exec.LookPath("php")
		if err != nil {
			t.Fatal("stock PHP is required", err)
		}
		public := filepath.Join(root, ".cache/cratectl-simplesamlphp-2.5.6/public")
		if _, err := os.Stat(filepath.Join(public, "module.php")); err != nil {
			t.Fatal("stock SimpleSAMLphp 2.5.6 is required", err)
		}
		dir := simpleSAMLConfig(t, f.url(), metadata, first, second, password, certificate)
		provider = exec.Command(php, "-S", strings.TrimPrefix(samlRestartIDP, "http://"), "-t", public)
		provider.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "SIMPLESAMLPHP_CONFIG_DIR=" + filepath.Join(dir, "config")}
	}
	for _, file := range []struct {
		flag, name string
		data       []byte
	}{{"--saml-encryption-key", "sp.key", key}, {"--saml-encryption-certificate", "sp.crt", certificate}} {
		path := filepath.Join(f.private, file.name)
		if err := os.WriteFile(path, file.data, 0600); err != nil {
			t.Fatal(err)
		}
		f.serveArgs = append(f.serveArgs, file.flag, path)
	}
	ctx := t.Context()
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, f.database.OwnerDSN, second, "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, f.database.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	for _, tenant := range []struct {
		admin, group, role string
		encrypted          bool
	}{{f.admin, "authors", "writer", false}, {other, "subscribers", "reader", true}} {
		identity, err := db.Authenticate(ctx, tenant.admin)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.SetSAML(ctx, identity, store.SAMLSettings{IdPMetadataURL: metadata,
			ActorAttribute: actor, GroupsAttribute: "groups", RoleMappings: map[string]string{tenant.group: tenant.role},
			Networks: []string{"::1/128"}, MaxSessionSeconds: 900, Enabled: true, RequireEncryptedAssertions: tenant.encrypted}); err != nil {
			t.Fatal("configure SAML", err)
		}
	}

	provider.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := provider.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() {
		_ = provider.Wait()
		close(exited)
	}()
	defer func() {
		select {
		case <-exited:
		default:
			_ = syscall.Kill(-provider.Process.Pid, syscall.SIGKILL)
			<-exited
		}
	}()
	probe := f.client(time.Second)
	for deadline := time.Now().Add(wait); ; time.Sleep(100 * time.Millisecond) {
		select {
		case <-exited:
			t.Fatal("SAML provider stopped during startup", provider.ProcessState)
		default:
		}
		resp, err := probe.Get(metadata)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("SAML provider did not become ready")
		}
	}
	script := filepath.Join(f.private, "cratectl-saml-tenants.mjs")
	playwright := filepath.Join(root, "web/node_modules/@playwright/test/index.mjs")
	if err := os.WriteFile(script, []byte(strings.Replace(samlTenantBrowser, "PLAYWRIGHT", playwright, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	signIn := func(phase string) {
		t.Helper()
		timeout, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(timeout, node, script, f.url(), samlRestartIDP, first, second, submit)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "PLAYWRIGHT_BROWSERS_PATH=" + filepath.Join(root, ".cache/playwright-browsers")}
		cmd.Stdin = strings.NewReader(password)
		var results bytes.Buffer
		cmd.Stdout = &results
		if err := cmd.Run(); err != nil {
			t.Fatal(phase, "SAML browser sign-in", err, results.String())
		}
		want := first + " kilgore Writer\n" + second + " kilgore unmapped\n" + second + " reader Reader\n" + first + " reader unmapped\n"
		version, summary, ok := strings.Cut(results.String(), "\n")
		if !ok || version == "" || summary != want {
			t.Fatal(phase, "unexpected SAML roles")
		}
		t.Log(phase, "Chromium", version, "two console roles and two unmapped tenant refusals")
	}
	daemon := f.serve("cratectl-saml-before")
	signIn("before")
	stopProcess(t, daemon)
	f.serve("cratectl-saml-after")
	signIn("after")
	// Each phase left the first tenant one session, both still active. One
	// call ends them, and the second tenant keeps its own.
	active := func(admin string) (n int) {
		t.Helper()
		identity, err := db.Authenticate(ctx, admin)
		if err != nil {
			t.Fatal(err)
		}
		credentials, next, err := db.Credentials(ctx, identity, "", 100)
		if err != nil || next != "" {
			t.Fatal("list sessions", err, next)
		}
		for _, c := range credentials {
			if c.CreatedBy != nil && *c.CreatedBy == "saml" && !c.Revoked {
				n++
			}
		}
		return n
	}
	if a, b := active(f.admin), active(other); a != 2 || b != 2 {
		t.Fatal("sessions after two sign-ins to each tenant", a, b)
	}
	code, body := f.request("POST", "/api/v1/credentials/sessions/revoke", "end-saml-sessions", map[string]string{"source": "saml"})
	if code != 0 || !strings.Contains(string(body), `"revoked":2`) {
		t.Fatal("end the SAML sessions", code, string(body))
	}
	if a, b := active(f.admin), active(other); a != 0 || b != 2 {
		t.Fatal("sessions after ending one tenant's", a, b)
	}
}
