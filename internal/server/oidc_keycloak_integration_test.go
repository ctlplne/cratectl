//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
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

// oidcBrowserScript signs users in through Keycloak's login page in stock
// Chromium, answering its one-time-password step with a TOTP code computed
// from the user's secret, and reports the console's top bar or the refusal.
const oidcBrowserScript = `
import {chromium} from 'PLAYWRIGHT';
import {createHmac} from 'node:crypto';
const [login, password, otpSecret, ...users] = process.argv.slice(2);
const totp = () => {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / 30)));
  const mac = createHmac('sha1', Buffer.from(otpSecret, 'utf8')).update(counter).digest();
  const offset = mac[mac.length - 1] & 15;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1000000).padStart(6, '0');
};
const browser = await chromium.launch({headless: true, args: ['--host-resolver-rules=MAP localhost 127.0.0.1']});
const out = {};
try {
  for (const user of users) {
    const context = await browser.newContext();
    const page = await context.newPage();
    await page.goto(login);
    await page.locator('#username').fill(user);
    await page.locator('#password').fill(password);
    await page.locator('#kc-login').click();
    if (user === 'kilgore') {
      await page.locator('#otp').fill(totp());
      await page.locator('#kc-login').click();
      await page.locator('.topbar').waitFor({timeout: 60000});
      out.signedIn = await page.locator('.topbar').innerText();
      out.address = page.url();
    } else {
      await page.waitForURL(/\/callback/, {timeout: 60000});
      out.refused = await page.locator('body').innerText();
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

// OpenID Connect sign-in to the console through stock Keycloak 26.8.3 in
// stock Chromium, for a tenant that requires multi-factor authentication.
// Keycloak's browser flow asks kilgore, who has a TOTP credential, for a
// one-time password and reports the methods used in the ID token's amr claim
// (pwd and otp), so kilgore reaches the console as a writer. trout, with a
// password only, gets an amr of just pwd and is refused.
func TestOIDCSignInWithStockKeycloakRequiringMFA(t *testing.T) {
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
	p, done := newReplicationPairWith(t, "oidc-keycloak-other", false)
	defer done()
	port := p.base[strings.LastIndex(p.base, ":")+1:]
	base := "http://localhost:" + port
	p.s.PublicURL = base
	tenant := p.source.Tenant
	password, _ := crypt.Token()
	secret, _ := crypt.Token()
	otpSecret, _ := crypt.RandomHex(10)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	kc := listener.Addr().String()
	listener.Close()
	issuer := "http://" + kc + "/realms/cratectl"
	user := func(name string, otp bool) map[string]any {
		credentials := []map[string]any{{"type": "password", "value": password, "temporary": false}}
		if otp {
			secretData, _ := json.Marshal(map[string]string{"value": otpSecret})
			credentialData, _ := json.Marshal(map[string]any{"subType": "totp", "digits": 6, "counter": 0, "period": 30, "algorithm": "HmacSHA1"})
			credentials = append(credentials, map[string]any{"type": "otp", "userLabel": "authenticator", "secretData": string(secretData), "credentialData": string(credentialData)})
		}
		return map[string]any{"username": name, "enabled": true, "email": name + "@example.com", "emailVerified": true, "firstName": name, "lastName": "Trout",
			"credentials": credentials, "groups": []string{"/authors"}}
	}
	// A browser flow whose password and one-time-password steps carry the
	// authentication method references Keycloak puts in the amr claim; the
	// OTP step runs for users who have configured one.
	realm, _ := json.Marshal(map[string]any{"realm": "cratectl", "enabled": true, "sslRequired": "none", "browserFlow": "cratectl browser",
		"groups": []map[string]any{{"name": "authors"}},
		"users":  []map[string]any{user("kilgore", true), user("trout", false)},
		"authenticatorConfig": []map[string]any{
			{"alias": "pwd reference", "config": map[string]string{"default.reference.value": "pwd", "default.reference.maxAge": "3600"}},
			{"alias": "otp reference", "config": map[string]string{"default.reference.value": "otp", "default.reference.maxAge": "3600"}},
		},
		"authenticationFlows": []map[string]any{
			{"alias": "cratectl browser", "providerId": "basic-flow", "topLevel": true, "builtIn": false, "authenticationExecutions": []map[string]any{
				{"authenticator": "auth-username-password-form", "requirement": "REQUIRED", "priority": 10, "authenticatorFlow": false, "userSetupAllowed": false,
					"authenticatorConfig": "pwd reference"},
				{"flowAlias": "cratectl otp", "requirement": "CONDITIONAL", "priority": 20, "authenticatorFlow": true, "userSetupAllowed": false},
			}},
			{"alias": "cratectl otp", "providerId": "basic-flow", "topLevel": false, "builtIn": false, "authenticationExecutions": []map[string]any{
				{"authenticator": "conditional-user-configured", "requirement": "REQUIRED", "priority": 10, "authenticatorFlow": false, "userSetupAllowed": false},
				{"authenticator": "auth-otp-form", "requirement": "REQUIRED", "priority": 20, "authenticatorFlow": false, "userSetupAllowed": false,
					"authenticatorConfig": "otp reference"},
			}},
		},
		"clients": []map[string]any{{"clientId": "cratectl", "protocol": "openid-connect", "enabled": true, "publicClient": false, "secret": secret,
			"standardFlowEnabled": true, "directAccessGrantsEnabled": false, "redirectUris": []string{base + "/auth/oidc/" + tenant + "/callback"},
			"protocolMappers": []map[string]any{
				{"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
					"config": map[string]string{"claim.name": "groups", "full.path": "false", "id.token.claim": "true", "access.token.claim": "true", "userinfo.token.claim": "true"}},
				{"name": "amr", "protocol": "openid-connect", "protocolMapper": "oidc-amr-mapper",
					"config": map[string]string{"id.token.claim": "true", "access.token.claim": "true"}},
			}}}})
	importDir := filepath.Join(keycloak, "data", "import")
	if err := os.MkdirAll(importDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(importDir, "cratectl-realm.json"), realm, 0600); err != nil {
		t.Fatal(err)
	}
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
	ready := false
	for deadline := time.Now().Add(4 * time.Minute); time.Now().Before(deadline); time.Sleep(time.Second) {
		if r, err := http.Get(issuer + "/.well-known/openid-configuration"); err == nil {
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
	p.s.UpstreamCredentials[tenant+"/keycloak-client"] = UpstreamCredential{Value: secret, AllowedURL: issuer}
	settings, _ := json.Marshal(map[string]any{"require_mfa": true, "issuer": issuer, "client_id": "cratectl", "client_secret_ref": "keycloak-client",
		"scopes": []string{"profile", "email"}, "actor_claim": "preferred_username", "groups_claim": "groups", "role_mappings": map[string]string{"authors": "writer"},
		"max_session_seconds": 900, "networks": []string{"127.0.0.1/32"}, "enabled": true})
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/oidc", string(settings)); w.Code != 200 {
		t.Fatal("configure", w.Code, w.Body.String())
	}
	script := filepath.Join(t.TempDir(), "oidc.mjs")
	if err := os.WriteFile(script, []byte(strings.Replace(oidcBrowserScript, "PLAYWRIGHT", playwright, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	cmd := exec.Command(node, script, base+"/auth/oidc/"+tenant+"/login", password, otpSecret, "kilgore", "trout")
	cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "PLAYWRIGHT_BROWSERS_PATH=" + filepath.Join(root, ".cache/playwright-browsers")}, &out, &errOut
	if err := cmd.Run(); err != nil {
		t.Fatal("browser journey", err, errOut.String(), out.String(), kcLog.String())
	}
	var result struct {
		SignedIn string `json:"signedIn"`
		Address  string `json:"address"`
		Refused  string `json:"refused"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err, out.String())
	}
	if !strings.Contains(result.SignedIn, "kilgore") || !strings.Contains(result.SignedIn, "Writer") || strings.Contains(result.Address, "oidc_token") {
		t.Fatal("OIDC sign-in with a second factor", result.SignedIn, result.Address)
	}
	if !strings.Contains(result.Refused, "did not report multi-factor authentication") {
		t.Fatal("a password-only sign-in was not refused", result.Refused)
	}
	t.Log("OIDC journey:", runtime.GOOS, strings.ReplaceAll(result.SignedIn, "\n", " "))
}
