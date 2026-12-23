//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// The browser half of the passkey journey: stock Chromium (Playwright's
// build) with a CTAP2 virtual authenticator that verifies the user, driven
// through the real console.
const passkeyBrowserScript = `
import {chromium} from 'PLAYWRIGHT';
const [base, tenant, token, admin] = process.argv.slice(2);
const browser = await chromium.launch({headless: true, args: ['--host-resolver-rules=MAP localhost 127.0.0.1']});
const out = {};
try {
  const context = await browser.newContext();
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const {authenticatorId} = await cdp.send('WebAuthn.addVirtualAuthenticator', {options: {protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true}});
  let bearer = '';
  page.on('request', r => { if (r.url().endsWith('/assert') && !out.assertion) out.assertion = r.postData(); bearer = r.headers().authorization ?? bearer; });
  await page.goto(base + '/console/');
  await page.getByLabel('Tenant credential').fill(token);
  await page.getByRole('button', {name: 'Connect to installation'}).click();
  await page.getByRole('link', {name: 'Passkeys'}).click();
  await page.getByLabel('Passkey name').fill('Virtual authenticator');
  await page.getByRole('button', {name: 'Register a passkey'}).click();
  await page.getByRole('cell', {name: 'Virtual authenticator'}).waitFor({timeout: 30000});
  out.registered = (await cdp.send('WebAuthn.getCredentials', {authenticatorId})).credentials.length;
  await page.getByRole('button', {name: 'Disconnect'}).click();
  await page.getByLabel('Or sign in with your identity provider or a passkey').fill(tenant);
  await page.getByRole('button', {name: 'Sign in with a passkey'}).click();
  await page.locator('.topbar').waitFor({timeout: 30000});
  out.signedIn = await page.locator('.topbar').innerText();
  // An administrator ends the session. The passkey itself still signs in.
  const session = async () => (await page.request.get(base + '/api/v1/session', {headers: {Authorization: bearer}})).status();
  out.sessions = [await session()];
  const ended = await page.request.post(base + '/api/v1/credentials/sessions/revoke', {headers: {Authorization: 'Bearer ' + admin, 'Idempotency-Key': 'end-passkey-session'}, data: {source: 'passkey', actor: 'pat-writer'}});
  out.ended = (await ended.json()).revoked;
  out.sessions.push(await session());
  await page.getByRole('button', {name: 'Disconnect'}).click();
  await page.getByLabel('Or sign in with your identity provider or a passkey').fill(tenant);
  await page.getByRole('button', {name: 'Sign in with a passkey'}).click();
  await page.locator('.topbar').waitFor({timeout: 30000});
  out.sessions.push(await session());
  // An identity provider deactivates the account through SCIM; the passkey
  // no longer signs in.
  const scim = await page.request.post(base + '/scim/v2/Users', {headers: {Authorization: 'Bearer ' + admin, 'Content-Type': 'application/scim+json'},
    data: {schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'], userName: 'pat-writer', active: false}});
  out.scim = scim.status();
  out.sessions.push(await session());
  await page.getByRole('button', {name: 'Disconnect'}).click();
  await page.getByLabel('Or sign in with your identity provider or a passkey').fill(tenant);
  await page.getByRole('button', {name: 'Sign in with a passkey'}).click();
  await page.getByRole('alert').waitFor({timeout: 30000});
  out.deactivated = await page.getByRole('alert').innerText();
} catch (e) {
  const pages = browser.contexts().flatMap(c => c.pages());
  if (pages.length) console.error('PAGE:', (await pages[0].locator('body').innerText()).slice(0, 3000));
  throw e;
} finally {
  await browser.close();
}
console.log(JSON.stringify(out));
`

// A writer registers a passkey from the console in stock Chromium and signs
// in with it; the issued credential has the writer's actor and role. The
// captured assertion cannot be replayed, a SCIM-deactivated account's
// passkey is refused, and passkeys are unavailable when the installation's
// URL names an address.
func TestPasskeySignInWithStockChromium(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock Node.js is required to drive Chromium; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	playwright := filepath.Join(root, "web/node_modules/@playwright/test/index.mjs")
	browsers := filepath.Join(root, ".cache/playwright-browsers")
	if _, err := os.Stat(playwright); err != nil {
		t.Fatal("Playwright is required at", playwright, err)
	}
	p, done := newReplicationPairWith(t, "passkey-other", false)
	defer done()
	port := p.base[strings.LastIndex(p.base, ":")+1:]
	// Passkeys need a host name; on an address they are refused.
	p.s.PublicURL = p.base
	if w := mavenHTTP(t, p.s, "", "POST", "/auth/passkey/"+p.source.Tenant+"/options", ""); w.Code != 409 {
		t.Fatal("passkeys offered on an address", w.Code, w.Body.String())
	}
	base := "http://localhost:" + port
	p.s.PublicURL = base
	writer, _ := crypt.Token()
	if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, "pat-writer", "writer", writer, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "passkey.mjs")
	os.WriteFile(script, []byte(strings.Replace(passkeyBrowserScript, "PLAYWRIGHT", playwright, 1)), 0600)
	var out, errOut bytes.Buffer
	cmd := exec.Command(node, script, base, p.source.Tenant, writer, p.sourceOwner)
	cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "PLAYWRIGHT_BROWSERS_PATH=" + browsers}, &out, &errOut
	if err := cmd.Run(); err != nil {
		t.Fatal("browser journey", err, errOut.String(), out.String())
	}
	var result struct {
		Registered  int    `json:"registered"`
		SignedIn    string `json:"signedIn"`
		Assertion   string `json:"assertion"`
		SCIM        int    `json:"scim"`
		Deactivated string `json:"deactivated"`
		Ended       int    `json:"ended"`
		Sessions    []int  `json:"sessions"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err, out.String())
	}
	if result.Registered != 1 || !strings.Contains(result.SignedIn, "pat-writer") || !strings.Contains(result.SignedIn, "writer") {
		t.Fatal("passkey sign-in", result)
	}
	// Open, ended by the administrator, opened again, ended by SCIM.
	if result.Ended != 1 || !slices.Equal(result.Sessions, []int{200, 401, 200, 401}) {
		t.Fatal("passkey sessions", result.Ended, result.Sessions)
	}
	if result.SCIM != 201 || !strings.Contains(result.Deactivated, "passkey was not accepted") {
		t.Fatal("deactivated account", result)
	}
	// The captured assertion is single-use.
	request, _ := http.NewRequest("POST", p.base+"/auth/passkey/"+p.source.Tenant+"/assert", strings.NewReader(result.Assertion))
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 400 {
		t.Fatal("a replayed assertion was accepted", response.StatusCode)
	}
	// The registration is recorded with the writer's role and a use.
	w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/passkeys", "")
	var listing struct {
		Passkeys []store.Passkey `json:"passkeys"`
	}
	if json.Unmarshal(w.Body.Bytes(), &listing) != nil || len(listing.Passkeys) != 1 || listing.Passkeys[0].Actor != "pat-writer" || listing.Passkeys[0].Role != "writer" || listing.Passkeys[0].LastUsedAt == nil {
		t.Fatal("listing", w.Code, w.Body.String())
	}
	t.Log("passkey journey:", result.Registered, strings.ReplaceAll(result.SignedIn, "\n", " "), "|", result.Deactivated)
}
