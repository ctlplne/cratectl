// SPDX-License-Identifier: BUSL-1.1
import {test,expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import fs from 'node:fs/promises';
import path from 'node:path';

test('credential administrator lists, revokes and expires tenant credentials without seeing tokens',async({page,browser,request})=>{
  const fixture=JSON.parse(await fs.readFile(process.env.CRATECTL_CONSOLE_FIXTURE_JSON,'utf8'));
  const read=async name=>(await fs.readFile(fixture[name],'utf8')).trim();
  const admin=await read('credential_admin_token'),target=await read('credential_target_token'),grace=await read('credential_grace_token'),reader=await read('reader_token'),dana=await read('session_dana_token'),lee=await read('session_lee_token');
  const checks=[],accessibility=[],errors=[],calls=[];let phase='connect';
  const session=token=>request.fetch(fixture.base_url+'/api/v1/session',{headers:{Authorization:'Bearer '+token}});
  const row=actor=>page.getByRole('region',{name:'Tenant credentials'}).getByRole('row').filter({has:page.locator('strong').filter({hasText:new RegExp('^'+actor+'$')})});
  const modal=()=>page.getByRole('dialog');
  async function axe(state){const result=await new AxeBuilder({page}).withTags(['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa']).analyze();expect(result.violations).toEqual([]);accessibility.push({state,violations:0})}
  async function connect(file){await page.goto(fixture.base_url+'/console/');await page.getByLabel('Credential file').setInputFiles(fixture[file]);await page.waitForFunction(()=>document.querySelector('#credential')?.value.length>=32);await page.getByRole('button',{name:'Connect to installation',exact:true}).click();await expect(page.getByRole('heading',{name:'Repositories',exact:true})).toBeVisible();await page.getByRole('link',{name:'Credentials',exact:true}).click()}
  async function revoke(actor,when,label){await row(actor).getByRole('button',{name:/^Revoke ctk_[a-f0-9]{32}$/}).click();await expect(modal()).toContainText(actor);if(when)await modal().getByLabel('When',{exact:true}).selectOption({label:when});await modal().getByRole('button',{name:label,exact:true}).click()}
  page.on('pageerror',e=>errors.push(e.message));
  page.on('request',r=>{const u=new URL(r.url());if(u.pathname.startsWith('/api/v1/credentials'))calls.push({method:r.method(),path:u.pathname})});
  try{
    await connect('credential_admin_token');phase='list';
    await expect(page.getByRole('heading',{name:'Credentials',exact:true})).toBeVisible();
    for(const actor of ['credential-admin','credential-target','credential-grace','reader'])await expect(row(actor)).toHaveCount(1);
    await expect(row('credential-target')).toContainText('active');await expect(row('credential-target').getByRole('code')).toHaveText(/^ctk_[a-f0-9]{32}$/);
    for(const token of [admin,target,grace,reader])expect(await page.content()).not.toContain(token);
    await axe('credential listing');checks.push('credential console lists the tenant credentials with public IDs, actors, roles and states, never a token');
    phase='sessions';for(const token of [dana,lee,target,grace])expect((await session(token)).status()).toBe(200);
    async function end(method,account,ended){await page.getByRole('button',{name:'End sign-in sessions',exact:true}).click();await modal().getByLabel('Sign-in method',{exact:true}).selectOption({label:method});await modal().getByLabel('Account (empty for everyone)',{exact:true}).fill(account);await axe('end sessions '+method);await modal().getByRole('button',{name:'End sessions',exact:true}).click();await expect(modal()).toContainText(ended);await page.getByRole('button',{name:'Close dialog',exact:true}).click()}
    await end('Passkey','','1 session ended');expect((await session(lee)).status()).toBe(401);expect((await session(dana)).status()).toBe(200);await expect(row('session-lee')).toContainText('revoked');
    await end('Every method','session-dana','1 session ended');expect((await session(dana)).status()).toBe(401);
    await end('Every method','','0 sessions ended');for(const token of [target,grace,admin])expect((await session(token)).status()).toBe(200);
    checks.push('credential console ends sign-in sessions by method and account, and leaves service credentials working');
    phase='revoke';expect((await session(target)).status()).toBe(200);
    await revoke('credential-target','','Revoke now');await expect(modal()).toHaveCount(0);await expect(page.getByRole('status').filter({hasText:'Request confirmed.'})).toBeVisible();
    await expect(row('credential-target')).toContainText('revoked');await expect(row('credential-target')).toContainText('by credential-admin');await expect(row('credential-target').getByRole('button',{name:/^Revoke /})).toBeDisabled();
    expect((await session(target)).status()).toBe(401);
    await axe('credential revoked');checks.push('credential console revokes a credential at once and the stock HTTP client is refused on its next request');
    phase='grace';const before=await row('credential-grace').locator('td').nth(3).textContent();
    await revoke('credential-grace','Expire in 1 hour','Shorten expiry');await expect(modal()).toHaveCount(0);
    await expect(row('credential-grace')).toContainText('active');await expect(row('credential-grace').locator('td').nth(3)).not.toHaveText(before??'');
    expect((await session(grace)).status()).toBe(200);checks.push('credential console shortens an expiry for a grace period while the credential keeps working');
    phase='self';await revoke('credential-admin','','Revoke now');await expect(modal().getByRole('alert')).toContainText('Request rejected');await expect(modal().getByRole('alert')).toContainText('revoke your own credential from another admin credential');await expect(modal()).toContainText('cannot revoke itself at once');await axe('credential self revocation refused');
    await page.getByRole('button',{name:'Close dialog',exact:true}).click();expect((await session(admin)).status()).toBe(200);
    checks.push('credential console refuses revoking its own credential at once and keeps the administrator connected');
    phase='issue-help';await page.getByRole('button',{name:'Issue or rotate',exact:true}).click();await expect(modal().getByLabel('Credential issue command',{exact:true})).toContainText('--token-output');await page.getByRole('button',{name:'Close dialog',exact:true}).click();
    checks.push('credential console sends issue and rotation to the CLI so new tokens reach only a private file');
    phase='reader';await page.getByRole('button',{name:'Disconnect',exact:true}).click();const previous=calls.length;await connect('reader_token');
    await expect(page.getByRole('heading',{name:'Administrator access required',exact:true})).toBeVisible();expect(calls.length).toBe(previous);
    const denied=await request.fetch(fixture.base_url+'/api/v1/credentials',{headers:{Authorization:'Bearer '+reader}});expect(denied.status()).toBe(403);
    await axe('credential reader');checks.push('credential console withholds the page from a reader, whose direct API request is refused');
    expect(calls.filter(c=>c.method==='POST').length).toBe(6);expect(calls.every(c=>c.method==='GET'||/^\/api\/v1\/credentials\/(ctk_[a-f0-9]{32}|sessions)\/revoke$/.test(c.path))).toBe(true);
    expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);expect(errors).toEqual([]);
    checks.push('credential console only reads and revokes, and keeps nothing in persistent browser storage');phase='complete';
  }finally{await fs.writeFile(path.join(fixture.private,'credentials-browser-proof.json'),JSON.stringify({phase,checks,accessibility,browser:browser.version(),scope:'Real Chromium against the embedded console, real PostgreSQL and cratectld. Listing, ending recorded sign-in sessions, revocation, grace expiry, self-revocation refusal and reader denial. Issue and rotation are exercised by the CLI integration test.'},null,2))}
});
