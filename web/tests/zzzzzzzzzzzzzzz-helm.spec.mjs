// SPDX-License-Identifier: BUSL-1.1
import {test,expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import fs from 'node:fs/promises';
import path from 'node:path';
import {createHash} from 'node:crypto';

test('Helm operator creates a hosted chart repository, reviews exact chart bytes and restores a deleted release',async({page,browser,request})=>{
  const fixture=JSON.parse(await fs.readFile(process.env.CRATECTL_CONSOLE_FIXTURE_JSON,'utf8'));
  const admin=(await fs.readFile(fixture.helm_admin_token,'utf8')).trim();
  const reader=(await fs.readFile(fixture.helm_reader_token,'utf8')).trim();
  const name='helm-browser-'+fixture.run,chart='console-chart',version='1.0.0';
  const archive=await fs.readFile(fixture.helm_chart);
  const digest=createHash('sha256').update(archive).digest('hex');
  const reference='charts/'+chart+'-'+version+'.tgz',root='/helm/'+name+'/',archiveURL=root+reference,indexURL=root+'index.yaml';
  const checks=[],accessibility=[],errors=[];
  let phase='connect';
  const api=(url,options={},token=admin)=>request.fetch(fixture.base_url+url,{...options,headers:{Authorization:'Bearer '+token,'Idempotency-Key':'helm-browser-'+crypto.randomUUID(),...options.headers}});
  const listed=async()=>{const response=await api(indexURL,{},reader);expect(response.status()).toBe(200);const index=JSON.parse((await response.body()).toString());expect(index.apiVersion).toBe('v1');return (index.entries[chart]??[]).map(entry=>entry.version+'@'+entry.digest+'@'+entry.urls.join(','))};
  const modal=()=>page.getByRole('dialog');
  const artifactRow=()=>page.getByRole('row').filter({has:page.getByRole('button',{name:'Inspect',exact:true})}).filter({hasText:reference});
  async function axe(state){const result=await new AxeBuilder({page}).withTags(['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa']).analyze();expect(result.violations).toEqual([]);accessibility.push({state,violations:0})}
  async function repositories(){await page.getByRole('link',{name:'Repositories',exact:true}).click();await page.getByRole('searchbox',{name:'Search repositories',exact:true}).fill(name);await page.getByRole('button',{name:'Search',exact:true}).click()}
  async function packages(){await repositories();await page.getByRole('link',{name,exact:true}).click();await expect(artifactRow()).toBeVisible()}
  async function lifecycle(action){await artifactRow().getByRole('button',{name:'Lifecycle',exact:true}).click();await expect(page.getByText(/Current state:/)).toBeVisible();await page.getByLabel('Action',{exact:true}).selectOption(action);await page.getByLabel('Reason',{exact:true}).fill('Owned Helm browser lifecycle proof');await page.getByRole('button',{name:'Preview impact',exact:true}).click();await expect(page.getByText(/Previewed revision/)).toBeVisible();await page.getByRole('button',{name:'Apply '+action,exact:true}).click();await expect(modal()).toHaveCount(0)}
  page.on('pageerror',error=>errors.push(error.message));
  try{
    await page.goto(fixture.base_url+'/console/');await page.getByLabel('Credential file').setInputFiles(fixture.helm_admin_token);await page.waitForFunction(()=>document.querySelector('#credential')?.value.length>=32);await page.getByRole('button',{name:'Connect to installation',exact:true}).click();await expect(page.getByRole('heading',{name:'Repositories',exact:true})).toBeVisible();
    phase='create_repository';
    await page.getByRole('button',{name:'＋ Create repository',exact:true}).click();await page.getByLabel('Repository name',{exact:true}).fill(name);await page.getByLabel('Mode',{exact:true}).selectOption('proxy');
    await expect(page.getByLabel('Format',{exact:true}).locator('option[value="helm-http"]')).toHaveText('Helm charts (HTTP)');await page.getByLabel('Format',{exact:true}).selectOption('helm-http');
    await expect(page.getByLabel('Mode',{exact:true})).toHaveValue('proxy');expect(await page.getByLabel('Mode',{exact:true}).locator('option').evaluateAll(options=>options.map(option=>option.value))).toEqual(['hosted','proxy','group']);await page.getByLabel('Mode',{exact:true}).selectOption('hosted');
    await axe('Helm hosted repository creation');await modal().getByRole('button',{name:'Create repository',exact:true}).click();await expect(modal()).toHaveCount(0);checks.push('console keeps the supported proxy mode for Helm HTTP, offers hosted, proxy and group, and requires review by default');
    phase='client_configuration';
    await page.getByRole('button',{name:'Configure new repository',exact:true}).click();await expect(modal()).toContainText("helm repo add cratectl '"+fixture.base_url+'/helm/'+name+"'");await expect(modal()).toContainText('--password-stdin < /private/path/reader.token');await expect(modal()).toContainText(fixture.base_url+root+'charts/CHART-VERSION.tgz');
    expect(await modal().textContent()).not.toContain(admin);expect(await modal().textContent()).not.toContain(reader);await axe('Helm private client configuration');await page.getByRole('button',{name:'Close dialog',exact:true}).click();checks.push('Helm configuration names the exact chart repository and keeps credentials in private files');
    phase='publication_and_review';
    expect((await api(archiveURL,{method:'PUT',data:archive},reader)).status()).toBe(403);
    expect((await api(archiveURL,{method:'PUT',data:archive})).status()).toBe(201);
    expect(await listed()).toEqual([]);expect((await api(archiveURL,{},reader)).status()).toBe(403);checks.push('reader publication is denied and unreviewed chart bytes stay out of the index and direct download');
    await packages();await expect(artifactRow().getByText('Unassessed',{exact:true})).toBeVisible();await artifactRow().getByRole('button',{name:'Allow',exact:true}).click();await expect(modal()).toContainText(reference);await expect(modal()).toContainText(digest);await axe('Helm exact-digest review');await page.getByRole('button',{name:'Allow exact digest',exact:true}).click();await expect(artifactRow().getByText('Manually allowed',{exact:true})).toBeVisible();
    expect(await listed()).toEqual([version+'@'+digest+'@'+reference]);const allowed=await api(archiveURL,{},reader);expect(allowed.status()).toBe(200);expect(await allowed.body()).toEqual(archive);checks.push('console approval lists the exact chart digest in index.yaml and serves its original bytes');
    phase='policy_denial';
    await artifactRow().getByRole('button',{name:'Deny',exact:true}).click();await page.getByRole('button',{name:'Deny exact digest',exact:true}).click();await expect(artifactRow().getByText('denied',{exact:true})).toBeVisible();expect(await listed()).toEqual([]);expect((await api(archiveURL,{},reader)).status()).toBe(403);
    await artifactRow().getByRole('button',{name:'Allow',exact:true}).click();await page.getByRole('button',{name:'Allow exact digest',exact:true}).click();await expect(artifactRow().getByText('Manually allowed',{exact:true})).toBeVisible();expect(await listed()).toEqual([version+'@'+digest+'@'+reference]);checks.push('console denial withdraws the chart from the index and download, and approval restores it');
    phase='lifecycle';
    await lifecycle('delete');await expect(artifactRow().getByText('deleted',{exact:true})).toBeVisible();expect(await listed()).toEqual([]);expect((await api(archiveURL,{},reader)).status()).toBe(404);expect((await api(archiveURL,{method:'PUT',data:archive})).status()).not.toBe(201);await axe('deleted Helm chart');
    await lifecycle('restore');expect(await listed()).toEqual([version+'@'+digest+'@'+reference]);const restored=await api(archiveURL,{},reader);expect(restored.status()).toBe(200);expect(await restored.body()).toEqual(archive);checks.push('console delete removes the release from index and download, refuses republication, and restore recovers the exact bytes');
    expect(errors).toEqual([]);expect(await page.content()).not.toContain(admin);expect(await page.content()).not.toContain(reader);expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);checks.push('Helm operator journey exposes no active credential in DOM or persistent browser storage');
    phase='complete';
  }finally{await fs.writeFile(path.join(fixture.private,'helm-browser-proof.json'),JSON.stringify({phase,checks,accessibility,browser:browser.version(),chart_sha256:digest,scope:'One real PostgreSQL/Chromium hosted Helm HTTP operator journey with direct native index and archive observations. Stock helm consumption is a separate journey. Proxy and group journeys are covered by stock Helm process tests; no provenance, other browser/platform, production TLS or full-format/readiness claim.'},null,2))}
});
