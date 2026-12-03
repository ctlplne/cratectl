// SPDX-License-Identifier: BUSL-1.1
import {test,expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import fs from 'node:fs/promises';
import path from 'node:path';
import {createHash,randomBytes} from 'node:crypto';

test('operator previews and reclaims only unreferenced observed stored objects',async({page,browser,request})=>{
  // The full suite leaves hundreds of entries; a real inventory pages through them.
  test.setTimeout(300000);
  const fixture=JSON.parse(await fs.readFile(process.env.CRATECTL_CONSOLE_FIXTURE_JSON,'utf8'));
  const admin=(await fs.readFile(fixture.cas_admin_token,'utf8')).trim();
  const name='cas-ui-'+fixture.run,checks=[],accessibility=[],errors=[],attempts=[];
  const reclaimURL=fixture.base_url+'/api/v1/maintenance/cas-reclamations';
  const api=(url,options={})=>request.fetch(fixture.base_url+url,{...options,headers:{Authorization:'Bearer '+admin,'Idempotency-Key':'browser-cas-'+crypto.randomUUID(),...options.headers}});
  const modal=()=>page.getByRole('dialog');
  async function axe(state){
    const result=await new AxeBuilder({page}).withTags(['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa']).analyze();
    accessibility.push({state,violations:result.violations.length,findings:result.violations.map(v=>({id:v.id,impact:v.impact,nodes:v.nodes.length}))});
    expect(result.violations.map(v=>v.id)).toEqual([]);
  }
  // Jobs list oldest first; after the full suite the new job is on a later page.
  async function openJob(job){
    for(let pages=0;pages<50;pages++){
      const row=page.getByRole('row').filter({hasText:job});
      try{await expect(row).toBeVisible({timeout:3000});await row.getByRole('button',{name:'Inspect job',exact:true}).click();return}catch{}
      const next=page.getByRole('button',{name:'Next page',exact:true});await expect(next).toBeEnabled();await next.click();
    }
    throw new Error('job '+job+' is not on the first 50 job pages');
  }
  page.on('pageerror',e=>errors.push(String(e)));
  const object=()=>{const bytes=Buffer.concat([Buffer.from('unreferenced browser object '),randomBytes(24)]);return{bytes,digest:createHash('sha256').update(bytes).digest('hex')}};
  const kept=object(),changed=object(),recent=object(),seed=Buffer.from('referenced cas fixture '+fixture.run);
  const seedDigest=createHash('sha256').update(seed).digest('hex');
  let phase='fixture',cas='';const where=o=>path.join(cas,o.digest.slice(0,2),o.digest);
  try{
    // A real hosted write creates the tenant's checked storage root and a
    // referenced object; the test then plants unreferenced objects beside it.
    expect((await api('/api/v1/repositories',{method:'POST',data:{name,format:'generic'}})).status()).toBe(201);
    expect((await api('/r/'+name+'/seed.txt',{method:'PUT',data:seed,headers:{'Content-Type':'application/octet-stream'}})).status()).toBe(201);
    const session=await(await api('/api/v1/session')).json();expect(session.tenant).toBe('console-a');
    cas=path.join(fixture.private,'installation','objects',session.tenant,'sha256');
    const old=new Date(Date.now()-48*3600*1000);
    for(const o of [kept,changed,recent]){await fs.mkdir(path.dirname(where(o)),{recursive:true,mode:0o700});await fs.writeFile(where(o),o.bytes,{mode:0o600});if(o!==recent)await fs.utimes(where(o),old,old)}
    await fs.utimes(where({digest:seedDigest}),old,old);
    checks.push('planted two old unreferenced objects and one recent unreferenced object, and aged a published object');

    phase='inventory';
    await page.goto(fixture.base_url+'/console/');await page.getByLabel('Credential file').setInputFiles(fixture.cas_admin_token);await page.waitForFunction(()=>document.querySelector('#credential')?.value.length>=32);await page.getByRole('button',{name:'Connect to installation',exact:true}).click();
    await page.getByRole('link',{name:'Storage',exact:true}).click();await expect(page.getByRole('region',{name:'Filesystem inventories'}).or(page.getByRole('heading',{name:'No inventories on this page'}))).toBeVisible();
    await page.getByRole('button',{name:'Start inventory',exact:true}).click();await page.getByRole('button',{name:'Start filesystem inventory',exact:true}).click();const admitted=page.getByRole('status').filter({hasText:'is admitted'});await expect(admitted).toBeVisible();
    const inventory=(await admitted.textContent()).match(/Job (\S+) is admitted/)[1];const row=page.getByRole('row').filter({hasText:inventory});
    await expect(async()=>{await page.getByRole('button',{name:'Refresh inventories'}).click();await expect(row.getByText('succeeded',{exact:true})).toBeVisible()}).toPass({intervals:[1000],timeout:120000});
    await row.getByRole('button',{name:'Inspect inventory'}).click();await expect(page.getByText('Observed CAS assessed',{exact:true})).toBeVisible();

    phase='preview';
    await page.getByRole('button',{name:'Reclaim unreferenced objects',exact:true}).click();await expect(page.getByLabel('Reclamation reason',{exact:true})).toBeFocused();await axe('object reclamation reason form');
    await page.getByLabel('Reclamation reason',{exact:true}).fill('Remove unreferenced browser fixture objects');await page.getByRole('button',{name:'Preview object reclamation',exact:true}).click();
    await expect(modal().getByRole('status').filter({hasText:'Object preview: 2 unreferenced objects'})).toBeVisible();
    const rows=modal().getByRole('region',{name:'Eligible stored objects'});await expect(rows).toContainText(kept.digest);await expect(rows).toContainText(changed.digest);await expect(rows).not.toContainText(recent.digest);await expect(rows).not.toContainText(seedDigest);
    const excluded=modal().getByRole('list',{name:'Excluded stored objects'});await expect(excluded).toContainText('Modified within the minimum age: ');await expect(excluded).toContainText('Named by a reference: ');
    await axe('object reclamation preview');
    for(const o of [kept,changed,recent])await fs.access(where(o));
    checks.push('server preview lists exactly the two old unreferenced objects, excludes the recent and referenced ones and removes nothing');

    phase='apply';
    // Store the same bytes again after the preview, as a duplicate Put does:
    // a fresh inode renamed over the name. The worker must retain it.
    const fresh=path.join(path.dirname(where(changed)),'.browser-fresh');await fs.writeFile(fresh,changed.bytes,{mode:0o600});await fs.rename(fresh,where(changed));
    await page.route(reclaimURL,async route=>{
      const body=route.request().postData(),input=JSON.parse(body);
      if(input.dry_run){await route.continue();return}
      const response=await route.fetch();attempts.push({body,key:route.request().headers()['idempotency-key'],status:response.status(),replayed:response.headers()['idempotent-replayed'],result:await response.json()});
      // Lose only the first confirmed admission. The database has committed it.
      if(attempts.length===1)await route.abort('failed');else await route.fulfill({response});
    });
    try{
      await page.getByRole('button',{name:'Reclaim 2 stored objects',exact:true}).click();
      await expect(modal()).toContainText('Removal cannot be undone.');await axe('object reclamation confirmation');
      await page.getByRole('button',{name:'Reclaim previewed stored objects',exact:true}).click();await expect(modal().getByRole('alert')).toContainText('Outcome not confirmed');
      await page.getByRole('button',{name:'Retry same request',exact:true}).click();await expect(page.getByRole('status').filter({hasText:'Original request confirmed.'})).toBeVisible();
    }finally{await page.unroute(reclaimURL)}
    expect(attempts).toHaveLength(2);expect(attempts[0].status).toBe(202);expect(attempts[0].replayed).not.toBe('true');expect(attempts[1].status).toBe(202);expect(attempts[1].replayed).toBe('true');expect(attempts[1].key).toBe(attempts[0].key);expect(attempts[1].body).toBe(attempts[0].body);expect(attempts[1].result).toEqual(attempts[0].result);
    expect(attempts[0].result.entries).toBe(2);expect(attempts[0].result.security_approval).toBe(false);
    const job=attempts[0].result.job;expect(typeof job).toBe('string');
    checks.push('a lost admission response is replayed with the identical key and body and returns the original durable job');

    phase='outcome';
    await expect(async()=>{const r=await api('/api/v1/jobs/'+encodeURIComponent(job));expect(r.status()).toBe(200);expect((await r.json()).state).toBe('succeeded')}).toPass({timeout:20000});
    await expect(fs.access(where(kept))).rejects.toThrow();
    expect((await fs.readFile(where(changed))).equals(changed.bytes)).toBe(true);
    await fs.access(where(recent));await fs.access(where({digest:seedDigest}));
    const download=await api('/r/'+name+'/seed.txt');expect(download.status()).toBe(200);expect((await download.body()).equals(seed)).toBe(true);
    checks.push('the worker removed only the unchanged unreferenced object; the re-stored, recent and referenced objects remain and the published file still downloads');
    await page.getByRole('link',{name:'Jobs',exact:true}).click();await page.getByRole('combobox',{name:/^Lane/}).selectOption('integrity');await page.getByRole('combobox',{name:/^State/}).selectOption('succeeded');await expect(page.getByRole('region',{name:'Durable jobs'})).toBeVisible();
    await openJob(job);
    const outcomes=modal().getByRole('region',{name:'Recorded object outcomes'});await expect(outcomes).toBeVisible();
    await expect(modal().getByLabel('Object reclamation outcomes')).toContainText('2 of 2 previewed objects recorded. Removed: 1. Changed since inventory; retained: 1.');
    await expect(outcomes.getByRole('row').filter({hasText:kept.digest})).toContainText('removed');await expect(outcomes.getByRole('row').filter({hasText:changed.digest})).toContainText('changed');
    await axe('object reclamation outcomes');
    checks.push('job detail renders each recorded per-object outcome');

    phase='privacy';
    expect(errors).toEqual([]);expect(await page.content()).not.toContain(admin);expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
    checks.push('object reclamation journey exposes no credential in DOM or persistent browser storage');
    phase='complete';
  }finally{await fs.writeFile(path.join(fixture.private,'cas-reclaim-browser-proof.json'),JSON.stringify({phase,checks,accessibility,browser:browser.version(),attempts:attempts.map(a=>({status:a.status,replayed:a.replayed==='true'})),scope:'One real PostgreSQL/Chromium unreferenced-object reclamation journey: inventory, server preview with referenced and recent exclusions, post-preview re-store, lost-admission replay and worker outcomes. Reference fencing, authorization, tenant isolation and stale-preview rejection have separate Go integration tests.'},null,2)+'\n',{mode:0o600})}
});
