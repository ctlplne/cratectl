// SPDX-License-Identifier: BUSL-1.1
import {test,expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import fs from 'node:fs/promises';
import path from 'node:path';
import {randomBytes} from 'node:crypto';

test('operator previews and reclaims only observed abandoned staging files',async({page,browser,request})=>{
  // The full suite leaves hundreds of entries; a real inventory pages through them.
  test.setTimeout(300000);
  const fixture=JSON.parse(await fs.readFile(process.env.CRATECTL_CONSOLE_FIXTURE_JSON,'utf8'));
  const admin=(await fs.readFile(fixture.staging_admin_token,'utf8')).trim();
  const name='staging-ui-'+fixture.run,checks=[],accessibility=[],errors=[],attempts=[];
  const reclaimURL=fixture.base_url+'/api/v1/maintenance/staging-reclamations';
  const api=(url,options={})=>request.fetch(fixture.base_url+url,{...options,headers:{Authorization:'Bearer '+admin,'Idempotency-Key':'browser-staging-'+crypto.randomUUID(),...options.headers}});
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
  const staged=()=>'upload-'+randomBytes(32).toString('base64url');
  const kept=staged(),changed=staged(),recent=staged(),legacy=randomBytes(32).toString('base64url');let phase='fixture',stage='',uploads='';
  try{
    // A real hosted write creates this tenant's checked storage root and
    // staging directory; the test then plants abandoned staging files beside it.
    expect((await api('/api/v1/repositories',{method:'POST',data:{name,format:'generic'}})).status()).toBe(201);
    expect((await api('/r/'+name+'/seed.txt',{method:'PUT',data:'owned staging fixture',headers:{'Content-Type':'application/octet-stream'}})).status()).toBe(201);
    const session=await(await api('/api/v1/session')).json();expect(session.tenant).toBe('console-a');
    stage=path.join(fixture.private,'installation','objects',session.tenant,'staged');
    const old=new Date(Date.now()-48*3600*1000);
    for(const file of [kept,changed,recent]){await fs.writeFile(path.join(stage,file),'abandoned partial upload',{mode:0o600});if(file!==recent)await fs.utimes(path.join(stage,file),old,old)}
    // A legacy uploads/ file whose session no longer exists (ADR 0078).
    uploads=path.join(fixture.private,'installation','objects',session.tenant,'uploads');await fs.mkdir(uploads,{recursive:true,mode:0o700});
    await fs.writeFile(path.join(uploads,legacy),'legacy acknowledged prefix',{mode:0o600});await fs.utimes(path.join(uploads,legacy),old,old);
    checks.push('planted two abandoned staging files and one sessionless legacy upload file older than the minimum age, and one recent staging file');

    phase='inventory';
    await page.goto(fixture.base_url+'/console/');await page.getByLabel('Credential file').setInputFiles(fixture.staging_admin_token);await page.waitForFunction(()=>document.querySelector('#credential')?.value.length>=32);await page.getByRole('button',{name:'Connect to installation',exact:true}).click();
    await page.getByRole('link',{name:'Storage',exact:true}).click();await expect(page.getByRole('region',{name:'Filesystem inventories'}).or(page.getByRole('heading',{name:'No inventories on this page'}))).toBeVisible();
    await page.getByRole('button',{name:'Start inventory',exact:true}).click();await page.getByRole('button',{name:'Start filesystem inventory',exact:true}).click();const admitted=page.getByRole('status').filter({hasText:'is admitted'});await expect(admitted).toBeVisible();
    const inventory=(await admitted.textContent()).match(/Job (\S+) is admitted/)[1];const row=page.getByRole('row').filter({hasText:inventory});
    await expect(async()=>{await page.getByRole('button',{name:'Refresh inventories'}).click();await expect(row.getByText('succeeded',{exact:true})).toBeVisible()}).toPass({intervals:[1000],timeout:120000});
    await row.getByRole('button',{name:'Inspect inventory'}).click();await expect(page.getByText('Supported layout accounted',{exact:true})).toBeVisible();

    phase='preview';
    await page.getByRole('button',{name:'Reclaim staging files',exact:true}).click();await expect(page.getByLabel('Reclamation reason',{exact:true})).toBeFocused();await axe('staging reclamation reason form');
    await page.getByLabel('Reclamation reason',{exact:true}).fill('Remove abandoned browser fixture uploads');await page.getByRole('button',{name:'Preview staging reclamation',exact:true}).click();
    await expect(modal().getByRole('status').filter({hasText:'Staging preview: 3 eligible files'})).toBeVisible();
    const rows=modal().getByRole('region',{name:'Eligible staging files'});await expect(rows).toContainText(kept);await expect(rows).toContainText(changed);await expect(rows).not.toContainText(recent);await expect(rows.getByRole('row').filter({hasText:'uploads/'+legacy})).toBeVisible();
    await expect(modal().getByRole('list',{name:'Excluded staging entries'})).toContainText('Modified within the minimum age: ');
    await axe('staging reclamation preview');
    for(const file of [kept,changed,recent])await fs.access(path.join(stage,file));await fs.access(path.join(uploads,legacy));
    checks.push('server preview lists exactly the two old observed staging files and the legacy upload file under uploads/, excludes the recent one and removes nothing');

    phase='apply';
    // Rewrite one previewed file after the preview. The worker must retain it.
    await fs.writeFile(path.join(stage,changed),'rewritten after preview!',{mode:0o600});
    await page.route(reclaimURL,async route=>{
      const body=route.request().postData(),input=JSON.parse(body);
      if(input.dry_run){await route.continue();return}
      const response=await route.fetch();attempts.push({body,key:route.request().headers()['idempotency-key'],status:response.status(),replayed:response.headers()['idempotent-replayed'],result:await response.json()});
      // Lose only the first confirmed admission. The database has committed it.
      if(attempts.length===1)await route.abort('failed');else await route.fulfill({response});
    });
    try{
      await page.getByRole('button',{name:'Reclaim 3 staging files',exact:true}).click();
      await expect(modal()).toContainText('Removal cannot be undone.');await axe('staging reclamation confirmation');
      await page.getByRole('button',{name:'Reclaim previewed staging files',exact:true}).click();await expect(modal().getByRole('alert')).toContainText('Outcome not confirmed');
      await page.getByRole('button',{name:'Retry same request',exact:true}).click();await expect(page.getByRole('status').filter({hasText:'Original request confirmed.'})).toBeVisible();
    }finally{await page.unroute(reclaimURL)}
    expect(attempts).toHaveLength(2);expect(attempts[0].status).toBe(202);expect(attempts[0].replayed).not.toBe('true');expect(attempts[1].status).toBe(202);expect(attempts[1].replayed).toBe('true');expect(attempts[1].key).toBe(attempts[0].key);expect(attempts[1].body).toBe(attempts[0].body);expect(attempts[1].result).toEqual(attempts[0].result);
    expect(attempts[0].result.entries).toBe(3);expect(attempts[0].result.security_approval).toBe(false);
    const job=attempts[0].result.job;expect(typeof job).toBe('string');
    checks.push('a lost admission response is replayed with the identical key and body and returns the original durable job');

    phase='outcome';
    await expect(async()=>{const r=await api('/api/v1/jobs/'+encodeURIComponent(job));expect(r.status()).toBe(200);expect((await r.json()).state).toBe('succeeded')}).toPass({timeout:20000});
    await expect(fs.access(path.join(stage,kept))).rejects.toThrow();
    expect(await fs.readFile(path.join(stage,changed),'utf8')).toBe('rewritten after preview!');
    await fs.access(path.join(stage,recent));await expect(fs.access(path.join(uploads,legacy))).rejects.toThrow();
    checks.push('the worker removed the unchanged observed staging file and the legacy upload file, and retained the rewritten and recent files');
    await page.getByRole('link',{name:'Jobs',exact:true}).click();await page.getByRole('combobox',{name:/^Lane/}).selectOption('integrity');await page.getByRole('combobox',{name:/^State/}).selectOption('succeeded');await expect(page.getByRole('region',{name:'Durable jobs'})).toBeVisible();
    await openJob(job);
    const outcomes=modal().getByRole('region',{name:'Recorded staging outcomes'});await expect(outcomes).toBeVisible();
    await expect(modal().getByLabel('Staging reclamation outcomes')).toContainText('3 of 3 previewed files recorded. Removed: 2. Changed since inventory; retained: 1.');
    await expect(outcomes.getByRole('row').filter({hasText:kept})).toContainText('removed');await expect(outcomes.getByRole('row').filter({hasText:changed})).toContainText('changed');await expect(outcomes.getByRole('row').filter({hasText:'uploads/'+legacy})).toContainText('removed');
    await axe('staging reclamation outcomes');
    checks.push('job detail renders each recorded per-file outcome');

    phase='privacy';
    expect(errors).toEqual([]);expect(await page.content()).not.toContain(admin);expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
    checks.push('staging reclamation journey exposes no credential in DOM or persistent browser storage');
    phase='complete';
  }finally{await fs.writeFile(path.join(fixture.private,'staging-reclaim-browser-proof.json'),JSON.stringify({phase,checks,accessibility,browser:browser.version(),attempts:attempts.map(a=>({status:a.status,replayed:a.replayed==='true'})),scope:'One real PostgreSQL/Chromium staging reclamation journey: inventory, server preview, post-preview rewrite, lost-admission replay and worker outcomes. It includes one sessionless legacy uploads/ file. Legacy repair acknowledgement, upload-session exclusion and stale-preview rejection have separate Go integration tests.'},null,2)+'\n',{mode:0o600})}
});
