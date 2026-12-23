// SPDX-License-Identifier: BUSL-1.1
import {test,expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import fs from 'node:fs/promises';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
const exec=promisify(execFile);

test('operator reviews retention targets, confirms lost admission and recovers protected outcomes',async({page,browser,request})=>{
  // A multi-generation run may wait through the full retry schedule.
  test.setTimeout(300000);
  const fixture=JSON.parse(await fs.readFile(process.env.CRATECTL_CONSOLE_FIXTURE_JSON,'utf8'));
  const original=(await fs.readFile(fixture.retention_admin_token,'utf8')).trim(),recovery=(await fs.readFile(fixture.retention_recovery_token,'utf8')).trim();let token=original;
  const repo='retention-ui-'+fixture.run,name='age',endpoint='/api/v1/repositories/'+repo+'/retention-policies/'+name,checks=[],accessibility=[];
  const api=(url,options={})=>request.fetch(fixture.base_url+url,{...options,headers:{Authorization:'Bearer '+token,'Idempotency-Key':'browser-retention-'+crypto.randomUUID(),...options.headers}});
  const value=async url=>{const response=await api(url);expect(response.status()).toBe(200);return response.json()};
  const runs=async()=>(await value(endpoint+'/runs?limit=100')).items;
  const detail=async id=>value('/api/v1/maintenance/retention-runs/'+id);
  const modal=()=>page.getByRole('dialog');
  const policyRow=()=>page.getByRole('region',{name:'Retention policies',exact:true}).getByRole('row').filter({hasText:name});
  async function axe(state){const result=await new AxeBuilder({page}).withTags(['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa']).analyze();expect(result.violations).toEqual([]);accessibility.push({state,violations:0})}
  async function control(action){
    const id=crypto.randomUUID(),temporary=fixture.worker_control_request+'.next';
    await fs.writeFile(temporary,JSON.stringify({id,action}),{mode:0o600});await fs.rename(temporary,fixture.worker_control_request);
    await expect.poll(async()=>{try{const response=JSON.parse(await fs.readFile(fixture.worker_control_reply,'utf8'));return response.id===id?response.state:''}catch{return''}},{timeout:20000}).toBe(action==='pause'?'stopped':'running');
  }
  async function login(file){
    await page.goto(fixture.base_url+'/console/');await page.getByLabel('Credential file').setInputFiles(file);await page.waitForFunction(()=>document.querySelector('#credential')?.value.length>=32);await page.getByRole('button',{name:'Connect to installation',exact:true}).click();
    await page.getByRole('link',{name:'Storage',exact:true}).click();await page.getByRole('button',{name:'Retention',exact:true}).click();await page.getByLabel('Repository name',{exact:true}).fill(repo);await page.getByRole('button',{name:'Load retention policies',exact:true}).click();await expect(page.getByRole('heading',{name:'Retention policies',exact:true})).toBeVisible();
  }
  async function openPolicy(){await page.getByRole('button',{name:'Refresh retention policies',exact:true}).click();await policyRow().getByRole('button',{name:'Inspect retention policy',exact:true}).click();await expect(modal().getByRole('button',{name:'Preview retirement',exact:true})).toBeEnabled()}
  async function previewRun(reason){
    await openPolicy();await modal().getByRole('button',{name:'Preview retirement',exact:true}).click();await page.getByLabel('Retirement run reason',{exact:true}).fill(reason);await page.getByRole('button',{name:'Preview retirement targets',exact:true}).click();await expect(page.getByText(/Retirement preview:/)).toBeVisible();
  }
  async function approve(){
    const before=new Set((await runs()).map(run=>run.job));
    await page.getByRole('checkbox',{name:/I reviewed all/}).check();
    const response=page.waitForResponse(r=>new URL(r.url()).pathname===endpoint+'/runs'&&r.request().method()==='POST'&&r.status()===202);
    await page.getByRole('button',{name:'Approve retirement run',exact:true}).click();await response;
    await expect(modal()).toBeHidden();
    // The console has consumed its response and closed the dialog. Chromium
    // can discard that body's CDP handle; identify the new durable receipt
    // through the independent API client instead of reading it a second time.
    let admitted=[];
    await expect.poll(async()=>{admitted=(await runs()).filter(run=>!before.has(run.job));return admitted.length}).toBe(1);
    expect(admitted[0].job).toMatch(/^[1-9][0-9]*:retention-[a-f0-9]{64}$/);
    return admitted[0].job;
  }
  async function openRun(id){
    await openPolicy();const run=modal().locator('section.message').filter({has:page.getByRole('heading',{name:'Retirement run '+id,exact:true})});await run.getByRole('button',{name:'Inspect retirement run',exact:true}).click();await expect(page.getByRole('button',{name:'Refresh retirement run',exact:true})).toBeVisible();
  }
  async function publish(image,tag,label,manifests=[]){
    const body=JSON.stringify({schemaVersion:2,mediaType:'application/vnd.oci.image.index.v1+json',manifests,annotations:{label}}),digest=createHash('sha256').update(body).digest('hex');
    expect((await api('/v2/'+repo+'/'+image+'/manifests/'+tag,{method:'PUT',data:body,headers:{'Content-Type':'application/vnd.oci.image.index.v1+json'}})).status()).toBe(201);
    return {body,digest,path:image+'/manifests/sha256:'+digest,size:Buffer.byteLength(body)};
  }
  let paused=false;
  try{
    expect((await api('/api/v1/repositories',{method:'POST',data:{name:repo,format:'oci'}})).status()).toBe(201);
    const eligible=await publish('app','latest','old-eligible'),held=await publish('app','latest','old-held');await publish('app','latest','current');
    for(let n=0;n<100;n++)await publish('filler','latest','filler-'+n);
    const child=await publish('protected','child','strong-child');await publish('protected','parent','strong-parent',[{mediaType:'application/vnd.oci.image.index.v1+json',digest:'sha256:'+child.digest,size:child.size}]);
    expect((await api('/api/v1/repositories/'+repo+'/artifacts/lifecycle',{method:'PUT',data:{path:held.path,digest:held.digest,action:'hold',expected_revision:0,reason:'Protect the owned retained release'}})).status()).toBe(200);
    const session=await value('/api/v1/session'),database=JSON.parse(await fs.readFile(fixture.owner_config,'utf8')),owner=new URL(database.owner);
    expect(repo).toMatch(/^[a-z][a-z0-9-]{0,62}$/);expect(session.tenant).toMatch(/^[a-z][a-z0-9-]{0,62}$/);
    const pgenv={...process.env,PGHOST:owner.hostname,PGPORT:owner.port,PGUSER:decodeURIComponent(owner.username),PGPASSWORD:decodeURIComponent(owner.password),PGDATABASE:owner.pathname.slice(1)};
    const sql=command=>exec(path.join(fixture.root,'.cache/postgresql-16.15-install/bin/psql'),['-X','-At','-v','ON_ERROR_STOP=1','-c',command],{env:pgenv});
    await sql(`UPDATE cratectl.artifacts SET created_at=created_at-interval '600 seconds' WHERE tenant='${session.tenant}' AND repository='${repo}'`);
    await login(fixture.retention_admin_token);await expect(page.getByRole('heading',{name:'No retention policies on this page',exact:true})).toBeVisible();await axe('retention empty policy state');
    await page.getByRole('button',{name:'Create retention policy',exact:true}).click();await expect(page.getByLabel('Retention policy name',{exact:true})).toBeFocused();await page.getByLabel('Retention policy name',{exact:true}).fill(name);await page.getByLabel('Minimum age in seconds',{exact:true}).fill('60');await page.getByLabel('Newest versions to keep per package',{exact:true}).fill('1');await page.getByLabel('Retention policy change reason',{exact:true}).fill('Keep current tagged releases and protected manifests');await axe('retention policy configuration');
    await page.getByRole('button',{name:'Preview retention policy',exact:true}).click();await expect(page.getByText(/Policy preview:/)).toBeVisible();expect((await api(endpoint)).status()).toBe(404);await axe('retention policy preview without effects');
    await page.getByRole('button',{name:'Apply retention policy',exact:true}).click();await expect(modal()).toBeHidden();checks.push('policy preview leaves no durable policy; exact revision apply retains complete settings');
    await openPolicy();await page.getByRole('button',{name:'Preview retirement',exact:true}).click();await page.getByLabel('Retirement run reason',{exact:true}).fill('Exercise the console response budget');
    await page.route('**'+endpoint+'/runs',async route=>{if(route.request().method()==='POST'&&route.request().postDataJSON().dry_run)await route.fulfill({status:200,contentType:'application/json',body:'{"oversized":"'+'x'.repeat(4*1024*1024+128)+'"}'});else await route.continue()});
    await page.getByRole('button',{name:'Preview retirement targets',exact:true}).click();await expect(modal().getByRole('alert')).toContainText('response_limit');await expect(modal().getByRole('alert')).toContainText('cratectl --response-limit 16777216');await axe('oversized preview response gives an explicit CLI recovery action');await page.unroute('**'+endpoint+'/runs');expect((await runs()).length).toBe(0);await page.keyboard.press('Escape');checks.push('owned synthetic oversized preview reply is rejected by the browser byte budget with an explicit CLI recovery action; no server scale claim');
    await previewRun('Review the complete owned manifest set');await expect(page.getByRole('region',{name:'Approved retirement targets',exact:true}).locator('tbody tr')).toHaveCount(100);await axe('bounded retirement target preview first page');
    await page.getByRole('button',{name:'Next loaded rows',exact:true}).click();await expect(page.getByRole('region',{name:'Approved retirement targets',exact:true}).locator('tbody tr')).toHaveCount(5);await expect(modal().getByText('referenced',{exact:true})).toBeVisible();await axe('retirement preview final target page with incoming reference');await page.getByRole('button',{name:'Previous loaded rows',exact:true}).click();
    expect((await runs()).length).toBe(0);expect((await api('/v2/'+repo+'/'+eligible.path)).status()).toBe(200);checks.push('preview shows the full 105-target set in bounded pages and preserves native serving and run history');
    await publish('app','late','new-binding-after-preview');await page.getByRole('checkbox',{name:/I reviewed all/}).check();await page.getByRole('button',{name:'Approve retirement run',exact:true}).click();await expect(modal().getByRole('alert')).toContainText('retention_changed');expect((await runs()).length).toBe(0);await axe('changed retirement selection requires new preview');
    await page.getByRole('button',{name:'Review a new retirement preview',exact:true}).click();await page.getByRole('button',{name:'Preview retirement targets',exact:true}).click();await expect(page.getByText(/out of 106 approved targets/)).toBeVisible();
    const attempts=[];let cut=true,admitted;
    await page.route('**'+endpoint+'/runs',async route=>{
      const r=route.request(),body=r.postDataJSON();
      if(r.method()==='POST'&&!body.dry_run){attempts.push({key:r.headers()['idempotency-key'],body:r.postData()});if(cut){cut=false;const result=await route.fetch();expect(result.status()).toBe(202);admitted=await result.json();await route.abort('connectionfailed');return}}
      await route.continue();
    });
    await page.getByRole('checkbox',{name:/I reviewed all/}).check();await page.getByRole('button',{name:'Approve retirement run',exact:true}).click();await expect(modal().getByRole('alert')).toContainText('Retirement admission not confirmed');await expect(page.getByRole('button',{name:'Review a new retirement preview',exact:true})).toBeDisabled();await axe('uncertain retirement admission retains exact retry');
    await page.getByRole('button',{name:'Retry same retirement request',exact:true}).click();await expect(modal()).toBeHidden();await page.unroute('**'+endpoint+'/runs');expect(attempts).toHaveLength(2);expect(attempts[0]).toEqual(attempts[1]);expect((await runs()).length).toBe(1);const first=admitted.job;
    // The default maintenance policy retries after 5, 10, 20 and 40 seconds; a
    // multi-generation run may use every attempt, so wait for the whole schedule.
    await expect.poll(async()=>(await detail(first)).job.state,{timeout:120000}).toBe('succeeded');const completed=await detail(first);expect(completed.plan.targets).toBe(106);expect(completed.retired).toBe(100);expect(completed.skipped).toBe(6);expect(completed.bytes_reclaimed).toBe(0);checks.push('lost successful admission retries identical request bytes/key and creates one job; 106 outcomes complete beyond the retry-attempt budget');
    await openRun(first);await expect(modal().getByText(/All approved targets have committed outcomes/)).toBeVisible();await expect(page.getByRole('region',{name:'Retirement outcomes',exact:true}).locator('tbody tr')).toHaveCount(50);await axe('retirement outcomes with exact progress and retained bytes');
    const outcomes=page.getByRole('navigation',{name:'Retirement outcome pages',exact:true});await outcomes.getByRole('button',{name:'Next page',exact:true}).click();await expect(page.getByRole('region',{name:'Retirement outcomes',exact:true}).locator('tbody tr')).toHaveCount(50);await outcomes.getByRole('button',{name:'Next page',exact:true}).click();await expect(page.getByRole('region',{name:'Retirement outcomes',exact:true}).locator('tbody tr')).toHaveCount(6);await outcomes.getByRole('button',{name:'Previous page',exact:true}).click();await outcomes.getByRole('button',{name:'Previous page',exact:true}).click();checks.push('committed outcomes support real forward/backward server pages without changing approved target identities');
    const target=page.getByRole('region',{name:'Retirement outcomes',exact:true}).getByRole('row').filter({hasText:eligible.digest});await target.getByRole('button',{name:'Inspect lifecycle or restore',exact:true}).click();await expect(page.getByLabel('Action',{exact:true})).toHaveValue('restore');await page.getByLabel('Reason',{exact:true}).fill('Restore the exact retained manifest');await page.getByRole('button',{name:'Preview impact',exact:true}).click();await axe('retention target verified restore preview');await page.getByRole('button',{name:'Apply restore',exact:true}).click();await expect(modal()).toBeHidden();const restored=await api('/v2/'+repo+'/'+eligible.path);expect(restored.status()).toBe(200);expect(createHash('sha256').update(await restored.body()).digest('hex')).toBe(eligible.digest);expect((await api('/v2/'+repo+'/'+held.path)).status()).toBe(200);checks.push('retired target restores through current lifecycle and exact readback; active hold remains effective');
    await control('pause');paused=true;await previewRun('Cancel a reviewed pending run');const cancelled=await approve();await openRun(cancelled);await expect(modal().getByText(/Remaining targets are not confirmed complete/)).toBeVisible();await expect(page.getByRole('button',{name:'Cancel retirement run',exact:true})).toBeEnabled();await axe('pending retirement with explicit cancellation');await page.getByRole('button',{name:'Cancel retirement run',exact:true}).click();await modal().getByRole('button',{name:'Cancel retirement run',exact:true}).click();await expect(modal()).toBeHidden();expect((await detail(cancelled)).job.state).toBe('cancelled');expect((await detail(cancelled)).retired).toBe(0);checks.push('owned worker pause exposes true pending state; explicit cancellation records no target effects');
    await previewRun('Fence a run when its original requester is revoked');const revoked=await approve();await exec(path.join(fixture.binary_directory??path.join(fixture.root,'bin'),'cratectld'),['revoke','--token-file',fixture.retention_admin_token],{env:{...process.env,CRATECTL_OWNER_DSN:database.owner}});token=recovery;
    await page.getByRole('button',{name:'Refresh retention policies',exact:true}).click();await expect(page.getByRole('button',{name:'Connect to installation',exact:true})).toBeVisible();await control('resume');paused=false;
    await expect.poll(async()=>(await detail(revoked)).job.state,{timeout:30000}).toBe('failed');await login(fixture.retention_recovery_token);await openRun(revoked);await expect(modal().getByText(/Retrying this job does not replace its original authority/)).toBeVisible();await expect(page.getByRole('button',{name:'Retry retirement run',exact:true})).toBeDisabled();await axe('revoked requester requires new retention approval');expect((await detail(revoked)).retired).toBe(0);await page.keyboard.press('Escape');
    await previewRun('Replacement administrator approves remaining retirement');const recovered=await approve();await expect.poll(async()=>(await detail(recovered)).job.state,{timeout:30000}).toBe('succeeded');expect((await detail(recovered)).retired).toBe(1);checks.push('real worker restart fails revoked authority without effects; replacement administrator supplies a new approved run');
    await openPolicy();await page.getByRole('button',{name:'Edit retention policy',exact:true}).click();await expect(page.getByLabel('Minimum time without a download in seconds',{exact:true})).toHaveValue('0');await page.getByLabel('Minimum time without a download in seconds',{exact:true}).fill('86400');await page.getByLabel('Allow retirement runs',{exact:true}).uncheck();await page.getByLabel('Retention policy change reason',{exact:true}).fill('Retain records with future retirement disabled');await page.getByRole('button',{name:'Preview retention policy',exact:true}).click();await page.getByRole('button',{name:'Apply retention policy',exact:true}).click();await expect(modal()).toBeHidden();await policyRow().getByRole('button',{name:'Inspect retention policy',exact:true}).click();await expect(page.getByText('86400 seconds',{exact:true})).toBeVisible();await expect(page.getByRole('button',{name:'Preview retirement',exact:true})).toBeDisabled();await page.getByRole('combobox',{name:'Retention records',exact:true}).selectOption('history');await expect(page.getByText('Retention configuration revision 2',{exact:true})).toBeVisible();await axe('disabled retention policy and immutable configuration history');await page.keyboard.press('Escape');
    const [sequence,task]=first.split(':');expect(sequence).toMatch(/^[1-9][0-9]*$/);expect(task).toMatch(/^retention-[a-f0-9]{64}$/);
    const clause=` WHERE tenant='${session.tenant}' AND sequence=${sequence} AND task='${task}' AND kind='repository.retention'`;
    try{await sql(`UPDATE cratectl.jobs SET payload='{}'::jsonb`+clause);await policyRow().getByRole('button',{name:'Inspect retention policy',exact:true}).click();await modal().locator('section.message').filter({has:page.getByRole('heading',{name:'Retirement run '+first,exact:true})}).getByRole('button',{name:'Inspect retirement run',exact:true}).click();await expect(modal().getByText(/All approved targets have committed outcomes/)).toBeVisible();expect((await detail(first)).plan.preview_digest).toBe(completed.plan.preview_digest);expect((await detail(first)).retired).toBe(100);checks.push('run inspection uses immutable approval and committed outcomes despite an owned mutable job projection fault')}
    finally{await sql(`UPDATE cratectl.jobs j SET payload=r.plan FROM cratectl.retention_runs r WHERE(j.tenant,j.sequence,j.task)=(r.tenant,r.sequence,r.task) AND j.tenant='${session.tenant}' AND j.sequence=${sequence} AND j.task='${task}'`)}
    expect(await page.content()).not.toContain(original);expect(await page.content()).not.toContain(recovery);expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);checks.push('retention workflow keeps original and replacement credentials out of DOM and persistent browser storage');
  }finally{
    if(paused)await control('resume');
    await fs.writeFile(path.join(fixture.private,'retention-browser-proof.json'),JSON.stringify({checks,accessibility,browser:browser.version(),scope:'Named real PostgreSQL and Chromium policy/105-plus-target preview/outcome pages, exact-request lost-admission recovery, current lifecycle restore, controlled owned worker stop/restart, cancellation and revoked-requester/new-approval recovery. Mutable projection fault is reset from the immutable fixture receipt; product metadata repair and physical GC are not claimed. Other retention rules/formats, scale, assistive technologies and broad readiness remain open.'},null,2));
  }
});
