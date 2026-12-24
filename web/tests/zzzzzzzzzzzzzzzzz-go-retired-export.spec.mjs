// SPDX-License-Identifier: BUSL-1.1
import {test,expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import fs from 'node:fs/promises';
import path from 'node:path';

test('retired Go export uses the live registry and releases its pins on cancellation',async({page,browser,request})=>{
  const fixture=JSON.parse(await fs.readFile(process.env.CRATECTL_CONSOLE_FIXTURE_JSON,'utf8'));
  const token=async file=>(await fs.readFile(fixture[file],'utf8')).trim();
  const admin=await token('go_export_admin_token');
  const zip=await fs.readFile(fixture.go_retired_zip);
  const repo='console-go-retired',module='go.cratectl.invalid/Owned/retired',version='v1.0.0';
  const prefix='go.cratectl.invalid/!owned/retired/@v/'+version;
  const repositories='/api/v1/repositories',source=repositories+'/'+repo,exports='/api/v1/go/exports';
  const download='/go/'+repo+'/'+prefix+'.zip';
  const checks=[],accessibility=[],errors=[];
  let phase='publish',serial=0;
  async function api(method,url,status,data,credential=admin,headers={}){
    const response=await request.fetch(fixture.base_url+url,{method,data,maxRedirects:0,headers:{
      Authorization:'Bearer '+credential,...(method==='GET'?{}:{'Idempotency-Key':'go-retired-'+fixture.run+'-'+(++serial)}),...headers
    }});
    expect(response.status(),method+' '+url).toBe(status);
    return response;
  }
  async function scan(state){
    const result=await new AxeBuilder({page}).withTags(['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa']).analyze();
    expect(result.violations).toEqual([]);
    accessibility.push({state,violations:0});
  }
  const modal=page.getByRole('dialog');
  const button=(root,name)=>root.getByRole('button',{name,exact:true});
  async function submit(name,method,url,status){
    const response=page.waitForResponse(r=>new URL(r.url()).pathname===url&&r.request().method()===method);
    await button(modal,name).click();
    const result=await response;
    expect(result.status(),name).toBe(status);
    return result;
  }
  page.on('pageerror',e=>errors.push(e.message));
  try{
    await api('POST',repositories,201,{name:repo,format:'go',mode:'hosted',access:'tenant',require_review:true});
    await api('PUT',download,201,zip,admin,{'Content-Type':'application/zip','X-Cratectl-Module-Time':'2026-12-15T10:00:00Z'});
    const {items}=await (await api('GET',source+'/artifacts',200)).json();
    expect(items.map(a=>a.path).sort()).toEqual(['info','mod','zip'].map(kind=>prefix+'.'+kind));
    const binding=kind=>{
      const {path,digest}=items.find(a=>a.path===prefix+'.'+kind);
      return {path,digest};
    };
    const decide=(kind,decision)=>api('PUT',source+'/decisions',200,{...binding(kind),decision});
    for(const kind of ['info','mod','zip'])await decide(kind,'allowed');
    expect(await (await api('GET',download,200)).body()).toEqual(zip);
    await api('PUT',source+'/artifacts/lifecycle',200,{...binding('zip'),action:'delete',expected_revision:0,reason:'Exercise historical collection'});
    await api('GET',download,404);
    phase='preview';
    await page.goto(fixture.base_url+'/console/');
    await page.getByLabel('Credential file').setInputFiles(fixture.go_export_admin_token);
    await page.waitForFunction(()=>document.querySelector('#credential')?.value.length>=32);
    await button(page,'Connect to installation').click();
    await expect(page.getByRole('heading',{name:'Repositories',exact:true})).toBeVisible();
    await page.getByRole('link',{name:'Exports',exact:true}).click();
    await button(page,'New hosted export').click();
    await modal.getByLabel('Hosted Go repository',{exact:true}).selectOption(repo);
    await modal.getByLabel('Module path',{exact:true}).fill(module);
    await modal.getByLabel('Canonical version',{exact:true}).fill(version);
    const retired=modal.getByRole('checkbox',{name:'Export a retired version'});
    await expect(retired).not.toBeChecked();
    await submit('Preview export','POST',exports+'/preview',404);
    await expect(modal.getByRole('alert')).toBeVisible();
    await expect(button(modal,'Create export')).toHaveCount(0);
    await retired.check();
    const preview=await submit('Preview export','POST',exports+'/preview',200);
    await expect(modal).toContainText('cratectl.go.hosted.retired.export.v1');
    await api('POST',exports+'/preview',403,preview.request().postDataJSON(),await token('reader_token'));
    await scan('explicit historical source preview');
    checks.push('Live retirement closes normal ZIP access and ordinary preview while the explicit historical preview requires an administrator');

    phase='create';
    await submit('Create export','POST',exports,201);
    // The console has consumed its response and moved on. Chromium can discard
    // that body, so read the new session through the independent API client.
    const sessions=(await (await api('GET',exports+'?limit=100',200)).json()).items.filter(s=>s.repository===repo);
    expect(sessions).toHaveLength(1);
    const session=sessions[0];
    expect(session).toMatchObject({retired:true,repository:repo,module,version,state:'open',generation:1,payload_pins_retained:true});
    await expect(modal).toHaveCount(0);
    await button(page,'Refresh exports').click();
    const row=page.getByRole('row').filter({hasText:session.id});
    await expect(row).toContainText('Retired version · Offline use only');
    await expect(row).toContainText('Creation event #'+session.created_sequence);
    await expect(button(row,'Destination import command')).toHaveCount(0);
    await button(row,'Collection commands').click();
    const command=modal.locator('pre');
    for(const value of ['go-export-collect --retired',session.id,'--generation 1','go-module-offline --retired'])await expect(command).toContainText(value);
    await scan('historical collection commands');
    await button(modal,'Close dialog').click();
    checks.push('Live session refresh preserves the retired marker, creation event and offline commands and offers no destination import');

    phase='collect';
    const resource=exports+'/'+session.id,object=resource+'/zip?generation='+session.generation;
    await api('GET',resource,404,undefined,await token('other_token'));
    expect(await (await api('GET',object,200)).body()).toEqual(zip);
    await decide('info','denied');
    await api('GET',object,403);
    await decide('info','allowed');
    expect(await (await api('GET',object,200)).body()).toEqual(zip);
    await api('GET',download,404);
    checks.push('The second tenant cannot read the session and a sibling policy denial stops collection until approval is restored without reopening normal reads');

    phase='cancel';
    await button(row,'Cancel').click();
    await submit('Cancel export','PATCH',resource,200);
    const end=await (await api('GET',resource,200)).json();
    expect(end).toMatchObject({id:session.id,generation:2,state:'cancelled',retired:true,payload_pins_retained:false,manifest_retained:true});
    await expect(modal).toHaveCount(0);
    await expect(row).toContainText('Package pins: released · Manifest retained');
    await expect(row).toContainText(session.manifest.digest);
    await expect(button(row,'Collection commands')).toHaveCount(0);
    await api('GET',resource+'/zip?generation='+end.generation,410);
    await scan('cancelled historical session');
    expect(errors).toEqual([]);
    checks.push('Live cancellation releases package pins, retains the original manifest receipt and ends downloads at the terminal generation');
    phase='complete';
  }finally{
    await fs.writeFile(path.join(fixture.private,'go-retired-export-browser-proof.json'),JSON.stringify({
      phase,checks,accessibility,browser:browser.version(),
      scope:'Chromium on the packaged console, real loopback registry and PostgreSQL. One locally published Go version with a retired ZIP. API setup, byte comparison and policy checks complement browser preview, create, refresh and cancellation. CLI execution, offline verification and physical reclamation are separate checks.'
    },null,2));
  }
});
