// SPDX-License-Identifier: BUSL-1.1
import {test,expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import fs from 'node:fs/promises';
import path from 'node:path';

test('Private Agent Plugins marketplace setup, approval and withdrawal',async({page,browser,request})=>{
  const fixture=JSON.parse(await fs.readFile(process.env.CRATECTL_CONSOLE_FIXTURE_JSON,'utf8'));
  const admin=(await fs.readFile(fixture.gallery_admin_token,'utf8')).trim();
  const checks=[],accessibility=[],errors=[];
  const hosted='private-'+fixture.run,group='agents-'+fixture.run;
  const api=(url,options={})=>request.fetch(fixture.base_url+url,{...options,headers:{
    Authorization:'Bearer '+admin,'Idempotency-Key':'agent-plugins-browser-'+crypto.randomUUID(),
  }});
  const button=name=>page.getByRole('button',{name,exact:true});
  const field=name=>page.getByLabel(name,{exact:true});
  const dialog=page.getByRole('dialog');
  async function axe(state){
    const result=await new AxeBuilder({page}).withTags(['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa']).analyze();
    expect(result.violations).toEqual([]);
    accessibility.push({state,violations:0});
  }
  page.on('pageerror',e=>errors.push(e.message));
  try{
    await page.goto(fixture.base_url+'/console/');
    await field('Credential file').setInputFiles(fixture.gallery_admin_token);
    await page.waitForFunction(()=>document.querySelector('#credential')?.value.length>=32);
    await button('Connect to installation').click();
    await expect(page.getByRole('heading',{name:'Repositories',exact:true})).toBeVisible();
    for(const [name,mode] of [[hosted,'hosted'],[group,'group'],['agents-proxy-'+fixture.run,'proxy']]){
      await button('＋ Create repository').click();
      await field('Repository name').fill(name);
      await field('Mode').selectOption('proxy');
      await field('Format').selectOption('agent-plugins');
      await expect(field('Mode')).toHaveValue('proxy');
      await field('Mode').selectOption(mode);
      await expect(field('Access')).toHaveValue('restricted');
      await expect(dialog).toContainText('Review each ZIP');
      if(mode==='group'){
        await expect(dialog).toContainText('first member holding a plugin name');
        await field('Existing source repository names, in order').fill(hosted);
      }
      if(mode==='proxy'){
        await expect(dialog).toContainText('directory containing marketplace.json');
        await field('Approved upstream URL').fill('https://gallery.example/artifactory/team/');
      }
      await axe('Create Agent Plugins '+mode);
      await dialog.getByRole('button',{name:'Create repository',exact:true}).click();
      await expect(dialog).toHaveCount(0);
      const created=await (await api('/api/v1/repositories/'+name)).json();
      expect([created.format,created.mode,created.access,created.require_review]).toEqual(['agent-plugins',mode,'restricted',true]);
      if(mode==='group')expect(created.settings.members).toEqual([hosted]);
      await button('Configure new repository').click();
      await expect(dialog).toContainText('/artifactory/'+name+'/marketplace.json');
      await expect(dialog).toContainText('Configure an HTTPS public URL first');
      await expect(dialog).toContainText('jf rt dl');
      if(mode==='hosted')await expect(dialog).toContainText('jf agent plugins publish');
      else await expect(dialog).toContainText(mode+' is read-only');
      if(mode==='proxy')expect(created.settings.cache.require_checksum).toBe(true);
      await expect(dialog).not.toContainText(admin);
      await axe('Configure Agent Plugins '+mode);
      await button('Close dialog').click();
    }
    checks.push('Hosted, group and proxy marketplaces default to restricted review. The proxy requires checksums. Client guidance separates publication, download and installation evidence.');
    const data=await fs.readFile(fixture.agent_plugin);
    const ref='notes/1.10.0/notes-1.10.0.zip';
    const put=await api('/artifactory/'+hosted+'/'+ref,{method:'PUT',data});
    expect(put.status()).toBe(201);
    const digest=put.headers()['x-checksum-sha256'];
    expect(digest).toMatch(/^[a-f0-9]{64}$/);
    const archive='/artifactory/'+group+'/'+ref+'?sha256='+digest;
    expect((await api(archive)).status()).toBe(403);
    await page.getByRole('link',{name:'Repositories',exact:true}).click();
    await page.getByRole('searchbox',{name:'Search repositories',exact:true}).fill(hosted);
    await button('Search').click();
    await page.getByRole('link',{name:hosted,exact:true}).click();
    const row=page.getByRole('row').filter({hasText:ref});
    await row.getByRole('button',{name:'Allow',exact:true}).click();
    await expect(dialog).toContainText(digest);
    await expect(dialog).toContainText(ref);
    await axe('Agent Plugins digest approval');
    await button('Allow exact digest').click();
    await expect(row.getByText('Manually allowed',{exact:true})).toBeVisible();
    expect(await (await api(archive)).body()).toEqual(data);
    await row.getByRole('button',{name:'Deny',exact:true}).click();
    await button('Deny exact digest').click();
    await expect(row.getByText('denied',{exact:true})).toBeVisible();
    expect((await api(archive)).status()).toBe(403);
    checks.push('Approval exposes only the reviewed ZIP through the group. Denial stops its pinned link.');
    expect(errors).toEqual([]);
    expect(await page.content()).not.toContain(admin);
    expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
    checks.push('No browser errors or registry credential in the rendered page. Browser storage stayed empty.');
  }finally{
    const scope='Development loopback console and API. Marketplace discovery requires HTTPS and is exercised separately.';
    await fs.writeFile(path.join(fixture.private,'agent-plugins-browser-proof.json'),JSON.stringify({checks,accessibility,browser:browser.version(),scope}));
  }
});
