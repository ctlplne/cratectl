// SPDX-License-Identifier: BUSL-1.1
import {test,expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import fs from 'node:fs/promises';
import path from 'node:path';

test('Private VSIX gallery setup, approval and withdrawal',async({page,browser,request})=>{
  const fixture=JSON.parse(await fs.readFile(process.env.CRATECTL_CONSOLE_FIXTURE_JSON,'utf8'));
  const admin=(await fs.readFile(fixture.gallery_admin_token,'utf8')).trim();
  const checks=[],accessibility=[],errors=[];
  const hosted='extensions-'+fixture.run,group='editors-'+fixture.run;
  const api=(url,options={})=>request.fetch(fixture.base_url+url,{...options,headers:{
    Authorization:'Bearer '+admin,'Idempotency-Key':'vsix-browser-'+crypto.randomUUID(),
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
    for(const [name,mode] of [[hosted,'hosted'],[group,'group'],['vsix-proxy-'+fixture.run,'proxy']]){
      await button('＋ Create repository').click();
      await field('Repository name').fill(name);
      await field('Mode').selectOption('proxy');
      await field('Format').selectOption('ai-editor-extensions');
      await expect(field('Mode')).toHaveValue('proxy');
      await field('Mode').selectOption(mode);
      if(mode==='proxy'){
        await expect(dialog).toContainText('SHA-256 pin');
        await field('Approved upstream URL').fill('https://mirror.example/vscode/team/');
      }
      await expect(field('Access')).toHaveValue('restricted');
      await expect(dialog).toContainText('authenticated gateway');
      if(mode==='group'){
        await expect(dialog).toContainText('first member holding a publisher.name ID');
        await field('Existing source repository names, in order').fill(hosted);
      }
      await axe('Create VSIX '+mode);
      await dialog.getByRole('button',{name:'Create repository',exact:true}).click();
      await expect(dialog).toHaveCount(0);
      const created=await (await api('/api/v1/repositories/'+name)).json();
      expect([created.format,created.mode,created.access,created.require_review]).toEqual(['ai-editor-extensions',mode,'restricted',true]);
      if(mode==='proxy'){
        expect(created.settings.upstream.url).toBe('https://mirror.example/vscode/team/');
        expect(created.settings.cache.require_checksum).toBe(true);
      }
      if(mode==='group')expect(created.settings.members).toEqual([hosted]);
      await button('Configure new repository').click();
      await expect(dialog).toContainText('/vscode/'+name+'/_apis/public/gallery');
      await expect(dialog).toContainText('Configure an HTTPS public URL first');
      await expect(dialog).toContainText('POST to /extensionquery');
      if(mode==='hosted')await expect(dialog).toContainText('/extensions/cratectl.helpers/1.10.0.vsix');
      else await expect(dialog).not.toContainText('--upload-file');
      if(mode==='proxy')await expect(dialog).toContainText('proxy is read-only');
      await expect(dialog).not.toContainText(admin);
      await axe('Configure VSIX '+mode);
      await button('Close dialog').click();
    }
    checks.push('Hosted, group and proxy galleries default to restricted review. The proxy requires checksums. Client templates separate the authenticated query route from publication.');
    const data=await fs.readFile(fixture.extension_vsix);
    const ref='extensions/cratectl.helpers/1.10.0.vsix';
    const put=await api('/vscode/'+hosted+'/'+ref,{method:'PUT',data});
    expect(put.status()).toBe(201);
    const digest=put.headers()['x-checksum-sha256'];
    expect(digest).toMatch(/^[a-f0-9]{64}$/);
    const asset='/vscode/'+group+'/assets/cratectl.helpers/1.10.0/'+digest+'/';
    const archive=asset+'Microsoft.VisualStudio.Services.VSIXPackage?redirect=true&install=true';
    const manifest=asset+'Microsoft.VisualStudio.Code.Manifest';
    for(const url of [archive,manifest])expect((await api(url)).status()).toBe(403);
    await page.getByRole('link',{name:'Repositories',exact:true}).click();
    await page.getByRole('searchbox',{name:'Search repositories',exact:true}).fill(hosted);
    await button('Search').click();
    await page.getByRole('link',{name:hosted,exact:true}).click();
    const row=page.getByRole('row').filter({hasText:ref});
    await row.getByRole('button',{name:'Allow',exact:true}).click();
    await expect(dialog).toContainText(digest);
    await expect(dialog).toContainText(ref);
    await axe('VSIX digest approval');
    await button('Allow exact digest').click();
    await expect(row.getByText('Manually allowed',{exact:true})).toBeVisible();
    expect(await (await api(archive)).body()).toEqual(data);
    expect(await (await api(manifest)).json()).toMatchObject({publisher:'cratectl',name:'helpers',version:'1.10.0'});
    await row.getByRole('button',{name:'Deny',exact:true}).click();
    await button('Deny exact digest').click();
    await expect(row.getByText('denied',{exact:true})).toBeVisible();
    for(const url of [archive,manifest])expect((await api(url)).status()).toBe(403);
    checks.push('Approving the exact digest admits the archive and package manifest. Denial stops both links.');
    expect(errors).toEqual([]);
    expect(await page.content()).not.toContain(admin);
    expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
    checks.push('No browser errors or registry credential in the rendered page. Browser storage stayed empty.');
  }finally{
    const scope='Development loopback console and API. Native gallery queries and editor installation run separately over TLS.';
    await fs.writeFile(path.join(fixture.private,'vsix-browser-proof.json'),JSON.stringify({checks,accessibility,browser:browser.version(),scope}));
  }
});
