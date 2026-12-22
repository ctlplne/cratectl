// SPDX-License-Identifier: BUSL-1.1
import {test,expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import fs from 'node:fs/promises';
import path from 'node:path';

test('JetBrains private gallery setup and release review',async({page,request,browser})=>{
  const fixture=JSON.parse(await fs.readFile(process.env.CRATECTL_CONSOLE_FIXTURE_JSON,'utf8'));
  const admin=(await fs.readFile(fixture.gallery_admin_token,'utf8')).trim();
  const checks=[],accessibility=[],errors=[];
  const hosted='plugins-'+fixture.run,group='team-plugins-'+fixture.run;
  const api=(url,options={})=>request.fetch(fixture.base_url+url,{...options,headers:{
    Authorization:'Bearer '+admin,'Idempotency-Key':'plugin-browser-'+crypto.randomUUID(),
  }});
  const button=name=>page.getByRole('button',{name,exact:true});
  const field=name=>page.getByLabel(name,{exact:true});
  const dialog=page.getByRole('dialog');
  async function axe(state){
    const result=await new AxeBuilder({page}).withTags(['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa']).analyze();
    expect(result.violations).toEqual([]);
    accessibility.push({state,violations:0});
  }
  async function create(name,member,proxy=false){
    await button('＋ Create repository').click();
    await field('Repository name').fill(name);
    await field('Mode').selectOption('proxy');
    await field('Format').selectOption('jetbrains');
    await expect(field('Mode')).toHaveValue('proxy');
    expect(await field('Mode').locator('option').evaluateAll(options=>options.map(o=>o.value))).toEqual(['hosted','proxy','group']);
    await expect(field('Access')).toHaveValue('restricted');
    if(proxy){
      await expect(dialog).toContainText('SHA-256 pin');
      await field('Approved upstream URL').fill('https://plugins.example/team/');
    }else if(!member)await field('Mode').selectOption('hosted');
    if(member){
      await field('Mode').selectOption('group');
      await expect(dialog).toContainText('first member holding a plugin ID');
      await field('Existing source repository names, in order').fill(member);
    }
    await axe(proxy?'Private proxy creation':member?'Private group creation':'Private hosted creation');
    await dialog.getByRole('button',{name:'Create repository',exact:true}).click();
    await expect(dialog).toHaveCount(0);
    const created=await (await api('/api/v1/repositories/'+name)).json();
    expect([created.format,created.mode,created.access,created.require_review]).toEqual(['jetbrains',proxy?'proxy':member?'group':'hosted','restricted',true]);
    if(proxy){
      expect(created.settings.upstream.url).toBe('https://plugins.example/team/');
      expect(created.settings.cache.require_checksum).toBe(true);
    }
    if(member)expect(created.settings.members).toEqual([member]);
    await button('Configure new repository').click();
    await expect(dialog).toContainText('/jetbrains/'+name+'/updatePlugins.xml');
    await expect(dialog).toContainText('authenticated gateway');
    await expect(dialog).toContainText('Configure an HTTPS public URL first');
    if(member||proxy){
      await expect(dialog).toContainText(proxy?'proxy is read-only':'group is read-only');
      await expect(dialog).not.toContainText('--upload-file');
    }else{
      await expect(dialog).toContainText('CRATECTL_WRITER_URL');
      await expect(dialog).toContainText('/jetbrains/'+name+'/plugins/dev.example.editor/1.10.zip');
    }
    await expect(dialog).not.toContainText(admin);
    await axe(proxy?'Read-only proxy configuration':member?'Read-only group configuration':'Hosted client configuration');
    await button('Close dialog').click();
  }
  page.on('pageerror',e=>errors.push(e.message));
  try{
    await page.goto(fixture.base_url+'/console/');
    await field('Credential file').setInputFiles(fixture.gallery_admin_token);
    await page.waitForFunction(()=>document.querySelector('#credential')?.value.length>=32);
    await button('Connect to installation').click();
    await expect(page.getByRole('heading',{name:'Repositories',exact:true})).toBeVisible();
    await create(hosted);
    await create(group,hosted);
    await create('plugin-proxy-'+fixture.run,null,true);
    checks.push('Restricted proxy creation enforces upstream checksums and shows read-only client configuration.');
    checks.push('Restricted reviewed hosted and group galleries offer HTTPS gateway instructions and a separate hosted writer route.');
    const data=await fs.readFile(fixture.jetbrains_jar);
    const ref='plugins/dev.example.editor/1.10.jar';
    const route='/jetbrains/'+hosted+'/'+ref;
    const put=await api(route,{method:'PUT',data});
    expect(put.status()).toBe(201);
    const digest=put.headers()['x-checksum-sha256'];
    expect(digest).toMatch(/^[a-f0-9]{64}$/);
    const download='/jetbrains/'+group+'/'+ref+'?sha256='+digest;
    expect((await api(download)).status()).toBe(403);
    await page.getByRole('link',{name:'Repositories',exact:true}).click();
    await page.getByRole('searchbox',{name:'Search repositories',exact:true}).fill(hosted);
    await button('Search').click();
    await page.getByRole('link',{name:hosted,exact:true}).click();
    const row=page.getByRole('row').filter({hasText:ref});
    await row.getByRole('button',{name:'Allow',exact:true}).click();
    await expect(dialog).toContainText(digest);
    await expect(dialog).toContainText(ref);
    await axe('Plugin digest approval');
    await button('Allow exact digest').click();
    await expect(row.getByText('Manually allowed',{exact:true})).toBeVisible();
    const selected=await api(download);
    expect(selected.status()).toBe(200);
    expect(await selected.body()).toEqual(data);
    await row.getByRole('button',{name:'Deny',exact:true}).click();
    await button('Deny exact digest').click();
    await expect(row.getByText('denied',{exact:true})).toBeVisible();
    expect((await api(download)).status()).toBe(403);
    checks.push('A hosted digest approval admits the identical JAR through the group. Denial withdraws the pinned URL.');
    expect(errors).toEqual([]);
    expect(await page.content()).not.toContain(admin);
    expect(await page.evaluate(()=>localStorage.length+sessionStorage.length)).toBe(0);
    checks.push('No browser errors, credential in the page, or persistent browser storage.');
  }finally{
    const scope='Real development loopback HTTP console and registry. HTTPS XML and gateway behavior use separate server tests. No IDE installation.';
    await fs.writeFile(path.join(fixture.private,'jetbrains-browser-proof.json'),JSON.stringify({checks,accessibility,browser:browser.version(),scope}));
  }
});
