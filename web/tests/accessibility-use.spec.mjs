// SPDX-License-Identifier: BUSL-1.1
import {test,expect} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import fs from 'node:fs/promises';
import path from 'node:path';

// What WCAG 2.2 AA asks of the use of a page, which a scan of its code cannot tell:
// everything works with the keyboard alone, the focus is always seen, nothing has to be
// scrolled in two directions at 320 pixels or at a zoom of 200 percent, and wider
// spacing of the text hides nothing.
const views=['repositories','packages','search','releases','builds','impact','intelligence','jobs','storage','replication','exports','credentials','passkeys','notifications','audit'];
const tags=['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa'];
// WebKit on macOS reaches links with Tab only if the person has chosen so, and always with Option-Tab.
const alternate=process.platform==='darwin'&&process.env.CRATECTL_CONSOLE_BROWSER==='webkit'?'Alt+':'';
const longest='views-'.padEnd(63,'x');

// Each journey presses a few hundred keys and looks at the page after each.
test.describe.configure({timeout:420000});

async function workspace(page,request){
  const fixture=JSON.parse(await fs.readFile(process.env.CRATECTL_CONSOLE_FIXTURE_JSON,'utf8')),token=(await fs.readFile(fixture.views_admin_token,'utf8')).trim();
  const api=async(method,url,data,headers={})=>{const response=await request.fetch(fixture.base_url+url,{method,data,headers:{Authorization:'Bearer '+token,'Idempotency-Key':'views-'+crypto.randomUUID(),...headers}});expect([200,201,202],url+' '+await response.text()).toContain(response.status());return response};
  if((await (await request.fetch(fixture.base_url+'/api/v1/repositories?limit=1',{headers:{Authorization:'Bearer '+token}})).json()).items.length===0){
    for(const data of [{name:longest,format:'generic'},{name:'views-stage',format:'generic'},{name:'views-snapshots',format:'maven'},{name:'views-group',format:'generic',mode:'group',settings:{members:[longest]}},{name:'views-proxy',format:'generic',mode:'proxy',settings:{upstream:{url:'https://packages.example.test/',networks:['192.0.2.0/24']}}}])await api('POST','/api/v1/repositories',data);
    for(const name of ['tool/1.0/tool.tar','tool/2.0/'+'a-long-name-'.repeat(12)+'.tar'])await api('PUT','/r/'+longest+'/'+name,'contents of '+name,{'Content-Type':'application/octet-stream'});
    await api('POST','/api/v1/releases',{name:'views-tool',version:'1.0',artifacts:[{repository:longest,path:'tool/1.0/tool.tar'}]});
  }
  await page.goto(fixture.base_url+'/console/');await page.getByLabel('Tenant credential',{exact:true}).fill(token);await page.getByRole('button',{name:'Connect to installation',exact:true}).click();
  await expect(page.getByRole('heading',{name:'Repositories',exact:true})).toBeVisible();
  // A new view begins at its title. The console moves the focus there once it is drawn.
  const show=async view=>{const address=view+(view==='packages'?'?repository='+longest:''),moves=await page.evaluate(address=>{const moves=location.hash!=='#'+address;location.hash=address;return moves},address);
    if(moves)await expect(page.locator('#page-title')).toBeFocused();await expect(page.locator('nav a[aria-current=page]')).toHaveAttribute('href','#'+view);await expect(page.getByText(/^Loading/)).toHaveCount(0);await expect(page.locator('h1')).toHaveCount(1)};
  return {fixture,show};
}
// What cannot be reached without scrolling to the side. A table may scroll inside its own region.
const beyond=()=>{const found=[];if(document.documentElement.scrollWidth>innerWidth)found.push('the page is '+document.documentElement.scrollWidth+' wide');
  for(const element of document.querySelectorAll('main *,header *,dialog[open] *')){const box=element.getBoundingClientRect();if(box.width>1&&(box.right>innerWidth+1||box.left<-1)&&!element.closest('.table-wrap,nav,pre')&&element.checkVisibility())found.push(element.tagName+' '+(element.textContent??'').slice(0,40)+' ends at '+Math.round(box.right))}return found.slice(0,6)};
// Text that its own box cuts off, or that runs out of a control.
const clipped=()=>[...document.querySelectorAll('main *,header *,nav a,dialog[open] *')].filter(element=>{const style=getComputedStyle(element);if(!element.checkVisibility()||element.closest('.sr-only')||!element.textContent?.trim())return false;
  const cuts=['hidden','clip'],across=element.scrollWidth>element.clientWidth+1&&element.clientWidth>0,down=element.scrollHeight>element.clientHeight+1&&element.clientHeight>0;return across&&(cuts.includes(style.overflowX)||element.matches('button,.badge,summary'))||down&&cuts.includes(style.overflowY)}).map(element=>element.tagName+'.'+element.className+' '+element.textContent.slice(0,40)).slice(0,6);
// The controls that somebody must be able to reach, in the order of the page.
const controls=scope=>[...document.querySelector(scope).querySelectorAll('a[href],button:not(:disabled),input:not(:disabled):not([type=hidden]),select:not(:disabled),textarea:not(:disabled),summary,[tabindex="0"]')].filter(element=>element.checkVisibility()&&!element.matches(':disabled'));
const install=()=>{window.controlsOf=controls0;window.nameOf=element=>element.tagName+' '+(element.getAttribute('aria-label')??element.textContent?.trim().slice(0,40)??'')+(element.id?' #'+element.id:'');
  window.focusOf=()=>{const element=document.activeElement;if(!element||element===document.body||element===document.documentElement)return null;window.known??=new Map();if(!window.known.has(element))window.known.set(element,window.known.size+1);
    const style=getComputedStyle(element),box=element.getBoundingClientRect(),points=[[.5,.5],[.05,.5],[.95,.5],[.5,.1],[.5,.9]].map(([x,y])=>document.elementFromPoint(box.left+box.width*x,box.top+box.height*y));
    // A box around the element can cut its mark off. Two sides have to be seen.
    const reach=parseFloat(style.outlineWidth)+parseFloat(style.outlineOffset),frame={left:0,top:0,right:innerWidth,bottom:innerHeight};
    for(let parent=element.parentElement;parent;parent=parent.parentElement){const look=getComputedStyle(parent);if(/hidden|clip|auto|scroll/.test(look.overflowX+look.overflowY)){const edge=parent.getBoundingClientRect();frame.left=Math.max(frame.left,edge.left);frame.top=Math.max(frame.top,edge.top);frame.right=Math.min(frame.right,edge.right);frame.bottom=Math.min(frame.bottom,edge.bottom)}}
    const sides=[box.left-reach>=frame.left-1,box.top-reach>=frame.top-1,box.right+reach<=frame.right+1,box.bottom+reach<=frame.bottom+1].filter(Boolean).length;
    return {id:window.known.get(element),name:nameOf(element),marked:style.outlineStyle!=='none'&&parseFloat(style.outlineWidth)>=2&&sides>=2,seen:points.some(point=>point&&(element===point||element.contains(point)||[...(element.labels??[])].some(label=>label.contains(point)))),inDialog:!!element.closest('dialog[open]'),needed:controlsOf('body').includes(element)}}};
const prepare=page=>page.evaluate(`{const controls0=${controls};(${install})()}`);

// walk goes with Tab to the last control and then back with Shift-Tab to the first, and
// says what it passed. After the last one some browsers start over, and others go on to
// their own controls.
async function walk(page,scope,limit=400){
  const start=await page.evaluate(()=>{window.began=document.activeElement;return focusOf()}),stops=start?[start]:[],seen=new Set(stops.map(stop=>stop.id));
  for(const key of ['Tab','Shift+Tab']){
    for(let n=0;n<limit;n++){await page.keyboard.press(alternate+key);let stop=await page.evaluate(()=>focusOf());
      // A browser can scroll to what has the focus a moment later.
      for(let again=0;again<10&&stop&&!(stop.seen&&stop.marked);again++){await page.waitForTimeout(100);stop=await page.evaluate(()=>focusOf())}
      if(stop===null||seen.has(stop.id))break;seen.add(stop.id);stops.push(stop)}
    await page.evaluate(()=>window.began.focus());
  }
  const needed=await page.evaluate(scope=>controlsOf(scope).map(element=>{window.known??=new Map();if(!window.known.has(element))window.known.set(element,window.known.size+1);return {id:window.known.get(element),name:nameOf(element)}}),scope);
  return {stops,missed:needed.filter(one=>!seen.has(one.id)).map(one=>one.name),needed};
}

test('every view works with the keyboard, narrow, zoomed and with wider spacing',async({page,request})=>{
  const {fixture,show}=await workspace(page,request),checks=[],accessibility=[],problems=[],titles=new Set();
  try{
    for(const view of views){
      await page.setViewportSize({width:1440,height:1000});await show(view);await prepare(page);titles.add(await page.title());
      // A key has to bring the focus to the first link, since browsers mark it only then.
      await page.evaluate(()=>document.querySelector('.skip').focus());for(const key of ['Tab','Shift+Tab'])await page.keyboard.press(alternate+key);
      const {stops,missed,needed}=await walk(page,'body');
      if(missed.length)problems.push([view,'not reached with Tab',missed]);
      const unmarked=stops.filter(stop=>!stop.marked).map(stop=>stop.name),hidden=stops.filter(stop=>!stop.seen).map(stop=>stop.name);
      if(unmarked.length)problems.push([view,'no visible focus',unmarked]);if(hidden.length)problems.push([view,'the focus is covered',hidden]);
      const order=stops.filter(stop=>needed.some(one=>one.id===stop.id)).map(stop=>needed.findIndex(one=>one.id===stop.id));if(order.some((at,n)=>n&&at<order[n-1]))problems.push([view,'the order differs from the page',stops.map(stop=>stop.name)]);
      for(const [name,width,height] of [['320 pixels',320,640],['a zoom of 200 percent',640,512]]){await page.setViewportSize({width,height});const wide=await page.evaluate(beyond);if(wide.length)problems.push([view,'scrolls to the side at '+name,wide])}
      const scan=await new AxeBuilder({page}).withTags(tags).analyze();accessibility.push({state:view+' at a zoom of 200 percent',violations:scan.violations.length});if(scan.violations.length)problems.push([view,'axe',scan.violations.map(one=>[one.id,one.nodes.slice(0,3).map(node=>node.target.join(' '))])]);
      await page.setViewportSize({width:1280,height:900});
      await page.evaluate(()=>{const spacing=new CSSStyleSheet();spacing.replaceSync('*{line-height:1.5!important;letter-spacing:.12em!important;word-spacing:.16em!important}p{margin-bottom:2em!important}');document.adoptedStyleSheets=[spacing]});
      const cut=await page.evaluate(clipped),wide=await page.evaluate(beyond);if(cut.length)problems.push([view,'wider spacing cuts text off',cut]);if(wide.length)problems.push([view,'wider spacing needs scrolling to the side',wide]);
      await page.evaluate(()=>{document.adoptedStyleSheets=[]});
    }
    expect(problems).toEqual([]);expect(titles.size).toBe(views.length);
    checks.push('every control of every view is reached with Tab in the order of the page, and the focus is always marked and never covered','no view scrolls to the side at 320 pixels or at a zoom of 200 percent','wider spacing of the text cuts nothing off');
  }finally{await fs.writeFile(path.join(fixture.private,'accessibility-views-browser-proof.json'),JSON.stringify({checks,accessibility,problems},null,2))}
});

test('every dialog keeps the focus, closes with Escape and gives the focus back',async({page,request})=>{
  const {fixture,show}=await workspace(page,request),checks=[],accessibility=[],problems=[],opened=new Set();
  try{
    for(const view of views){
      await show(view);await prepare(page);
      const names=await page.evaluate(()=>controlsOf('main').filter(element=>element.matches('button')).map(element=>element.textContent.trim()));
      for(let at=0;at<names.length;at++){
        // Adding a passkey belongs to the browser and its device.
        if(/passkey|^Refresh|page$|^Search$|Disconnect/i.test(names[at])||opened.has(view+names[at]))continue;
        await page.evaluate(at=>{const button=controlsOf('main').filter(element=>element.matches('button'))[at];window.opener=button;button?.focus()},at);await page.keyboard.press('Enter');
        const dialog=page.locator('dialog[open]');try{await dialog.waitFor({timeout:400})}catch{if(page.url().split('#')[1]?.split('?')[0]!==view){await show(view)}await prepare(page);continue}
        opened.add(view+names[at]);const where=view+' · '+names[at];await expect(dialog.getByText(/^(Loading|Reading)/)).toHaveCount(0);
        if(!await page.evaluate(()=>focusOf()?.inDialog))problems.push([where,'the focus is not in the dialog']);
        const {stops,missed}=await walk(page,'dialog[open]',120);
        if(missed.length)problems.push([where,'not reached with Tab',missed]);if(stops.some(stop=>!stop.inDialog))problems.push([where,'the focus leaves the dialog',stops.filter(stop=>!stop.inDialog).map(stop=>stop.name)]);
        const unmarked=stops.filter(stop=>!stop.marked).map(stop=>stop.name),hidden=stops.filter(stop=>!stop.seen).map(stop=>stop.name);if(unmarked.length)problems.push([where,'no visible focus',unmarked]);if(hidden.length)problems.push([where,'the focus is covered',hidden]);
        await page.setViewportSize({width:320,height:640});const wide=await page.evaluate(beyond);if(wide.length)problems.push([where,'scrolls to the side at 320 pixels',wide]);
        const scan=await new AxeBuilder({page}).withTags(tags).analyze();accessibility.push({state:where+' at 320 pixels',violations:scan.violations.length});if(scan.violations.length)problems.push([where,'axe',scan.violations.map(one=>[one.id,one.nodes.slice(0,3).map(node=>node.target.join(' '))])]);
        await page.setViewportSize({width:1440,height:1000});
        await page.keyboard.press('Escape');await expect(dialog).toHaveCount(0);if(!await page.evaluate(()=>document.activeElement===window.opener||!window.opener.isConnected))problems.push([where,'the focus does not come back']);
      }
    }
    expect(problems).toEqual([]);expect(opened.size).toBeGreaterThan(20);
    checks.push('every dialog that a button opens takes the focus, keeps it, closes with Escape and gives it back');
  }finally{await fs.writeFile(path.join(fixture.private,'accessibility-dialogs-browser-proof.json'),JSON.stringify({checks,accessibility,problems,opened:[...opened]},null,2))}
});
