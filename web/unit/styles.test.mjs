// SPDX-License-Identifier: BUSL-1.1
// Contrast of what is not text (WCAG 1.4.11), which axe does not measure:
// node --test web/unit/styles.test.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import test from 'node:test';

const source=await fs.readFile(new URL('../src/styles.css',import.meta.url),'utf8');
const names=Object.fromEntries([...source.matchAll(/(--[a-z-]+):(#[0-9a-f]{3,6})/g)].map(match=>[match[1],match[2]]));
const channels=color=>{const hex=color.slice(1),full=hex.length===3?[...hex].map(digit=>digit+digit).join(''):hex;return [0,2,4].map(at=>parseInt(full.slice(at,at+2),16)/255)};
const light=color=>channels(color).map(value=>value<=0.04045?value/12.92:((value+0.055)/1.055)**2.4).reduce((sum,value,at)=>sum+value*[0.2126,0.7152,0.0722][at],0);
const contrast=(one,other)=>{const [high,low]=[light(one),light(other)].sort((a,b)=>b-a);return (high+0.05)/(low+0.05)};
// value finds a color in the first rule whose selectors include the given one.
function value(selector,property){
  for(const [,selectors,body] of source.matchAll(/([^{}]+)\{([^{}]*)\}/g)){
    if(!selectors.split(',').map(one=>one.trim()).includes(selector))continue;
    const found=body.match(new RegExp('(?:^|;)\\s*'+property+':[^;}]*?(#[0-9a-f]{3,6}|var\\((--[a-z-]+)\\))'));if(found)return found[2]?names[found[2]]:found[1];
  }
  assert.fail(selector+' has no '+property);
}
const grounds=['--paper','--card','--rail','--wash'].map(name=>names[name]);

test('the contrast formula agrees with the examples of WCAG',()=>{
  assert.equal(contrast('#000','#fff'),21);assert.ok(Math.abs(contrast('#777777','#ffffff')-4.48)<0.01);
});
test('the border of every control and the mark of the focus stand out from any ground',()=>{
  const marks={'a button':value('button','border'),'a field':value('select','border'),'the main button':value('.primary','background'),'the focus':value(':focus-visible','outline'),'the current view':value('.sidebar nav a[aria-current=page]','border-inline-start')};
  for(const [name,color] of Object.entries(marks))for(const ground of grounds)assert.ok(contrast(color,ground)>=3,`${name} ${color} on ${ground}: ${contrast(color,ground).toFixed(2)}`);
});
test('the focus is marked in the same way on everything that takes it',()=>{
  // Browsers differ in what the keyboard reaches: some stop at every area that scrolls.
  assert.match(source,/(?:^|\})\s*:focus-visible\{outline:3px solid var\(--focus\);/);
  assert.ok(![...source.matchAll(/([^{}]+)\{[^{}]*outline:\s*(?:0|none)/g)].length,'a rule removes the mark of the focus');
});
test('the styles do not change the order of the page, lock its orientation or hide text behind an ellipsis',()=>{
  assert.doesNotMatch(source,/[;{]\s*order:|-reverse|orientation:|text-overflow/);
});
