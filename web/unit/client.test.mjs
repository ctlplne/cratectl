// SPDX-License-Identifier: BUSL-1.1
// The console's client without a browser: node --test web/unit/client.test.mjs
import assert from 'node:assert/strict';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {build} from 'esbuild';

const bundle=await build({entryPoints:[fileURLToPath(new URL('../src/api.ts',import.meta.url))],bundle:true,format:'esm',write:false});
const {ApiError,Client}=await import('data:text/javascript;base64,'+Buffer.from(bundle.outputFiles[0].text).toString('base64'));
const token='a'.repeat(43),settled=()=>new Promise(resolve=>setTimeout(resolve,5));
const answer=(value,status=200)=>new Response(JSON.stringify(value),{status,headers:{'Content-Type':'application/json'}});

// network replaces fetch: every call waits until the test answers or breaks it.
function network(t){
  const calls=[],original=globalThis.fetch;t.after(()=>{globalThis.fetch=original});
  globalThis.fetch=(path,options)=>new Promise((resolve,reject)=>{
    calls.push({path,method:options.method,answer:(value,status)=>resolve(answer(value,status)),lose:()=>reject(new TypeError('Load failed'))});
    options.signal.addEventListener('abort',()=>reject(options.signal.reason),{once:true});
  });
  return calls;
}

test('requests beyond the sixth wait their turn, and one that is cancelled meanwhile is never sent',async t=>{
  const calls=network(t),client=new Client(token,()=>assert.fail('signed out')),leaving=new AbortController();
  const views=Array.from({length:9},(_,n)=>client.request('/api/v1/view-'+n,{signal:n===7?leaving.signal:undefined}));
  const left=assert.rejects(views[7],{name:'AbortError'});
  await settled();assert.deepEqual(calls.map(call=>call.path),[0,1,2,3,4,5].map(n=>'/api/v1/view-'+n));
  leaving.abort();await left;
  calls[3].answer({view:3});assert.deepEqual((await views[3]).value,{view:3});await settled();
  assert.deepEqual(calls.slice(6).map(call=>call.path),['/api/v1/view-6']);
  calls[0].answer({error:{code:'owned_fault',action:'Try later.'}},503);await assert.rejects(views[0],{code:'owned_fault',message:'Try later.',status:503});await settled();
  assert.deepEqual(calls.slice(6).map(call=>call.path),['/api/v1/view-6','/api/v1/view-8']);
  for(const n of [1,2,4,5])calls[n].answer({view:n});
  calls[6].answer({view:6});calls[7].answer({view:8});
  assert.deepEqual((await Promise.all([1,2,4,5,6,8].map(n=>views[n]))).map(a=>a.value.view),[1,2,4,5,6,8]);
  // Every turn was given back.
  const later=Array.from({length:6},()=>client.request('/api/v1/later'));await settled();assert.equal(calls.length,14);
  const gone=later.map(request=>assert.rejects(request,{name:'AbortError'}));client.dispose();await Promise.all(gone);
});

test('a read whose connection breaks is asked once more, and a change is not',async t=>{
  const calls=network(t),client=new Client(token,()=>assert.fail('signed out'));
  const read=client.request('/api/v1/repositories');await settled();calls[0].lose();await settled();calls[1].answer({items:[]});assert.deepEqual((await read).value,{items:[]});
  const lost=client.request('/api/v1/jobs'),refused=assert.rejects(lost,error=>error instanceof ApiError&&error.code==='connection_lost');await settled();calls[2].lose();await settled();calls[3].lose();await refused;assert.equal(calls.length,4);
  const change=client.request('/api/v1/repositories',{mutation:{method:'POST',path:'/api/v1/repositories',body:'{}',key:'console-1'}}),unconfirmed=assert.rejects(change,{code:'connection_lost'});await settled();calls[4].lose();await unconfirmed;await settled();assert.equal(calls.length,5);
});

test('an answer that the credential has ended signs out once',async t=>{
  const calls=network(t);let ended=0;const client=new Client(token,()=>{ended++});
  const views=[0,1].map(()=>client.request('/api/v1/repositories')),out=views.map(view=>assert.rejects(view));await settled();calls[0].answer({},401);await Promise.all(out);
  assert.equal(ended,1);assert.equal(client.closed,true);await assert.rejects(client.request('/api/v1/jobs'),{name:'AbortError'});assert.equal(calls.length,2);
});
