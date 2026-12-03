// SPDX-License-Identifier: BUSL-1.1
import {useEffect,useId,useRef,useState} from 'react';
import type {FormEvent} from 'react';
import {ApiError,pending} from './api';
import type {Common} from './view-types';
import {Details,ErrorBox,bytes} from './components';

type Entry={digest:string;file_identity:string;size:number;modified_ns:number;inventory_ordinal:number};
type Continuity={limit_ns:number;diverged:boolean;restored:{restore_point_ns:number;detected_ns:number}[]};
type Plan={inventory:string;storage_identity:string;minimum_age_seconds:number;entries:Entry[];excluded:Record<string,number>;more:boolean;preview_digest:string;safe_to_delete:boolean;journal_continuity?:Continuity};
const path='/api/v1/maintenance/cas-reclamations';
const reasons:Record<string,string>={referenced:'Named by a reference',recent:'Modified within the minimum age',integrity_finding:'Latest hash check was not verified',metadata_restored:'Stored when a metadata restore may have lost its references',after_journal_checkpoint:'Stored after the newest storage journal checkpoint',not_regular_file:'Not a regular file',unexpected_layout:'Not at its expected digest path',batch_limit:'Beyond this batch'};

function observed(ns:number){return Number.isSafeInteger(ns)?new Date(Math.floor(ns/1e6)).toLocaleString():'Outside console precision'}

// CASReclaim previews the server's exact set of unreferenced stored objects for
// one completed inventory, then admits only that previewed set. The worker
// fences reference inserts and removes an object only if its inode still
// matches the inventory observation (ADR 0077).
export function CASReclaim({inventory,...p}:Common&{inventory:string}){
  const [reason,setReason]=useState(''),[plan,setPlan]=useState<Plan>(),[busy,setBusy]=useState(false),[error,setError]=useState<ApiError>();
  const id=useId(),live=useRef(true),controller=useRef(new AbortController());
  useEffect(()=>()=>{live.current=false;controller.current.abort()},[]);
  useEffect(()=>{document.getElementById(id+'-reason')?.focus()},[id]);
  async function preview(e:FormEvent){e.preventDefault();setBusy(true);setError(undefined);try{
    const response=await p.client.request<Plan>(path,{mutation:pending({method:'POST',path,body:{inventory,reason,dry_run:true}}),signal:controller.current.signal});
    if(live.current&&!p.client.closed)setPlan(response.value);
  }catch(e){if(live.current&&!p.client.closed)setError(e as ApiError)}finally{if(live.current&&!p.client.closed)setBusy(false)}}
  function apply(plan:Plan){
    p.run('Reclaim previewed stored objects',`Admit a durable integrity job that removes up to ${plan.entries.length} previewed unreferenced objects. Each object is removed only if no reference names it and its inode still matches the inventory; an object stored or referenced again is retained. Removal cannot be undone.`,{method:'POST',path,body:{inventory,reason,dry_run:false,preview_digest:plan.preview_digest}});
  }
  const excluded=plan?Object.entries(plan.excluded).filter(([,n])=>n>0):[];
  const total=plan?plan.entries.reduce((sum,e)=>sum+BigInt(e.size),0n):0n;
  return <>
    <p><strong>Inventory</strong> <code className="break">{inventory}</code></p>
    <p>Remove content-addressed objects that no artifact, lifecycle record, tag, upload part, export, hold or Go checksum record names. Objects with integrity findings, or modified within the last 24 hours and 5 minutes, are never candidates. No other inventory or integrity inspection may be pending.</p>
    {!plan?<form onSubmit={e=>void preview(e)}><fieldset disabled={busy}><label htmlFor={id+'-reason'}>Reclamation reason</label><input id={id+'-reason'}required maxLength={1024}value={reason}onChange={e=>setReason(e.target.value)}/><button className="primary"type="submit">{busy?'Reading unreferenced objects…':'Preview object reclamation'}</button></fieldset></form>:<>
      <div className="message"role="status"><p>Object preview: {plan.entries.length} unreferenced {plan.entries.length===1?'object':'objects'} totalling {bytes(total.toString())}.{plan.more?' More eligible objects exist beyond this batch; run another inventory after this job finishes.':''}</p><p>A preview is not a reservation. The server recomputes it at admission and rejects the request if it changed.</p>{plan.journal_continuity&&(plan.journal_continuity.diverged||plan.journal_continuity.restored.length>0)&&<p>The metadata journal no longer matches this storage’s journal checkpoints, as after a database restore. Objects stored when references may have been lost are retained.</p>}</div>
      {plan.entries.length>0&&<div className="table-wrap"role="region"aria-label="Eligible stored objects"tabIndex={0}><table><thead><tr><th>Object digest</th><th>Size</th><th>Observed modification</th></tr></thead><tbody>{plan.entries.map(e=><tr key={e.inventory_ordinal}><td><code className="break">sha256:{e.digest}</code></td><td>{bytes(e.size)}</td><td>{observed(e.modified_ns)}</td></tr>)}</tbody></table></div>}
      {excluded.length>0&&<><h3>Retained by the preview</h3><ul aria-label="Excluded stored objects">{excluded.map(([k,n])=><li key={k}>{reasons[k]??k}: {n}</li>)}</ul></>}
      <p className="small muted">Preview digest <code className="break">{plan.preview_digest}</code></p>
      <div className="inline">{plan.entries.length>0?<button className="primary"onClick={()=>apply(plan)}>Reclaim {plan.entries.length} stored {plan.entries.length===1?'object':'objects'}</button>:<p role="status">No stored object is eligible. Nothing will be removed.</p>}<button onClick={()=>{setPlan(undefined);setError(undefined)}}>Change reason and preview again</button></div>
      <Details title="Complete preview"value={plan}/>
    </>}
    {error&&<ErrorBox error={error}retry={()=>{setError(undefined);setPlan(undefined)}}/>}
  </>;
}
