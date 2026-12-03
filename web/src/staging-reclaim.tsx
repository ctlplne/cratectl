// SPDX-License-Identifier: BUSL-1.1
import {useEffect,useId,useRef,useState} from 'react';
import type {FormEvent} from 'react';
import {ApiError,pending} from './api';
import type {Common} from './view-types';
import {Badge,Details,ErrorBox,bytes} from './components';

type Entry={area?:string;name:string;file_identity:string;size:number;modified_ns:number;inventory_ordinal:number};
type Plan={inventory:string;storage_identity:string;minimum_age_seconds:number;entries:Entry[];legacy_repairs:string[];excluded:Record<string,number>;more:boolean;preview_digest:string;safe_to_delete:boolean};
export type StagingOutcome={area?:string;name?:string;digest?:string;size:number;inventory_ordinal:number;result:string};
const path='/api/v1/maintenance/staging-reclamations';
const reasons:Record<string,string>={recent:'Modified within the minimum age',repair_reference:'Named by a repair operation',not_regular_file:'Not a regular file',unexpected_name:'Not a generated staging or upload name',upload_session_active:'Needed by an unfinished legacy upload session',batch_limit:'Beyond this batch'};
const results:Record<string,string>={removed:'Removed',changed:'Changed since inventory; retained',referenced:'Referenced again; retained',absent:'Already absent',absent_after_intent:'Absent after recorded removal intent',upload_session_active:'Needed by an upload session; retained',repair_reference:'Named by a repair operation; retained',metadata_restored:'Stored when a metadata restore may have lost its references; retained',after_journal_checkpoint:'Stored after the newest journal checkpoint; retained'};
const shown=(e:{area?:string;name?:string})=>(e.area==='uploads'?'uploads/':'')+(e.name??'');

function observed(ns:number){return Number.isSafeInteger(ns)?new Date(Math.floor(ns/1e6)).toLocaleString():'Outside console precision'}

// StagingReclaim previews the server's exact eligible set for one completed
// inventory, then admits only that previewed set through the shared mutation
// confirmation. The worker removes a file only if its identity, size and
// modification time still match the inventory observation.
export function StagingReclaim({inventory,...p}:Common&{inventory:string}){
  const [reason,setReason]=useState(''),[plan,setPlan]=useState<Plan>(),[acknowledged,setAcknowledged]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState<ApiError>();
  const id=useId(),live=useRef(true),controller=useRef(new AbortController());
  useEffect(()=>()=>{live.current=false;controller.current.abort()},[]);
  useEffect(()=>{document.getElementById(id+'-reason')?.focus()},[id]);
  async function preview(e:FormEvent){e.preventDefault();setBusy(true);setError(undefined);setAcknowledged(false);try{
    const response=await p.client.request<Plan>(path,{mutation:pending({method:'POST',path,body:{inventory,reason,dry_run:true}}),signal:controller.current.signal});
    if(live.current&&!p.client.closed)setPlan(response.value);
  }catch(e){if(live.current&&!p.client.closed)setError(e as ApiError)}finally{if(live.current&&!p.client.closed)setBusy(false)}}
  function apply(plan:Plan){
    const body={inventory,reason,dry_run:false,preview_digest:plan.preview_digest,...(plan.legacy_repairs.length?{acknowledged_legacy_repairs:plan.legacy_repairs}:{})};
    p.run('Reclaim previewed staging files',`Admit a durable integrity job that removes up to ${plan.entries.length} previewed staging files. Each file is removed only while its recorded identity, size and modification time still match; a changed file is retained. Removal cannot be undone.`,{method:'POST',path,body});
  }
  const excluded=plan?Object.entries(plan.excluded).filter(([,n])=>n>0):[];
  const total=plan?plan.entries.reduce((sum,e)=>sum+BigInt(e.size),0n):0n;
  return <>
    <p><strong>Inventory</strong> <code className="break">{inventory}</code></p>
    <p>Remove abandoned files under this tenant’s staging area, and legacy upload files that no unfinished upload session can still use, that the inventory observed. Content-addressed bytes, upload parts and files named by a repair operation are never candidates. Files modified within the last 24 hours and 5 minutes are excluded.</p>
    {!plan?<form onSubmit={e=>void preview(e)}><fieldset disabled={busy}><label htmlFor={id+'-reason'}>Reclamation reason</label><input id={id+'-reason'}required maxLength={1024}value={reason}onChange={e=>setReason(e.target.value)}/><button className="primary"type="submit">{busy?'Reading eligible staging files…':'Preview staging reclamation'}</button></fieldset></form>:<>
      <div className="message"role="status"><p>Staging preview: {plan.entries.length} eligible {plan.entries.length===1?'file':'files'} totalling {bytes(total.toString())}.{plan.more?' More eligible files exist beyond this batch; run another inventory after this job finishes.':''}</p><p>A preview is not a reservation. The server recomputes it at admission and rejects the request if it changed.</p></div>
      {plan.entries.length>0&&<div className="table-wrap"role="region"aria-label="Eligible staging files"tabIndex={0}><table><thead><tr><th>Staging file</th><th>Size</th><th>Observed modification</th></tr></thead><tbody>{plan.entries.map(e=><tr key={e.inventory_ordinal}><td><code className="break">{shown(e)}</code></td><td>{bytes(e.size)}</td><td>{observed(e.modified_ns)}</td></tr>)}</tbody></table></div>}
      {excluded.length>0&&<><h3>Retained by the preview</h3><ul aria-label="Excluded staging entries">{excluded.map(([k,n])=><li key={k}>{reasons[k]??k}: {n}</li>)}</ul></>}
      {plan.legacy_repairs.length>0&&<><h3>Repair operations without backup reservations</h3><p>These earlier repair jobs may have retained a previous copy under a name the server did not record. Confirm no needed bytes remain in such a copy before reclaiming.</p><ul aria-label="Legacy repair operations">{plan.legacy_repairs.map(r=><li key={r}><code className="break">{r}</code></li>)}</ul><label className="checkbox"><input type="checkbox"checked={acknowledged}onChange={e=>setAcknowledged(e.target.checked)}/>I reviewed these {plan.legacy_repairs.length} repair operations</label></>}
      <p className="small muted">Preview digest <code className="break">{plan.preview_digest}</code></p>
      <div className="inline">{plan.entries.length>0?<button className="primary"disabled={plan.legacy_repairs.length>0&&!acknowledged}onClick={()=>apply(plan)}>Reclaim {plan.entries.length} staging {plan.entries.length===1?'file':'files'}</button>:<p role="status">No staging file is eligible. Nothing will be removed.</p>}<button onClick={()=>{setPlan(undefined);setError(undefined)}}>Change reason and preview again</button></div>
      <Details title="Complete preview"value={plan}/>
    </>}
    {error&&<ErrorBox error={error}retry={()=>{setError(undefined);setPlan(undefined)}}/>}
  </>;
}

export function StagingOutcomes({outcomes,entries,label='Staging reclamation outcomes',table='Recorded staging outcomes'}:{outcomes:StagingOutcome[];entries:number;label?:string;table?:string}){
  const counts=outcomes.reduce<Record<string,number>>((c,o)=>({...c,[o.result]:(c[o.result]??0)+1}),{});
  return <section aria-label={label}><h3>{label}</h3><p>{outcomes.length} of {entries} previewed {outcomes[0]?.digest?'objects':'files'} recorded.{[...Object.keys(results),...Object.keys(counts).filter(k=>!(k in results)).sort()].filter(k=>counts[k]).map(k=>` ${results[k]??k}: ${counts[k]}.`).join('')}</p>{outcomes.length>0&&<div className="table-wrap"role="region"aria-label={table}tabIndex={0}><table><thead><tr><th>Entry</th><th>Size</th><th>Result</th></tr></thead><tbody>{outcomes.map(o=><tr key={o.inventory_ordinal}><td><code className="break">{o.name?shown(o):'sha256:'+o.digest}</code></td><td>{bytes(o.size)}</td><td><Badge value={o.result}/> <span className="small muted">{results[o.result]??''}</span></td></tr>)}</tbody></table></div>}</section>;
}
