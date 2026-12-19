// SPDX-License-Identifier: BUSL-1.1
import {useState} from 'react';
import type {FormEvent} from 'react';
import type {Page,Repository} from './api';
import type {Common} from './view-types';
import {Empty,ErrorBox,Freshness,Heading,MutationForm,Panel,bytes,useResource} from './components';

// Replication (docs/operator/replication.md, ADR 0109): the replicating
// repositories on a live page of repositories, and for each its passes, how
// long since its last complete pass, its last error, totals and conflicts,
// with an administrator's runs, pushes, schedules and conflict decisions.
// The server enforces every rule; the console reads status and gathers
// requests.
type Pull={mode?:string;source?:{url?:string};interval_seconds:number;deletion:string};
type Push={target?:{url?:string};interval_seconds:number};
type Status={generation:number;cursor:string;last_complete_at?:string;last_attempt_at?:string;last_error?:string;entries_copied:number;bytes_copied:number;entries_withdrawn:number;running:boolean;conflicts:number;schedule_enabled:boolean;authorized_actor?:string;next_due_at?:string};
type Conflict={path:string;local_digest:string;source_digest:string;generation:number;observed_at:string;resolution?:string;resolved_by?:string;resolution_reason?:string};
type State={status:Status;conflicts:Conflict[]};
type Run={generation:number;complete:boolean;outcomes:Record<string,number>;bytes:number;failure?:string};

// Repository settings, and so a repository's replication role, are shown to
// administrators; others look a replica up by name and read its status.
type Selected={name:string;settings?:Record<string,unknown>};
const pull=(r:Selected)=>r.settings?.replication as Pull|undefined;
const push=(r:Selected)=>r.settings?.replication_push as Push|undefined;
function role(r:Selected){
  const p=pull(r);
  if(p)return p.mode==='push'?'Push replica':'Pull replica';
  return push(r)?'Push source':'';
}
const when=(at?:string)=>at?new Date(at).toLocaleString():'never';
function ago(at:string,now:number){
  const s=Math.max(0,Math.round((now-new Date(at).getTime())/1000));
  return s<120?`${s} ${s===1?'second':'seconds'} ago`:s<7200?`${Math.round(s/60)} minutes ago`:s<172800?`${Math.round(s/3600)} hours ago`:`${Math.round(s/86400)} days ago`;
}

export function Replication(p:Common){
  const [cursor,setCursor]=useState('');const [selected,setSelected]=useState<Selected>();const [lookup,setLookup]=useState('');
  const data=useResource<Page<Repository>>(p.client,'/api/v1/repositories?'+new URLSearchParams({limit:'100',cursor}).toString(),p.revision);
  const items=(data.data?.items??[]).filter(r=>role(r));
  const find=(e:FormEvent)=>{e.preventDefault();const name=lookup.trim();setSelected(items.find(r=>r.name===name)??{name})};
  return <><Heading eyebrow="Distribution"title="Replication"description="See when each replica last completed a pass, its errors and conflicts, and run, push or schedule passes."/>
    <Panel title="Replicating repositories"><div className="view-toolbar"><p className="small muted">Replicas and push sources among the repositories on this page.</p><Freshness at={data.at}loading={data.loading}/><button onClick={data.refresh}>Refresh repositories</button></div>{data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!data.data}/>}
      {data.data&&(!items.length?<Empty title="No replicating repositories on this page">{p.identity.role==='admin'?"A replica pulls a source repository's feed, or receives a source's pushes; a push source sends its feed to a replica. Configure either in a repository's replication settings.":'Replication settings are shown to administrators. Look up a replica by name to read its replication status.'}</Empty>:<div className="table-wrap"tabIndex={0}role="region"aria-label="Replicating repositories"><table><thead><tr><th>Repository</th><th>Role</th><th>Source or target</th><th>Interval</th><th><span className="sr-only">Actions</span></th></tr></thead><tbody>{items.map(r=><tr key={r.name}><td><strong>{r.name}</strong><span className="block small muted">{r.format}</span></td><td>{role(r)}{pull(r)&&<span className="block small muted">deletion {pull(r)!.deletion}</span>}</td><td className="break">{pull(r)?.source?.url||push(r)?.target?.url||<span className="muted">Receives pushes</span>}</td><td>{(pull(r)??push(r))!.interval_seconds} seconds</td><td><button onClick={()=>setSelected(r)}aria-label={'Show replication of '+r.name}>Show replication</button></td></tr>)}</tbody></table></div>)}
      <nav className="pagination"aria-label="Repository pages"><button disabled={data.loading||!data.data?.previous}onClick={()=>setCursor(data.data!.previous!)}>Previous page</button><button disabled={data.loading||!cursor}onClick={()=>setCursor('')}>First page</button><span>Live result page</span><button disabled={data.loading||!data.data?.next}onClick={()=>setCursor(data.data!.next!)}>Next page</button></nav>
      <form onSubmit={find}><label htmlFor="replication-lookup">Look up a replica by repository name</label><div className="inline"><input id="replication-lookup"required pattern="[a-z][a-z0-9-]{0,62}"value={lookup}onChange={e=>setLookup(e.target.value)}/><button type="submit">Show replication status</button></div></form></Panel>
    {selected&&<Panel title={'Replication · '+selected.name}><ReplicaStatus key={selected.name+(selected.settings?'':'\u0000lookup')}repository={selected}{...p}/></Panel>}</>;
}

function ReplicaStatus({repository:r,...p}:Common&{repository:Selected}){
  const base=`/api/v1/repositories/${encodeURIComponent(r.name)}/replication`;
  const data=useResource<State>(p.client,base+'/status',p.revision);const [run,setRun]=useState<Run>();
  const s=data.data?.status;const admin=p.identity.role==='admin';const now=Date.now();
  const receives=pull(r)?.mode==='push',pulls=!!pull(r)&&!receives,pushes=!!push(r);
  const interval=(pull(r)??push(r))?.interval_seconds??0;
  // Two intervals without a complete pass is behind; without the settings,
  // only a missing pass or an error is.
  const behind=!!s&&(!s.last_complete_at||interval>0&&now-new Date(s.last_complete_at).getTime()>2*interval*1000);
  const ran=(value:unknown,replayed:boolean)=>{setRun(value as Run);p.done(value,replayed)};
  const outcomes=run?Object.entries(run.outcomes??{}).filter(([,n])=>n>0).map(([k,n])=>`${n} ${k}`).join(' · ')||'nothing to apply':'';
  return <>{data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!s}/>}<Freshness at={data.at}loading={data.loading}/>{s&&<>
    {s.last_error&&<div role="alert"className="message error"><strong>Last error</strong><p className="break">{s.last_error}</p></div>}
    {(behind||s.last_error)&&<p className="message warning">{pushes&&!pulls&&!receives?'Pushes to the replica are behind: it serves what it last received, including policy decisions this source has since changed.':'This replica serves what it holds. Source changes, including policy withdrawals, reach it only through a complete pass.'}{!s.last_complete_at?' No pass has completed yet.':''}</p>}
    <dl className="facts">
      <div><dt>Last complete pass</dt><dd>{s.last_complete_at?`${when(s.last_complete_at)} (${ago(s.last_complete_at,now)})`:'No complete pass yet'}</dd></div>
      <div><dt>Last attempt</dt><dd>{when(s.last_attempt_at)}</dd></div>
      <div><dt>Pass state</dt><dd>{s.running?'Running':'Idle'} · generation {s.generation}{s.cursor?<span className="break"> · resumes after {s.cursor}</span>:''}</dd></div>
      <div><dt>Schedule</dt><dd>{s.schedule_enabled?`${interval?`Every ${interval} seconds`:'Enabled'} as ${s.authorized_actor??'an administrator'}${s.next_due_at?' · next '+when(s.next_due_at):''}`:'Disabled'}</dd></div>
      <div><dt>Copied</dt><dd>{s.entries_copied} {s.entries_copied===1?'entry':'entries'} · {bytes(s.bytes_copied)}</dd></div>
      <div><dt>Withdrawn</dt><dd>{s.entries_withdrawn} {s.entries_withdrawn===1?'entry':'entries'}</dd></div>
      <div><dt>Open conflicts</dt><dd>{s.conflicts}</dd></div>
    </dl>
    <div className="inline">{admin&&pulls&&<button className="primary"onClick={()=>p.open('Run a replication pass · '+r.name,<MutationForm client={p.client}label="Run pass"onDone={ran}build={()=>({method:'POST',path:base+'/run',body:{}})}><p>One bounded pass reads the source's feed from the committed cursor, verifies each entry's bytes against its digest and size, and applies the replica's deletion and conflict rules. It stops after 20 pages or 1 GiB; run again to continue.</p></MutationForm>)}>Run a pass now</button>}
      {admin&&pushes&&<button className="primary"onClick={()=>p.open('Push to the replica · '+r.name,<MutationForm client={p.client}label="Push now"onDone={ran}build={()=>({method:'POST',path:base+'/push',body:{}})}><p>One bounded push sends the feed's pages to the replica, which reports the paths it lacks; only those bytes are uploaded and verified.</p></MutationForm>)}>Push now</button>}
      {admin&&(pulls||pushes)&&<button onClick={()=>p.open((s.schedule_enabled?'Disable':'Enable')+' scheduled passes · '+r.name,<MutationForm client={p.client}label={s.schedule_enabled?'Disable schedule':'Enable schedule'}onDone={p.done}build={()=>({method:'PUT',path:base+'/schedule',body:{enabled:!s.schedule_enabled}})}><p>{s.schedule_enabled?'The worker stops running passes for this repository.':`The worker runs a pass every ${interval} seconds as you. If your credential is revoked or expires, the schedule is disabled until an administrator enables it again.`}</p></MutationForm>)}>{s.schedule_enabled?'Disable schedule':'Enable schedule'}</button>}
      <button onClick={data.refresh}>Refresh replication status</button></div>
    {run&&<p role="status"className={run.failure?'message error':'message'}>Pass {run.generation} {run.failure?'failed: '+run.failure:run.complete?'completed':'stopped at its bounds; run again to continue'}{run.failure?'':`: ${outcomes}${run.bytes>0?' · '+bytes(run.bytes):''}`}</p>}
    <h3>Conflicts</h3>{data.data!.conflicts.length?<div className="table-wrap"tabIndex={0}role="region"aria-label="Replication conflicts"><table><thead><tr><th>Path</th><th>Digests</th><th>Decision</th><th><span className="sr-only">Actions</span></th></tr></thead><tbody>{data.data!.conflicts.map(c=><tr key={c.path}><td className="break"><strong>{c.path}</strong><span className="block small muted">observed {when(c.observed_at)}</span></td><td><span className="small">Replica's copy</span><code className="digest">sha256:{c.local_digest}</code><span className="small">Source's bytes</span><code className="digest">sha256:{c.source_digest}</code></td><td>{c.resolution?<>{c.resolution==='keep'?"Keep the replica's copy":"Adopt the source's bytes"}<span className="block small muted">by {c.resolved_by}: {c.resolution_reason}</span></>:<span className="muted">Open</span>}</td><td>{admin&&<button onClick={()=>p.open('Decide a replication conflict',<Decision base={base}conflict={c}{...p}/>)}aria-label={'Decide the conflict at '+c.path}>Decide</button>}</td></tr>)}</tbody></table></div>:<p className="small muted">No conflicts. A conflict is a path where the replica holds other bytes than the source presents; the replica keeps its copy until an administrator decides.</p>}</>}</>;
}

function Decision({base,conflict:c,...p}:Common&{base:string;conflict:Conflict}){
  const [resolution,setResolution]=useState(c.resolution??'adopt');const [reason,setReason]=useState('');
  return <MutationForm client={p.client}label="Record decision"onDone={p.done}build={()=>({method:'PUT',path:base+'/conflicts',body:{path:c.path,local_digest:c.local_digest,source_digest:c.source_digest,resolution,reason}})}><p className="break"><strong>{c.path}</strong></p><label htmlFor="conflict-resolution">Decision</label><select id="conflict-resolution"value={resolution}onChange={e=>setResolution(e.target.value)}><option value="adopt">Adopt the source's bytes on the next pass</option><option value="keep">Keep the replica's copy</option><option value="">Reopen the conflict</option></select><label htmlFor="conflict-reason">Reason</label><input id="conflict-reason"required maxLength={1024}value={reason}onChange={e=>setReason(e.target.value)}/><p className="field-help">The decision applies only while the replica's copy and the source's bytes are the digests shown. Adopting fetches and verifies the source's bytes on the next pass; a held or deleted copy is never adopted. Decisions are journaled with your actor and reason.</p></MutationForm>;
}
