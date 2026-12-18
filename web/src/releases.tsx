// SPDX-License-Identifier: BUSL-1.1
import {useState} from 'react';
import type {FormEvent} from 'react';
import type {Common} from './view-types';
import {Details,Empty,ErrorBox,Freshness,Heading,MutationForm,Panel,keyValues,useResource} from './components';

// Releases (docs/operator/releases.md): ordered stages with approval counts
// and target repositories, immutable releases of exact artifact digests,
// approvals the release's creator cannot give, promotion that re-verifies
// the stored bytes and current policy, and rollback to an earlier promoted
// version. The server enforces every rule; the console gathers requests.
type Stage={name:string;position:number;required_approvals:number;targets:Record<string,string>};
type Release={name:string;version:string;manifest_digest:string;creator:string};
type Current={stage:string;name:string;version:string;state:string;findings?:string[]};
const segment=(v:string)=>encodeURIComponent(v);
const slug=(v:string)=>v.toLowerCase().replace(/[^a-z0-9]+/g,'-');

export function Releases(p:Common){
  const stages=useResource<{items?:Stage[]}>(p.client,'/api/v1/release-stages',p.revision);const items=stages.data?.items??[];
  const [lookup,setLookup]=useState<{name:string;version:string}>();const [current,setCurrent]=useState<{name:string;stage:string}>();
  const writer=p.identity.role==='admin'||p.identity.role==='writer';
  return <><Heading eyebrow="Release governance"title="Releases"description="Record exact artifact digests as releases, approve them per stage and promote the same verified bytes in order."action={writer?<>{p.identity.role==='admin'&&<button onClick={()=>p.open('Define a release stage',<StageEditor {...p}/>)}>Define a stage</button>}<button className="primary"onClick={()=>p.open('Record a release',<ReleaseEditor {...p}/>)}>Record a release</button></>:undefined}/>
    <Panel title="Stages">{stages.error&&<ErrorBox error={stages.error}retry={stages.refresh}stale={!!stages.data}/>}<Freshness at={stages.at}loading={stages.loading}/>{stages.data&&(!items.length?<Empty title="No stages yet">An administrator defines stages, in order, with their approvals and target repositories.</Empty>:<div className="table-wrap"tabIndex={0}role="region"aria-label="Release stages"><table><thead><tr><th>Stage</th><th>Position</th><th>Approvals</th><th>Targets</th></tr></thead><tbody>{items.map(s=><tr key={s.name}><td><strong>{s.name}</strong></td><td>{s.position}</td><td>{s.required_approvals}</td><td>{Object.entries(s.targets).map(([from,to])=><div key={from}>{from} → {to}</div>)}</td></tr>)}</tbody></table></div>)}</Panel>
    <Panel title="Find a release"><Lookup fields={['Release name','Release version']}action="Find release"onFind={([name,version])=>setLookup({name,version})}/>{lookup&&<ReleaseDetail key={lookup.name+'\u0000'+lookup.version}name={lookup.name}version={lookup.version}writer={writer}{...p}/>}</Panel>
    <Panel title="Current release at a stage"><Lookup fields={['Current release name','Current release stage']}action="Show current release"onFind={([name,stage])=>setCurrent({name,stage})}/>{current&&<CurrentRelease key={current.name+'\u0000'+current.stage}name={current.name}stage={current.stage}writer={writer}{...p}/>}</Panel></>;
}
function Lookup({fields,action,onFind}:{fields:string[];action:string;onFind:(values:string[])=>void}){
  const [values,setValues]=useState(fields.map(()=>''));
  const submit=(e:FormEvent)=>{e.preventDefault();onFind(values.map(v=>v.trim()))};
  return <form onSubmit={submit}><div className="form-grid">{fields.map((label,i)=><div key={label}><label htmlFor={'lookup-'+slug(label)}>{label}</label><input id={'lookup-'+slug(label)}required maxLength={256}value={values[i]}onChange={e=>setValues(values.map((v,j)=>j===i?e.target.value:v))}/></div>)}</div><button type="submit">{action}</button></form>;
}
function StageEditor(p:Common){
  const [name,setName]=useState('');const [position,setPosition]=useState('1');const [approvals,setApprovals]=useState('1');const [targets,setTargets]=useState('');
  return <MutationForm client={p.client}label="Save stage"onDone={p.done}build={()=>({method:'PUT',path:`/api/v1/release-stages/${segment(name)}`,body:{position:Number(position),required_approvals:Number(approvals),targets:keyValues(targets)}})}><div className="form-grid"><div><label htmlFor="stage-name">Stage name</label><input id="stage-name"required pattern="[a-z][a-z0-9-]{0,62}"value={name}onChange={e=>setName(e.target.value)}/></div><div><label htmlFor="stage-position">Stage position</label><input id="stage-position"type="number"min="1"step="1"required value={position}onChange={e=>setPosition(e.target.value)}/></div><div><label htmlFor="stage-approvals">Required approvals</label><input id="stage-approvals"type="number"min="0"step="1"required value={approvals}onChange={e=>setApprovals(e.target.value)}/></div></div><label htmlFor="stage-targets">Targets, one SOURCE=TARGET repository per line</label><textarea id="stage-targets"rows={3}required value={targets}onChange={e=>setTargets(e.target.value)}/><p className="field-help">Promotion places a release's bytes from each source repository at its hosted target of the same format, after every earlier stage. Saving an existing name replaces the stage.</p></MutationForm>;
}
function ReleaseEditor(p:Common){
  const [name,setName]=useState('');const [version,setVersion]=useState('');const [artifacts,setArtifacts]=useState('');
  const parsed=()=>artifacts.split('\n').map(l=>l.trim()).filter(Boolean).map(l=>{const at=l.indexOf('/');return {repository:at<0?l:l.slice(0,at),path:at<0?'':l.slice(at+1)}});
  return <MutationForm client={p.client}label="Record release"onDone={p.done}build={()=>({method:'POST',path:'/api/v1/releases',body:{name,version,artifacts:parsed()}})}><div className="form-grid"><div><label htmlFor="release-name">New release name</label><input id="release-name"required maxLength={128}value={name}onChange={e=>setName(e.target.value)}/></div><div><label htmlFor="release-version">New release version</label><input id="release-version"required maxLength={128}value={version}onChange={e=>setVersion(e.target.value)}/></div></div><label htmlFor="release-artifacts">Artifacts, one REPOSITORY/PATH per line</label><textarea id="release-artifacts"rows={3}required value={artifacts}onChange={e=>setArtifacts(e.target.value)}/><p className="field-help">The release records each artifact's exact current digest under current policy, and a version is never redefined. Others approve it: you cannot approve a release you record.</p></MutationForm>;
}
function ReleaseDetail({name,version,writer,...p}:Common&{name:string;version:string;writer:boolean}){
  const path=`/api/v1/releases/${segment(name)}/${segment(version)}`;const data=useResource<Release>(p.client,path,p.revision);
  return <>{data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!data.data}/>}<Freshness at={data.at}loading={data.loading}/>{data.data&&<><p><strong>{data.data.name} {data.data.version}</strong> · recorded by {data.data.creator} · manifest {data.data.manifest_digest}</p><Details title="Manifest, approvals and promotions"value={data.data}/>{writer&&<div className="inline"><button onClick={()=>p.open(`Decide ${name} ${version}`,<Decision path={path}{...p}/>)}>Approve or reject</button><button onClick={()=>p.open(`Promote ${name} ${version}`,<Promotion path={path}{...p}/>)}>Promote</button></div>}</>}</>;
}
function Decision({path,...p}:Common&{path:string}){
  const [stage,setStage]=useState('');const [decision,setDecision]=useState('approve');const [reason,setReason]=useState('');
  return <MutationForm client={p.client}label="Record decision"onDone={p.done}build={()=>({method:'POST',path:path+'/approvals',body:{stage,decision,reason}})}><div className="form-grid"><div><label htmlFor="decision-stage">Decision stage</label><input id="decision-stage"required value={stage}onChange={e=>setStage(e.target.value)}/></div><div><label htmlFor="decision-kind">Decision</label><select id="decision-kind"value={decision}onChange={e=>setDecision(e.target.value)}><option value="approve">Approve</option><option value="reject">Reject</option></select></div></div><label htmlFor="decision-reason">Decision reason</label><input id="decision-reason"maxLength={1024}value={reason}onChange={e=>setReason(e.target.value)}/><p className="field-help">One rejection denies promotion to the stage until the rejecting approver approves.</p></MutationForm>;
}
function Promotion({path,...p}:Common&{path:string}){
  const [stage,setStage]=useState('');
  return <MutationForm client={p.client}label="Promote release"onDone={p.done}build={()=>({method:'POST',path:path+'/promote',body:{stage}})}><label htmlFor="promote-stage">Promotion stage</label><input id="promote-stage"required value={stage}onChange={e=>setStage(e.target.value)}/><p className="field-help">Promotion re-verifies every stored artifact, approvals, stage order and current policy, then places the same bytes at the stage's targets.</p></MutationForm>;
}
function CurrentRelease({name,stage,writer,...p}:Common&{name:string;stage:string;writer:boolean}){
  const path=`/api/v1/releases/${segment(name)}/stages/${segment(stage)}`;const data=useResource<Current>(p.client,path,p.revision);
  return <>{data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!data.data}/>}<Freshness at={data.at}loading={data.loading}/>{data.data&&<><p>Current at {data.data.stage}: {data.data.name} {data.data.version} · {data.data.state}</p>{(data.data.findings??[]).map(f=><p key={f}className="message error">{f}</p>)}<div className="inline"><button onClick={data.refresh}>Refresh current release</button>{writer&&<button onClick={()=>p.open(`Roll back ${name} at ${stage}`,<Rollback path={path}{...p}/>)}>Roll back to an earlier version</button>}</div></>}</>;
}
function Rollback({path,...p}:Common&{path:string}){
  const [version,setVersion]=useState('');
  return <MutationForm client={p.client}label="Roll back"onDone={p.done}build={()=>({method:'POST',path:path+'/rollback',body:{version}})}><label htmlFor="rollback-version">Roll back to version</label><input id="rollback-version"required maxLength={128}value={version}onChange={e=>setVersion(e.target.value)}/><p className="field-help">Rollback makes an earlier version promoted to this stage current again, after re-checking it against current policy. It deletes nothing a promotion wrote.</p></MutationForm>;
}
