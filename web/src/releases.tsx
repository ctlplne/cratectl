// SPDX-License-Identifier: BUSL-1.1
import {useState} from 'react';
import type {FormEvent} from 'react';
import type {Common} from './view-types';
import {Badge,Details,Empty,ErrorBox,Freshness,Heading,MutationForm,Panel,keyValues,useResource} from './components';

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
  return <>{data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!data.data}/>}<Freshness at={data.at}loading={data.loading}/>{data.data&&<><p><strong>{data.data.name} {data.data.version}</strong> · recorded by {data.data.creator} · manifest {data.data.manifest_digest}</p><Details title="Manifest, approvals and promotions"value={data.data}/>{writer&&<div className="inline"><button onClick={()=>p.open(`Decide ${name} ${version}`,<Decision path={path}{...p}/>)}>Approve or reject</button><button onClick={()=>p.open(`Promote ${name} ${version}`,<Promotion path={path}{...p}/>)}>Promote</button></div>}<Distributions path={path}name={name}version={version}writer={writer}{...p}/></>}</>;
}

// Distribution (docs/operator/distribution.md): a release's signed bundle
// goes to destinations in waves; a wave opens once every destination of
// earlier waves has acknowledged with its import receipt, and a withdrawal
// stops serving that destination's bundle. Signing and the bundle download
// happen outside the console.
type Distribution={destination:string;wave:number;state:string;changed_at:string};
function Distributions({path,name,version,writer,...p}:Common&{path:string;name:string;version:string;writer:boolean}){
  const data=useResource<{items:Distribution[]}>(p.client,path+'/distributions',p.revision);const items=data.data?.items??[];
  const open=()=>p.open(`Open a distribution · ${name} ${version}`,<OpenDistribution path={path}{...p}/>);
  return <section aria-labelledby="release-distribution"><h3 id="release-distribution">Distribution</h3><Freshness at={data.at}loading={data.loading}/>{data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!data.data}/>}
    {data.data&&(!items.length?<p className="small muted">Not distributed. Sign the bundle document with your own key and attach the signature, then open a distribution for each destination, in waves.</p>:<div className="table-wrap"tabIndex={0}role="region"aria-label="Release distributions"><table><thead><tr><th>Wave</th><th>Destination</th><th>State</th><th>Changed</th><th><span className="sr-only">Actions</span></th></tr></thead><tbody>{items.map(d=><tr key={d.destination}><td>{d.wave}</td><td><strong>{d.destination}</strong></td><td><Badge value={d.state}/></td><td>{new Date(d.changed_at).toLocaleString()}</td><td>{writer&&d.state==='pending'&&<button onClick={()=>p.open(`Record acknowledgment · ${d.destination}`,<Acknowledgment path={`${path}/distributions/${segment(d.destination)}/acknowledgment`}destination={d.destination}{...p}/>)}aria-label={'Record acknowledgment from '+d.destination}>Record acknowledgment</button>}{writer&&d.state!=='withdrawn'&&<button onClick={()=>p.open(`Withdraw · ${d.destination}`,<Withdrawal path={`${path}/distributions/${segment(d.destination)}/withdraw`}destination={d.destination}{...p}/>)}aria-label={'Withdraw the distribution to '+d.destination}>Withdraw</button>}</td></tr>)}</tbody></table></div>)}
    {items.some(d=>d.state==='pending')&&<p className="small muted break">A destination downloads its bundle, resuming if interrupted, with <code>curl --continue-at - --output {name}-{version}.tar '{p.identity.public_url.replace(/\/$/,'')}{path}/bundle?destination=DESTINATION'</code> and a private Authorization header, imports it with <code>cratectl dist-import</code>, and returns the receipt.</p>}
    {writer&&<div className="inline"><button onClick={open}>Open a distribution</button></div>}</section>;
}
function OpenDistribution({path,...p}:Common&{path:string}){
  const [destination,setDestination]=useState('');const [wave,setWave]=useState('1');
  return <MutationForm client={p.client}label="Open distribution"onDone={p.done}build={()=>({method:'POST',path:path+'/distributions',body:{destination,wave:Number(wave)}})}><div className="form-grid"><div><label htmlFor="distribution-destination">Destination</label><input id="distribution-destination"required pattern="[a-z][a-z0-9-]{0,62}"value={destination}onChange={e=>setDestination(e.target.value)}/></div><div><label htmlFor="distribution-wave">Wave</label><input id="distribution-wave"type="number"min="1"step="1"required value={wave}onChange={e=>setWave(e.target.value)}/></div></div><p className="field-help">A wave opens only after every destination in earlier waves has acknowledged. The release's bundle must carry its signature.</p></MutationForm>;
}
function Acknowledgment({path,destination,...p}:Common&{path:string;destination:string}){
  const [receipt,setReceipt]=useState<unknown>();const [problem,setProblem]=useState('');
  return <MutationForm client={p.client}label="Record acknowledgment"onDone={p.done}build={()=>({method:'POST',path,body:receipt??{}})}><label htmlFor="distribution-receipt">Import receipt from {destination}</label><input id="distribution-receipt"type="file"accept="application/json,.json"required onChange={async e=>{const file=e.target.files?.[0];setReceipt(undefined);setProblem('');if(!file)return;if(file.size>1<<20){setProblem('Choose a receipt no larger than 1 MiB.');return}try{setReceipt(JSON.parse(await file.text()))}catch{setProblem('The file is not a JSON receipt.')}}}/>{problem&&<p role="alert"className="message error">{problem}</p>}<p className="field-help">cratectl dist-import writes the receipt after verifying the bundle's signature and every file. The source accepts only a receipt for exactly this release's files.</p></MutationForm>;
}
function Withdrawal({path,destination,...p}:Common&{path:string;destination:string}){
  const [reason,setReason]=useState('');
  return <MutationForm client={p.client}label="Withdraw"onDone={p.done}build={()=>({method:'POST',path,body:{reason}})}><label htmlFor="withdrawal-reason">Reason for withdrawing from {destination}</label><input id="withdrawal-reason"required maxLength={1024}value={reason}onChange={e=>setReason(e.target.value)}/><p className="field-help">The bundle is no longer served to this destination. Copies already downloaded are not reached; the destination must act on the notice.</p></MutationForm>;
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

// Builds (docs/operator/builds.md): recorded build-info documents, read only
// when the caller can read all their outputs, and the dependency graph of one
// digest: where it is stored, which builds produced it and which consumed it,
// transitively up to a bounded depth, limited to builds the caller can see.
type BuildEntry={role:string;module:string;identifier:string;repository?:string;path?:string;digest:string};
type BuildRecord={name:string;number:string;started?:string;dropped_properties:number;recorded_by:string;entries:BuildEntry[];info:unknown};
type GraphNode={name:string;number:string;depth:number;via:string};
type GraphResult={digest:string;stored_at:string[];produced_by:GraphNode[];impacted:GraphNode[];truncated:boolean};
export function Builds(p:Common){
  const [build,setBuild]=useState<{name:string;number:string}>();const [trace,setTrace]=useState<{digest:string;depth:string}>();
  return <><Heading eyebrow="Release governance"title="Builds"description="Inspect recorded builds and trace an artifact digest to the builds that produced and consumed it."/>
    <Panel title="Find a build"><Lookup fields={['Build name','Build number']}action="Find build"onFind={([name,number])=>setBuild({name,number})}/>{build&&<BuildDetail key={build.name+'\u0000'+build.number}name={build.name}number={build.number}{...p}/>}</Panel>
    <Panel title="Trace a digest"><Trace onTrace={(digest,depth)=>setTrace({digest,depth})}/>{trace&&<GraphView key={trace.digest+'\u0000'+trace.depth}digest={trace.digest}depth={trace.depth}{...p}/>}</Panel></>;
}
function Trace({onTrace}:{onTrace:(digest:string,depth:string)=>void}){
  const [digest,setDigest]=useState('');const [depth,setDepth]=useState('3');
  const submit=(e:FormEvent)=>{e.preventDefault();onTrace(digest.trim().replace(/^sha256:/,''),depth)};
  return <form onSubmit={submit}><div className="form-grid"><div><label htmlFor="trace-digest">SHA-256 digest</label><input id="trace-digest"required pattern="\s*(sha256:)?[a-f0-9]{64}\s*"value={digest}onChange={e=>setDigest(e.target.value)}/></div><div><label htmlFor="trace-depth">Depth</label><select id="trace-depth"value={depth}onChange={e=>setDepth(e.target.value)}>{['1','2','3','4','5','6','7','8'].map(n=><option key={n}value={n}>{n}</option>)}</select></div></div><button type="submit">Trace digest</button></form>;
}
function BuildDetail({name,number,...p}:Common&{name:string;number:string}){
  const data=useResource<BuildRecord>(p.client,'/api/v1/builds?'+new URLSearchParams({name,number}).toString(),p.revision);const b=data.data;
  return <>{data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!b}/>}<Freshness at={data.at}loading={data.loading}/>{b&&<><p><strong>{b.name} #{b.number}</strong> · recorded by {b.recorded_by}{b.started?' · started '+b.started:''}{b.dropped_properties>0&&` · ${b.dropped_properties} secret-like ${b.dropped_properties===1?'property':'properties'} dropped`}</p><div className="table-wrap"tabIndex={0}role="region"aria-label="Build entries"><table><thead><tr><th>Role</th><th>Module</th><th>Identifier</th><th>Stored at</th></tr></thead><tbody>{b.entries.map((e,i)=><tr key={i}><td>{e.role}</td><td className="break">{e.module}</td><td className="break">{e.identifier}</td><td>{e.repository?<span className="break">{e.repository}/{e.path}</span>:<span className="muted">Not stored here</span>}<code className="digest">sha256:{e.digest}</code></td></tr>)}</tbody></table></div><Details title="Recorded build-info document"value={b.info}/></>}</>;
}
function GraphView({digest,depth,...p}:Common&{digest:string;depth:string}){
  const data=useResource<GraphResult>(p.client,'/api/v1/graph?'+new URLSearchParams({digest,depth}).toString(),p.revision);const g=data.data;
  const node=(n:GraphNode)=>`${n.name} #${n.number}`;
  return <>{data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!g}/>}<Freshness at={data.at}loading={data.loading}/>{g&&<><h3>Stored at</h3>{g.stored_at.length?<ul aria-label="Stored at">{g.stored_at.map(s=><li key={s}className="break">{s}</li>)}</ul>:<p className="small muted">Not stored in a repository this credential can read.</p>}<h3>Produced by</h3>{g.produced_by.length?<ul aria-label="Produced by">{g.produced_by.map(n=><li key={node(n)}>{node(n)}</li>)}</ul>:<p className="small muted">No build this credential can see produced it.</p>}<h3>Impacted builds</h3>{g.impacted.length?<div className="table-wrap"tabIndex={0}role="region"aria-label="Impacted builds"><table><thead><tr><th>Build</th><th>Depth</th><th>Through digest</th></tr></thead><tbody>{g.impacted.map(n=><tr key={node(n)}><td>{node(n)}</td><td>{n.depth}</td><td><code className="digest">sha256:{n.via}</code></td></tr>)}</tbody></table></div>:<p className="small muted">No build this credential can see consumed it.</p>}{g.truncated&&<p className="message warning">The graph reached its depth or size bound; trace a nearer digest for the rest.</p>}</>}</>;
}
