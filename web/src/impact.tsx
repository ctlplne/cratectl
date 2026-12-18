// SPDX-License-Identifier: BUSL-1.1
import {useState} from 'react';
import type {FormEvent,ReactNode} from 'react';
import type {Common} from './view-types';
import {Empty,ErrorBox,Freshness,Heading,Panel,useResource} from './components';

// Reverse impact (docs/operator/assessment.md, ADR 0192): the artifacts this
// credential can read whose current scans report a vulnerability, by ID or
// alias, with each one's exploitability evidence; the builds that consumed
// their bytes; and the releases that carry impacted bytes, with the stages
// where each is deployed. The server decides every value; the console orders
// artifacts so the most concerning evidence comes first.
type Artifact={repository:string;path:string;digest:string;package:string;version:string;decision:string;exploitability:string;reachability?:string;reachability_trace?:string;vex?:{status:string;justification?:string};waiver?:string};
type Build={name:string;number:string;depth:number;via:string};
type Release={name:string;version:string;digests:string[];stages:string[]};
type Result={vulnerability:string;artifacts:Artifact[];builds:Build[];releases:Release[];truncated:boolean};
type Group='exploitable'|'unresolved'|'resolved';

// Exploitability readings, most concerning first: recorded exploitation
// evidence, then evidence still awaiting a decision, then decisions.
const readings:Record<string,{rank:number;label:string;group:Group}>={
  affected:{rank:0,label:'Affected (VEX)',group:'exploitable'},
  called:{rank:1,label:'Vulnerable code called',group:'exploitable'},
  under_investigation:{rank:2,label:'Under investigation (VEX)',group:'unresolved'},
  imported:{rank:3,label:'Vulnerable package imported',group:'unresolved'},
  unanalyzed:{rank:4,label:'Reachability not analyzed',group:'unresolved'},
  required:{rank:5,label:'Module required, not imported',group:'unresolved'},
  waived:{rank:6,label:'Waived',group:'resolved'},
  fixed:{rank:7,label:'Fixed (VEX)',group:'resolved'},
  not_affected:{rank:8,label:'Not affected (VEX)',group:'resolved'},
};
const reading=(value:string)=>readings[value]??{rank:4,label:value.replaceAll('_',' '),group:'unresolved' as Group};
const tones:Record<Group,string>={exploitable:'negative',unresolved:'neutral',resolved:'positive'};
const decisions:Record<string,[string,string]>={denied:['Denied','negative'],allowed:['Allowed','positive'],unassessed:['Unassessed','neutral'],pending:['Pending','neutral']};
const plural=(n:number,one:string,many:string)=>`${n} ${n===1?one:many}`;

export function Impact(p:Common){
  const [query,setQuery]=useState<{vulnerability:string;depth:string}>();
  return <><Heading eyebrow="Supply-chain security"title="Impact"description="Find the artifacts you can read that carry a vulnerability, how exploitable each one is, and the builds and deployed releases that include them."/>
    <Panel title="Find a vulnerability's impact"><ImpactForm onFind={(vulnerability,depth)=>setQuery({vulnerability,depth})}/>{query&&<ImpactView key={query.vulnerability+'\u0000'+query.depth}{...query}{...p}/>}</Panel></>;
}
function ImpactForm({onFind}:{onFind:(vulnerability:string,depth:string)=>void}){
  const [vulnerability,setVulnerability]=useState('');const [depth,setDepth]=useState('3');
  const submit=(e:FormEvent)=>{e.preventDefault();onFind(vulnerability.trim(),depth)};
  return <form onSubmit={submit}><div className="form-grid"><div><label htmlFor="impact-vulnerability">Vulnerability ID or alias</label><input id="impact-vulnerability"required maxLength={256}placeholder="CVE-2024-3094"value={vulnerability}onChange={e=>setVulnerability(e.target.value)}/></div><div><label htmlFor="impact-depth">Build depth</label><select id="impact-depth"value={depth}onChange={e=>setDepth(e.target.value)}>{['1','2','3','4','5','6','7','8'].map(n=><option key={n}value={n}>{n}</option>)}</select></div></div><p className="field-help">Depth bounds how many builds are followed from an impacted artifact, through builds that consumed other builds' outputs, and so the releases reached through them.</p><button type="submit">Find impact</button></form>;
}
function ImpactView({vulnerability,depth,...p}:Common&{vulnerability:string;depth:string}){
  const data=useResource<Result>(p.client,'/api/v1/impact?'+new URLSearchParams({vulnerability,depth}).toString(),p.revision);const r=data.data;
  const artifacts=[...(r?.artifacts??[])].sort((a,b)=>reading(a.exploitability).rank-reading(b.exploitability).rank||(a.repository+'/'+a.path).localeCompare(b.repository+'/'+b.path));
  const count=(group:Group)=>artifacts.filter(a=>reading(a.exploitability).group===group).length;
  return <>{data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!r}/>}<Freshness at={data.at}loading={data.loading}/>{r&&<>
    <div className="inline"><p role="status"><strong>{r.vulnerability}</strong> · {plural(artifacts.length,'impacted artifact','impacted artifacts')} · {count('exploitable')} exploitable · {count('unresolved')} unresolved · {count('resolved')} resolved</p><button onClick={data.refresh}>Refresh impact</button></div>
    {!artifacts.length?<Empty title="No impacted artifacts">No artifact this credential can read has a current scan that reports {r.vulnerability}, by ID or alias.</Empty>:<div className="table-wrap"tabIndex={0}role="region"aria-label="Impacted artifacts"><table><thead><tr><th>Artifact</th><th>Exploitability</th><th>Evidence</th><th>Decision</th></tr></thead><tbody>{artifacts.map(a=><tr key={a.repository+'\u0000'+a.path}><td><strong className="break">{a.repository}/{a.path}</strong><span className="block small muted break">{a.package} {a.version}</span><code className="digest">sha256:{a.digest}</code></td><td><span className={'badge '+tones[reading(a.exploitability).group]}>{reading(a.exploitability).label}</span></td><td><Evidence artifact={a}/></td><td><Decision value={a.decision}/></td></tr>)}</tbody></table></div>}
    <h3>Impacted builds</h3>{r.builds.length?<div className="table-wrap"tabIndex={0}role="region"aria-label="Impacted builds"><table><thead><tr><th>Build</th><th>Depth</th><th>Through digest</th></tr></thead><tbody>{r.builds.map(b=><tr key={b.name+'\u0000'+b.number}><td>{b.name} #{b.number}</td><td>{b.depth}</td><td><code className="digest">sha256:{b.via}</code></td></tr>)}</tbody></table></div>:<p className="small muted">No build this credential can see consumed impacted bytes within depth {depth}.</p>}
    <h3>Impacted releases</h3>{r.releases.length?<div className="table-wrap"tabIndex={0}role="region"aria-label="Impacted releases"><table><thead><tr><th>Release</th><th>Deployed at</th><th>Impacted digests</th></tr></thead><tbody>{r.releases.map(x=><tr key={x.name+'\u0000'+x.version}><td><strong>{x.name}</strong> {x.version}</td><td>{x.stages.length?x.stages.join(', '):<span className="muted">Not current at any stage</span>}</td><td>{x.digests.map(d=><code key={d}className="digest">sha256:{d}</code>)}</td></tr>)}</tbody></table></div>:<p className="small muted">No release this credential can read carries impacted bytes.</p>}
    {r.truncated&&<p className="message warning">The impact reached its depth or size bound; query a smaller depth or a nearer build for the rest.</p>}</>}</>;
}
function Evidence({artifact:a}:{artifact:Artifact}){
  const lines:ReactNode[]=[];
  if(a.vex)lines.push(<span key="vex"className="block">VEX {a.vex.status.replaceAll('_',' ')}{a.vex.justification?': '+a.vex.justification.replaceAll('_',' '):''}</span>);
  if(a.waiver)lines.push(<span key="waiver"className="block">Waiver <code>{a.waiver}</code></span>);
  if(a.reachability)lines.push(<span key="reach"className="block">Reachability {a.reachability}{a.reachability_trace&&<code className="block break">{a.reachability_trace}</code>}</span>);
  return lines.length?<>{lines}</>:<span className="muted">No VEX statement, waiver or reachability analysis</span>;
}
function Decision({value}:{value:string}){
  const [label,tone]=decisions[value]??[value.replaceAll('_',' '),'neutral'];
  return <span className={'badge '+tone}>{label}</span>;
}
