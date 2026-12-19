// SPDX-License-Identifier: BUSL-1.1
import type {Artifact} from './api';
import type {Common} from './view-types';
import {ErrorBox,Freshness,LocalPages,MutationForm,useResource} from './components';

// Security evidence (docs/operator/assessment.md): an artifact's latest scan
// under its repository's vulnerability policy, with the decision it led to,
// the reasons, and each finding: a vulnerability with its score and
// reachability, a secret's location, or a code-analysis finding's rule,
// file, line and ratings. A scan of other bytes, or one that failed, is
// never shown as clean. The server decides; the console reads and requests.
type Finding={kind?:string;id:string;aliases?:string[];package:string;version:string;ecosystem:string;cvss:number;summary?:string;reachability?:string;reachability_trace?:string;severity?:string;confidence?:string};
type Scan={feed:string;artifact_digest:string;snapshot_version:number;scanner:string;status:string;findings:Finding[];error?:string;isolation?:string;decision:string;reasons:string[];scanned_at:string;evaluated_at:string};

const decisions:Record<string,[string,string]>={denied:['Denied','negative'],allowed:['Allowed','positive'],unassessed:['Unassessed','neutral'],pending:['Pending','neutral']};
const kinds:Record<string,string>={vulnerability:'Vulnerability',secret:'Secret',code:'Code analysis'};
const when=(at?:string)=>at&&!at.startsWith('0001-')?new Date(at).toLocaleString():'';

export function ArtifactScan({artifact,repository,...p}:Common&{artifact:Artifact;repository:string}){
  const base=`/api/v1/repositories/${encodeURIComponent(repository)}/scans`;
  const data=useResource<Scan>(p.client,base+'?'+new URLSearchParams({path:artifact.path}).toString(),p.revision);const s=data.data;
  const writer=p.identity.role==='admin'||p.identity.role==='writer';
  const request=writer&&<button onClick={()=>p.open('Request a scan · '+artifact.path,<MutationForm client={p.client}label="Request scan"onDone={p.done}build={()=>({method:'POST',path:base,body:{path:artifact.path}})}><p className="break"><strong>{artifact.path}</strong></p><p>A scanner actor of this repository's vulnerability policy reads the current bytes, scans them against the current intelligence snapshot and records findings; the policy then decides. Until then, a repository that requires review withholds unassessed bytes.</p></MutationForm>)}>{s?'Request a new scan':'Request a scan'}</button>;
  const decision=s?decisions[s.decision]??[s.decision.replaceAll('_',' '),'neutral']:undefined;
  return <section aria-labelledby="security-evidence"><h3 id="security-evidence">Security evidence</h3><Freshness at={data.at}loading={data.loading}/>
    {data.error?.status===404?<p className="small muted">No scan is recorded for this path. Without a scan, a repository that requires review withholds the bytes; an unscanned artifact is not clean.</p>:data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!s}/>}
    {s&&<>
      <p><span className={'badge '+decision![1]}>{decision![0]}</span> · scan {s.status} · snapshot {s.snapshot_version} of the {s.feed} feed{when(s.scanned_at)&&' · scanned '+when(s.scanned_at)}{when(s.evaluated_at)&&' · evaluated '+when(s.evaluated_at)}</p>
      {s.scanner&&<p className="small muted break">Scanner: {s.scanner}{s.isolation?' · '+s.isolation:''}</p>}
      {s.artifact_digest!==artifact.digest&&<p className="message warning">This scan covers other bytes (sha256:{s.artifact_digest}) than the path now holds. Request a scan of the current bytes; until then the policy treats them as unassessed.</p>}
      {s.error&&<div role="alert"className="message error"><strong>The scan did not complete</strong><p className="break">{s.error}</p></div>}
      {s.reasons.length>0&&<><h4>Reasons</h4><ul aria-label="Scan reasons">{s.reasons.map((r,i)=><li key={i}className="break">{r}</li>)}</ul></>}
      <h4>Findings</h4>{s.findings.length?<LocalPages items={s.findings}label="Finding pages">{rows=><div className="table-wrap"tabIndex={0}role="region"aria-label="Scan findings"><table><thead><tr><th>Finding</th><th>Where</th><th>Rating</th><th>Exploitability</th></tr></thead><tbody>{rows.map((f,i)=><tr key={f.id+'\u0000'+f.package+'\u0000'+f.version+'\u0000'+i}><td><span className="small muted">{kinds[f.kind||'vulnerability']??f.kind}</span><strong className="block break">{f.id.replace(/^(CODE|SECRET):/,'')}</strong>{f.aliases&&f.aliases.length>0&&<span className="block small muted break">{f.aliases.join(', ')}</span>}{f.summary&&<span className="block small break">{f.summary}</span>}</td><td className="break">{f.kind==='code'||f.kind==='secret'?<>{f.package}{f.version&&<span className="block small muted">line {f.version}</span>}</>:<>{f.package} {f.version}<span className="block small muted">{f.ecosystem}</span></>}</td><td>{f.kind==='code'?`${f.severity} severity, ${f.confidence} confidence`:f.kind==='secret'?'Secret':f.cvss>=0?`CVSS ${f.cvss}`:'Unscored'}</td><td>{f.kind==='code'||f.kind==='secret'?<span className="muted">Not applicable</span>:f.reachability?<>{f.reachability}{f.reachability_trace&&<code className="block break">{f.reachability_trace}</code>}</>:<span className="muted">Not analyzed</span>}</td></tr>)}</tbody></table></div>}</LocalPages>:<p className="small muted">{s.status==='complete'?'The scan recorded no findings.':'No findings are recorded for an incomplete scan; it is not a clean result.'}</p>}
    </>}
    <div className="inline">{request}<button onClick={data.refresh}>Refresh security evidence</button></div></section>;
}
