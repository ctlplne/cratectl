// SPDX-License-Identifier: BUSL-1.1
import {useState} from 'react';
import type {Artifact,Repository} from './api';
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

// A repository's vulnerability policy (docs/operator/assessment.md): the
// feed and score threshold, scanner actors, licenses, maturity, secret and
// malicious-package denial, reachability, code analysis and SBOM
// generation. Administrators set or remove it for a hosted repository; the
// server validates it and evaluates current scans again.
type Policy={feed:string;max_cvss:number;deny_unscored:boolean;denied_licenses?:string[];scanner_actors:string[];min_age_seconds?:number;maturity_clock?:string;deny_secrets?:boolean;deny_malicious?:boolean;analyze_reachability?:boolean;deny_reachable_only?:boolean;analyze_code?:boolean;code_languages?:string[];deny_code_severity?:string;generate_sboms?:boolean};
const languages:[string,string][]=[['python','Python, with Bandit'],['javascript','JavaScript, with ESLint'],['jvm','JVM bytecode, with SpotBugs'],['go','Go modules, with gosec']];

export function VulnerabilityPolicyEditor({repository:r,...p}:Common&{repository:Repository}){
  const current=r.settings?.vulnerability_policy as Policy|undefined;
  const [feed,setFeed]=useState(current?.feed??'osv');const [maxCVSS,setMaxCVSS]=useState(String(current?.max_cvss??7));const [unscored,setUnscored]=useState(!!current?.deny_unscored);
  const [licenses,setLicenses]=useState((current?.denied_licenses??[]).join('\n'));const [actors,setActors]=useState((current?.scanner_actors??[]).join('\n'));
  const [minAge,setMinAge]=useState(String(current?.min_age_seconds??0));const [clock,setClock]=useState(current?.maturity_clock||'stored');
  const [secrets,setSecrets]=useState(!!current?.deny_secrets);const [malicious,setMalicious]=useState(!!current?.deny_malicious);const [sboms,setSboms]=useState(!!current?.generate_sboms);
  const [reach,setReach]=useState(!!current?.analyze_reachability);const [reachOnly,setReachOnly]=useState(!!current?.deny_reachable_only);
  const [code,setCode]=useState(!!current?.analyze_code);const [codeLanguages,setCodeLanguages]=useState<string[]>(current?.code_languages?.length?current.code_languages:['python']);const [codeSeverity,setCodeSeverity]=useState(current?.deny_code_severity??'');
  const lines=(t:string)=>t.split('\n').map(l=>l.trim()).filter(Boolean);
  const policy=():Policy=>({feed:feed.trim(),max_cvss:Number(maxCVSS),deny_unscored:unscored,denied_licenses:lines(licenses),scanner_actors:lines(actors),min_age_seconds:Number(minAge),
    maturity_clock:clock==='stored'?'':clock,deny_secrets:secrets,deny_malicious:malicious,analyze_reachability:reach,deny_reachable_only:reach&&reachOnly,
    analyze_code:code,code_languages:code?languages.map(([l])=>l).filter(l=>codeLanguages.includes(l)):[],deny_code_severity:code?codeSeverity:'',generate_sboms:sboms});
  const path=`/api/v1/repositories/${encodeURIComponent(r.name)}/vulnerability-policy`;
  return <section aria-labelledby="vulnerability-policy"><h3 id="vulnerability-policy">Vulnerability policy</h3>
    <p className="small muted">{current?`Enforced: the ${current.feed} feed, scores above CVSS ${current.max_cvss} denied, scanned by ${current.scanner_actors.join(', ')}.`:'No vulnerability policy. Content here is not scanned under a policy; the review policy alone governs unassessed downloads.'}</p>
    <MutationForm client={p.client}label="Save vulnerability policy"onDone={p.done}build={()=>({method:'PUT',path,body:{policy:policy()}})}>
      <div className="form-grid"><div><label htmlFor="policy-feed">Intelligence feed</label><input id="policy-feed"required pattern="[a-z][a-z0-9-]{0,62}"value={feed}onChange={e=>setFeed(e.target.value)}/></div>
        <div><label htmlFor="policy-cvss">Deny scores above CVSS</label><input id="policy-cvss"type="number"min="0.1"max="10"step="0.1"required value={maxCVSS}onChange={e=>setMaxCVSS(e.target.value)}/></div></div>
      <label className="checkbox"><input type="checkbox"checked={unscored}onChange={e=>setUnscored(e.target.checked)}/>Deny vulnerabilities without a score</label>
      <label htmlFor="policy-actors">Scanner actors, one per line</label><textarea id="policy-actors"rows={2}required value={actors}onChange={e=>setActors(e.target.value)}/>
      <label htmlFor="policy-licenses">Denied licenses, one SPDX identifier per line</label><textarea id="policy-licenses"rows={2}value={licenses}onChange={e=>setLicenses(e.target.value)}/>
      <div className="form-grid"><div><label htmlFor="policy-age">Maturity period, seconds</label><input id="policy-age"type="number"min="0"max="31536000"step="1"required value={minAge}onChange={e=>setMinAge(e.target.value)}/></div>
        <div><label htmlFor="policy-clock">Measure maturity from</label><select id="policy-clock"value={clock}onChange={e=>setClock(e.target.value)}><option value="stored">When cratectl stored the bytes</option><option value="published">The upstream's publication time, where earlier</option></select></div></div>
      <label className="checkbox"><input type="checkbox"checked={secrets}onChange={e=>setSecrets(e.target.checked)}/>Deny content holding secrets</label>
      <label className="checkbox"><input type="checkbox"checked={malicious}onChange={e=>setMalicious(e.target.checked)}/>Deny packages named by malicious-package advisories</label>
      <label className="checkbox"><input type="checkbox"checked={sboms}onChange={e=>setSboms(e.target.checked)}/>Generate SBOMs for content without one</label>
      <label className="checkbox"><input type="checkbox"checked={reach}onChange={e=>setReach(e.target.checked)}/>Analyze reachability in Go executables</label>
      <label className="checkbox"><input type="checkbox"disabled={!reach}checked={reach&&reachOnly}onChange={e=>setReachOnly(e.target.checked)}/>Deny only vulnerabilities the analysis finds reachable</label>
      <label className="checkbox"><input type="checkbox"checked={code}onChange={e=>setCode(e.target.checked)}/>Analyze package source and bytecode</label>
      <fieldset disabled={!code}><legend className="small">Code-analysis languages</legend>{languages.map(([l,label])=><label key={l}className="checkbox"><input type="checkbox"checked={codeLanguages.includes(l)}onChange={e=>setCodeLanguages(e.target.checked?[...codeLanguages,l]:codeLanguages.filter(x=>x!==l))}/>{label}</label>)}
        <label htmlFor="policy-code-severity">Deny code-analysis findings of at least</label><select id="policy-code-severity"value={codeSeverity}onChange={e=>setCodeSeverity(e.target.value)}><option value="">No severity: record findings only</option><option value="high">High severity</option><option value="medium">Medium severity</option><option value="low">Low severity</option></select></fieldset>
      <p className="field-help">The scan agent must run with the pinned analyzers the policy names. Saving replaces the whole policy; the server validates it and evaluates current scans again.</p>
    </MutationForm>
    {current&&<MutationForm client={p.client}label="Remove vulnerability policy"onDone={p.done}build={()=>({method:'PUT',path,body:{policy:null}})}><p className="small">Removing the policy stops scanning under it. The review policy still governs unassessed downloads.</p></MutationForm>}</section>;
}
