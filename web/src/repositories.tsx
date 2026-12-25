// SPDX-License-Identifier: BUSL-1.1
import {useEffect,useId,useState} from 'react';
import type {FormEvent} from 'react';
import type {Artifact,Page,Repository} from './api';
import type {Common} from './view-types';
import {Lifecycle} from './lifecycle';
import {Configuration} from './configuration';
import {Repair} from './repair';
import {NuGetCatalog} from './nuget-catalog';
import {GoChecksum} from './go-checksum';
import {Badge,Copy,Details,Empty,ErrorBox,Freshness,Heading,MutationForm,Panel,bytes,useResource,keyValues} from './components';
import {ArtifactScan,VulnerabilityPolicyEditor} from './security';

function hasReferenceLifecycle(format:string|undefined,a:Artifact){
  if(format==='oci')return /\/(manifests|blobs)\/sha256:[a-f0-9]{64}$/.test(a.path);
  if(format==='generic')return true;
  if(format==='maven')return a.path.split('/').at(-1)!=='maven-metadata.xml';
  if(format==='npm')return !a.path.startsWith('npm-catalog/')&&a.media_type!=='application/vnd.cratectl.npm-catalog+json';
  if(format==='nuget')return a.path.startsWith('nuget-packages/')&&a.path.endsWith('.nupkg');
  if(format==='cargo')return a.path.startsWith('crates/')&&a.path.endsWith('.crate');
  if(format==='conda')return a.path.endsWith('.tar.bz2')&&a.media_type==='application/x-bzip2'||a.path.endsWith('.conda')&&a.media_type==='application/zip';
  if(format==='cran'){
    const source=a.path.startsWith('src/contrib/')&&a.path.endsWith('.tar.gz');
    const mac=a.path.startsWith('bin/macosx/')&&a.path.endsWith('.tgz');
    const windows=a.path.startsWith('bin/windows/')&&a.path.endsWith('.zip');
    return (source||mac)&&a.media_type==='application/gzip'||windows&&a.media_type==='application/zip';
  }
  if(format==='swift')return a.path.startsWith('packages/')&&a.path.endsWith('.zip')&&a.media_type==='application/zip';
  if(format==='rubygems')return (/^gems\/[^/]+\.gem$/.test(a.path)||/^sha256\/[a-f0-9]{64}\/[A-Za-z0-9][A-Za-z0-9._-]*\/[^/]+\.gem$/.test(a.path))&&a.media_type==='application/x-tar';
  if(format==='terraform')return a.path.startsWith('modules/')&&a.path.endsWith('.tar.gz')&&a.media_type==='application/gzip'||a.path.startsWith('providers/')&&a.path.split('/').length===5;
  if(format==='luarocks')return /\.rockspec$/.test(a.path)&&a.media_type==='text/x-lua; charset=utf-8'||/\.src\.rock$/.test(a.path)&&a.media_type==='application/zip';
  if(format==='huggingface')return /^hf\/(models|datasets)\/[^/]+\/[^/]+\/(objects\/[a-f0-9]{64}|commits\/[a-f0-9]{40}\.json)$/.test(a.path)&&(a.media_type==='application/octet-stream'&&a.path.endsWith(a.digest)||a.media_type==='application/vnd.cratectl.hf-commit+json');
  if(format==='ansible')return (/^(collections|sha256\/[a-f0-9]{64})\/[a-z][a-z0-9_]*-[a-z][a-z0-9_]*-[0-9][^/]*\.tar\.gz$/.test(a.path)||/^roles\/[a-z][a-z0-9_]*\/[a-z0-9][a-z0-9_-]*\/[0-9][^/]*\.tar\.gz$/.test(a.path))&&a.media_type==='application/gzip';
  if(format==='conan')return /^conan\/([^/]+\/){4}[a-f0-9]{32}\/(export\/(conanfile\.py|conanmanifest\.txt|conan_export\.tgz|conan_sources\.tgz)|package\/[a-f0-9]{40}\/[a-f0-9]{32}\/(conaninfo\.txt|conanmanifest\.txt|conan_package\.tgz))$/.test(a.path)&&(a.media_type==='text/plain; charset=utf-8'||a.media_type==='application/gzip');
  if(format==='git-lfs')return /^objects\/[a-f0-9]{2}\/[a-f0-9]{2}\/[a-f0-9]{64}$/.test(a.path)&&a.path.endsWith(a.digest)&&a.media_type==='application/octet-stream';
  if(format==='pub')return (/^packages\/[a-z_][a-z0-9_]*\/versions\/[^/]+\.tar\.gz$/.test(a.path)||/^sha256\/[a-f0-9]{64}\/[a-z_][a-z0-9_]*-[^/]+\.tar\.gz$/.test(a.path))&&a.media_type==='application/gzip';
  if(format==='helm-http')return (a.path.startsWith('charts/')||/^sha256\/[a-f0-9]{64}\//.test(a.path))&&a.path.endsWith('.tgz')&&a.media_type==='application/gzip';
  if(format==='pypi')return !a.path.startsWith('pypi-catalog/')&&a.media_type!=='application/vnd.cratectl.python-catalog+json';
  return false;
}

function useSearchPage(){
  const [draft,setDraft]=useState(''),[query,setQuery]=useState(''),[cursor,setCursor]=useState('');
  return {draft,setDraft,query,cursor,setCursor,submit:(e:FormEvent)=>{e.preventDefault();setQuery(draft);setCursor('')},clear:()=>{setDraft('');setQuery('');setCursor('')}};
}
function ListSearch({state,label}:{state:ReturnType<typeof useSearchPage>;label:string}){
  const id=useId();return <form role="search"aria-label={label}className="list-search"onSubmit={state.submit}><label htmlFor={id}className="search"><span className="sr-only">{label}</span><input id={id}type="search"maxLength={256}placeholder={label+'…'}value={state.draft}onChange={e=>{e.target.setCustomValidity(new TextEncoder().encode(e.target.value).length>256?'Use no more than 256 UTF-8 bytes.':'');state.setDraft(e.target.value)}}/></label><button type="submit">Search</button>{state.query&&<button type="button"onClick={e=>{e.currentTarget.form?.querySelector('input')?.setCustomValidity('');state.clear()}}>Clear search</button>}</form>;
}
function ListPages({data,state,label,loading}:{data?:Page<unknown>;state:ReturnType<typeof useSearchPage>;label:string;loading:boolean}){
  return <nav className="pagination"aria-label={label}><button disabled={loading||!data?.previous}onClick={()=>state.setCursor(data!.previous!)}>Previous page</button><button disabled={loading||!state.cursor}onClick={()=>state.setCursor('')}>First page</button><span>Live result page</span><button disabled={loading||!data?.next}onClick={()=>state.setCursor(data!.next!)}>Next page</button></nav>;
}
function listURL(path:string,state:ReturnType<typeof useSearchPage>,summary=false){const q=new URLSearchParams({limit:'100',q:state.query,cursor:state.cursor});if(summary)q.set('metadata','omit');return path+'?'+q}
// A signed note holds a dash outside ASCII and ends with one line feed.
function noteBase64(note:string){return btoa(String.fromCharCode(...new TextEncoder().encode(note.replace(/\r\n/g,'\n').trimEnd()+'\n')))}
function RepositoryEditor(p:Common){
  const [name,setName]=useState('');const [format,setFormat]=useState('npm');const [mode,setMode]=useState('hosted');const [review,setReview]=useState(true);const [access,setAccess]=useState('tenant');const [source,setSource]=useState('');const [networks,setNetworks]=useState('0.0.0.0/0, ::/0');const [ref,setRef]=useState('');const [auth,setAuth]=useState('bearer');const [members,setMembers]=useState('');const [snapshotPolicy,setSnapshotPolicy]=useState('immutable');const [sums,setSums]=useState({check:true,url:'',key:'',tree:''});
  const unchecked=format==='go'&&!sums.check,cidrs=networks.split(',').map(v=>v.trim()).filter(Boolean);
  return <MutationForm client={p.client}label="Create repository"onDone={p.done}build={()=>({method:'POST',path:'/api/v1/repositories',body:{name,format,mode,access,require_review:review,settings:mode==='proxy'?{upstream:{url:source,networks:cidrs,...(ref?{credential_ref:ref,authentication:auth}:{})},cache:{fresh_seconds:300,negative_seconds:30,stale_seconds:0,require_checksum:!unchecked},...(format==='go'&&sums.check?{go_checksum_authority:{endpoint:{url:sums.url,networks:cidrs},verifier_key:sums.key.trim(),initial_checkpoint:noteBase64(sums.tree),proof_policy:{mode:'retained'}}}:{})}:mode==='group'?{members:members.split(',').map(v=>v.trim()).filter(Boolean)}:format==='maven'?{maven_snapshot_policy:snapshotPolicy}:{}}})}>
    <p>A repository gives native clients one endpoint and one explicit access and review policy.</p><label htmlFor="repository-name">Repository name</label><input id="repository-name"required pattern="[a-z][a-z0-9-]{0,62}"maxLength={63}value={name}onChange={e=>setName(e.target.value)}autoFocus/><p className="field-help">Lowercase letters, numbers and hyphens; start with a letter.</p><div className="form-grid"><div><label htmlFor="repository-format">Format</label><select id="repository-format"value={format}onChange={e=>{setFormat(e.target.value);if(['jetbrains','ai-editor-extensions','agent-plugins'].includes(e.target.value))setAccess('restricted');if(['nuget','apt'].includes(e.target.value)||e.target.value==='conda'&&mode==='proxy')setMode('hosted');if(e.target.value!=='cargo'&&auth==='cargo-token')setAuth('bearer')}}>{p.identity.formats.map(f=><option key={f}value={f}>{f==='pypi'?'Python / PyPI':f==='oci'?'OCI / containers':f==='helm-http'?'Helm charts (HTTP)':f==='swift'?'Swift packages':f==='rubygems'?'Ruby gems':f==='terraform'?'Terraform modules and providers':f==='git-lfs'?'Git LFS objects':f==='luarocks'?'Lua rocks':f==='conan'?'Conan 2 (C/C++)':f==='ansible'?'Ansible collections':f==='huggingface'?'Hugging Face models and datasets':f==='pub'?'Dart and Flutter (pub)':f==='agent-plugins'?'Agent Plugins (ZIP marketplace)':f==='ml-repository'?'Machine learning models (FrogML)':f==='nvidia'?'NVIDIA NIM models (NGC)':f==='ai-editor-extensions'?'VS Code extensions (VSIX)':f==='jetbrains'?'JetBrains plugins':f==='skills'?'Agent skills (ClawHub)':f}</option>)}</select></div><div><label htmlFor="repository-mode">Mode</label><select id="repository-mode"value={mode}onChange={e=>setMode(e.target.value)}><option value="hosted">Hosted · publish here</option>{format==='pub'&&<><option value="proxy">Proxy · retrieve from a source</option><option value="group">Group · ordered repository sources</option></>}{format==='ansible'&&<><option value="proxy">Proxy · retrieve from a source</option><option value="group">Group · ordered repository sources</option></>}{format==='rubygems'&&<><option value="proxy">Proxy · retrieve from a source</option><option value="group">Group · ordered repository sources</option></>}{format==='conan'&&<><option value="proxy">Proxy · retrieve from a source</option><option value="group">Group · ordered repository sources</option></>}{format==='terraform'&&<><option value="proxy">Proxy · retrieve from a source</option><option value="group">Group · ordered repository sources</option></>}{format==='swift'&&<><option value="proxy">Proxy · retrieve from a source</option><option value="group">Group · ordered repository sources</option></>}{format==='luarocks'&&<><option value="proxy">Proxy · retrieve from a source</option><option value="group">Group · ordered repository sources</option></>}{format==='git-lfs'&&<><option value="proxy">Proxy · retrieve from a source</option><option value="group">Group · ordered repository sources</option></>}{!['nuget','apt','swift','rubygems','terraform','git-lfs','pub','luarocks','conan','ansible','huggingface'].includes(format)&&<>{format!=='conda'&&<option value="proxy">Proxy · retrieve from a source</option>}<option value="group">Group · ordered repository sources</option></>}</select></div></div>
    {mode==='proxy'&&<><label htmlFor="upstream-url">Approved upstream URL</label><input id="upstream-url"type="url"required value={source}onChange={e=>setSource(e.target.value)}/><p className="field-help">Use an HTTPS base URL without embedded credentials. Private networks also require operator authorization.</p><label htmlFor="upstream-networks">Allowed source CIDRs, comma separated</label><input id="upstream-networks"required value={networks}onChange={e=>setNetworks(e.target.value)}/><label htmlFor="credential-ref">Configured credential reference (optional)</label><input id="credential-ref"pattern="[a-z][a-z0-9-]{0,62}"value={ref}onChange={e=>setRef(e.target.value)}/><p className="field-help">A private reference configured by the operator, never the credential value.</p>{ref&&<><label htmlFor="upstream-auth">Configured authentication scheme</label><select id="upstream-auth"value={auth}onChange={e=>setAuth(e.target.value)}><option value="bearer">Bearer</option><option value="basic">Basic</option>{format==='cargo'&&<option value="cargo-token">Cargo registry token</option>}{format==='ansible'&&<option value="token">Galaxy token (Authorization: Token)</option>}</select></>}<p className="message">{format==='cran'?'Use one source root whose PACKAGES records contain SHA256sum and MD5sum. The proxy uses fresh catalog and archive entries for up to 300 seconds.':format==='conan'?'Use a Conan 2 remote with the revisions capability. Each revision is fetched and verified against its manifest, as an upload is, before it is listed; bytes a manifest bound never change.':format==='git-lfs'?'Use the remote LFS endpoint that serves objects/batch; for a Git host this is usually the repository URL followed by .git/info/lfs. Objects are fetched only through transfer actions on this URL or on download sources added through the source settings API, and are kept only when their bytes hash to their SHA-256 object ID. Cached objects never change.':format==='luarocks'?'Use the remote LuaRocks server root that serves its manifest. Its Lua manifest is read without running it. A source rock is cached only when it carries exactly the rockspec cached for its version; LuaRocks servers publish no checksums, so the first verified bytes are kept and never change.':format==='swift'?'Use the remote Swift registry base URL. A release is cached only when its archive matches the checksum in its release metadata and passes the publication rules; signed releases are refused. Cached releases never change.':format==='terraform'?'Use the remote registry host; service discovery must place its module and provider APIs inside this URL. Module archives must be plain .tar.gz URLs there. A provider version is listed only after its SHA256SUMS verifies with a key the remote serves; the repository name is the remote provider namespace. Cached versions never change.':'The proxy refreshes cached entries after 300 seconds and missing entries after 30 seconds. Configure a separate download origin through the source settings API.'}</p></>}
    {mode==='group'&&<><label htmlFor="group-members">Existing source repository names, in order</label><input id="group-members"required value={members}onChange={e=>setMembers(e.target.value)}placeholder="team-releases, approved-proxy"/><p className="field-help">{format==='nvidia'?'Use hosted NVIDIA NIM repositories. The first member that published a model owns every version of it. Readers need access to the group and each member.':format==='ml-repository'?'Use hosted machine learning repositories. The first member that published a model or dataset owns every version of it. Readers need access to the group and each member.':format==='agent-plugins'?'Use hosted plugin repositories. The first member holding a plugin name owns every version, including hidden ones. Grant readers access to the group and each member.':format==='ai-editor-extensions'?'Use hosted VSIX repositories. The first member holding a publisher.name ID owns all versions. Readers need a grant on the group and every member.':format==='jetbrains'?'Use hosted JetBrains repositories. Grant readers access to this group and every member. The first member holding a plugin ID controls all its versions, including retired and denied releases.':format==='git-lfs'?'Use hosted or proxy Git LFS repositories. Readers need access to every member. The first member holding an object ID controls its download. A denial, deletion or unavailable source stops lookup.':format==='cargo'?'Use hosted or proxy Cargo sources. Readers need a grant on the group and each source unless an explicit namespace selects one source.':format==='composer'?'Use hosted Composer repositories. Readers need access to the group and each consulted member.':format==='cran'?'Use hosted CRAN sources. Readers need access to the group and all members.':format==='conda'?'Use hosted Conda channels. Readers need access to the group and every member.':format==='helm-http'?'Use hosted Helm chart repositories. The first member holding a chart name owns it. Readers need access to the group and each consulted member.':format==='pub'?'Use hosted or proxy Pub repositories. The first hosted member holding a package name owns all of its versions; a proxy member answers only for names no hosted member owns. Readers need access to the group and the owning member.':format==='rubygems'?'Use hosted RubyGems repositories. The first member holding a gem name owns all of its releases. Readers need access to the group and the owning member.':format==='conan'?'Use hosted Conan repositories. The first member holding a recipe name owns all of its versions and revisions. Readers need access to the group and the owning member.':format==='swift'?'Use hosted Swift registries. The first member holding a package identity owns all of its releases. Readers need access to the group and the owning member.':format==='terraform'?'Use hosted Terraform repositories. The first member holding a module or provider type owns all of its versions; the group name is its provider namespace. Readers need access to the group and the owning member.':format==='luarocks'?'Use hosted LuaRocks repositories. The first member holding a rock name owns all of its versions. Readers need access to the group and the owning member.':format==='ansible'?'Use hosted or proxy Ansible repositories. The first hosted member holding a collection owns all of its versions; a proxy member answers only for collections no hosted member owns. Readers need access to the group and the owning member.':'Sources must use this format. Download also requires access to the selected source.'}</p></>}
    {format==='maven'&&mode==='hosted'&&<><label htmlFor="maven-snapshot-policy">Nonunique snapshot policy</label><select id="maven-snapshot-policy"value={snapshotPolicy}onChange={e=>setSnapshotPolicy(e.target.value)}><option value="immutable">Keep existing bytes</option><option value="redeploy_nonunique">Allow base-version snapshot replacement</option></select><p>A base-version snapshot filename ends in SNAPSHOT, such as tool-1.0-SNAPSHOT.jar. Replacement changes that coordinate's bytes and requires a new decision when review is enabled. Holds still block replacement. Releases and timestamped snapshots keep their existing bytes.</p></>}
    {format==='go'&&mode==='proxy'&&<><p className="message">Use a Go module proxy, such as https://proxy.golang.org/. The checksum database decides which content belongs to a version. Without one, the first content the source sends is kept.</p><label className="checkbox"><input type="checkbox"checked={sums.check}onChange={e=>setSums({...sums,check:e.target.checked})}/>Check every module against a checksum database</label>{sums.check&&<><label htmlFor="sums-url">Checksum database URL</label><input id="sums-url"type="url"required value={sums.url}onChange={e=>setSums({...sums,url:e.target.value})}placeholder="https://sum.golang.org/"/><label htmlFor="sums-key">Database verifier key</label><input id="sums-key"required value={sums.key}onChange={e=>setSums({...sums,key:e.target.value})}/><p className="field-help">The public key you trust, as in GOSUMDB. Take it from a source other than the database itself.</p><label htmlFor="sums-tree">Signed tree head</label><textarea id="sums-tree"rows={5}required value={sums.tree}onChange={e=>setSums({...sums,tree:e.target.value})}/><p className="field-help">The text that the database returns at /latest. Later trees must extend it.</p></>}</>}
    {format==='agent-plugins'&&<p className="message">Reserve the name api for discovery. Keep private marketplaces restricted. Review each ZIP before making it available. A local approval does not supply JFrog evidence for installation. {mode==='proxy'?'Enter the HTTPS directory containing marketplace.json. Each ZIP needs a SHA-256 pin and a URL under that directory. Use a separate upstream reader.':''}</p>}
    {format==='nvidia'&&<p className="message">These repositories hold the model files a NIM container downloads. Keep its container image in an OCI repository. {mode==='proxy'?'Enter https://api.ngc.nvidia.com/ and an NGC key, and add https://xfiles.ngc.nvidia.com/ as a download source that allows signed queries.':''}</p>}
    {format==='ml-repository'&&<p className="message">Reserve the name api for the upload API. Models are stored and served as files. Nothing here loads or scans a model by running it. {mode==='proxy'?'Enter the remote repository folder, such as https://HOST/artifactory/REPOSITORY/.':''}</p>}
    {format==='ai-editor-extensions'&&<p className="message">Keep the gallery restricted. Grant the authenticated gateway read access and keep writer access separate. The gateway must authorize gallery queries and both asset types. {mode==='proxy'?'Enter the private HTTPS gallery directory above _apis and assets. Each archive needs a SHA-256 pin. Use a separate upstream reader.':''}</p>}
    {format==='jetbrains'&&<p className="message">Use restricted access for a private gallery. The authenticated gateway needs a scoped reader grant. {mode==='proxy'?'Enter the directory containing updatePlugins.xml. Each archive needs a SHA-256 pin and a URL under that directory. Use a separate upstream reader.':'Publish through a separate writer route.'}</p>}
    <label htmlFor="repository-access">Access</label><select id="repository-access"value={access}onChange={e=>setAccess(e.target.value)}><option value="tenant">Tenant users with the appropriate role</option><option value="restricted">Restricted · actor grants required</option></select><label className="checkbox"><input type="checkbox"checked={review}onChange={e=>setReview(e.target.checked)}/>Require review before unassessed bytes can be downloaded</label><p className="message">{review?'A local decision on the exact digest is required before download.':'Unassessed bytes can be downloaded under this policy. They remain labelled unassessed.'}</p>
  </MutationForm>;
}
export function Repositories(p:Common){
  const [created,setCreated]=useState<Repository>();const search=useSearchPage();const data=useResource<Page<Repository>>(p.client,listURL('/api/v1/repositories',search),p.revision);const items=data.data?.items??[];
  const create=()=>p.open('Create repository',<RepositoryEditor {...p}done={(value,replayed)=>{p.done(value,replayed);setCreated(value as Repository)}}/>);
  const blank=!search.query&&!search.cursor&&!data.data?.next;
  return <><Heading eyebrow="Artifact workspace"title="Repositories"description="Publish, retrieve and govern artifacts through their native clients."action={p.identity.role==='admin'?<><button className="primary"onClick={create}>＋ Create repository</button><button onClick={()=>p.open('Repository templates',<Templates {...p}/>)}>Templates</button></>:undefined}/><div className="view-toolbar"><ListSearch state={search}label="Search repositories"/><Freshness at={data.at}loading={data.loading}/><button onClick={data.refresh}>Refresh</button></div>{data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!data.data}/>}{created&&<div className="message success"role="status"><p>Repository ready: <strong>{created.name}</strong>. Your current search and page are preserved.</p><div className="inline"><button onClick={()=>p.open('Client configuration · '+created.name,<ClientConfiguration repository={created}publicURL={p.identity.public_url}/>)}>Configure new repository</button><button onClick={()=>{location.hash='packages?repository='+encodeURIComponent(created.name)}}>Open new repository</button><button onClick={()=>setCreated(undefined)}>Dismiss new repository</button></div></div>}<p className="small muted">Search covers currently visible repositories across all pages. Each page reflects current grants; restart at the first page to include earlier concurrent additions.</p>{data.data&&(!items.length?<Empty title={blank?'Create your first repository':'No repositories on this page'}action={blank&&p.identity.role==='admin'?<button className="primary"onClick={create}>Create repository</button>:undefined}>{blank?'This tenant has no repositories visible to this credential. Administrators can create one; other users can request a repository grant.':'Change the search or return to the first page. Current grants may have changed.'}</Empty>:<Panel title={`${items.length} ${items.length===1?'repository':'repositories'} on this page`}><div className="table-wrap"tabIndex={0}role="region"aria-label="Repository list"><table><thead><tr><th>Repository</th><th>Format / mode</th><th>Download policy</th><th>Access</th><th><span className="sr-only">Actions</span></th></tr></thead><tbody>{items.map(r=><tr key={r.name}><td><a className="strong"href={'#packages?repository='+encodeURIComponent(r.name)}>{r.name}</a></td><td><span className="format">{r.format}</span><span className="muted small"> {r.mode}</span></td><td><Badge value={r.require_review?'review required':'unassessed permitted'}/></td><td>{r.access==='tenant'?'Tenant roles':'Actor grants'}</td><td><button onClick={()=>p.open('Client configuration · '+r.name,<ClientConfiguration repository={r}publicURL={p.identity.public_url}/>)}>Client setup</button>{p.identity.role==='admin'&&<button onClick={()=>p.open('Repository settings · '+r.name,<RepositorySettings repository={r}{...p}/>)}>Settings</button>}{p.identity.role==='admin'&&<button onClick={()=>p.open('Repository lifecycle · '+r.name,<Lifecycle repository={r.name}{...p}/>)}>Lifecycle</button>}{r.format==='go'&&r.mode==='proxy'&&<button onClick={()=>p.open('Go checksum inspection · '+r.name,<GoChecksum repository={r}{...p}/>)}>Checksum inspection</button>}{p.identity.role==='admin'&&r.format==='nuget'&&r.mode==='hosted'&&<button onClick={()=>p.open('Rebuild NuGet discovery · '+r.name,<NuGetCatalog repository={r.name}{...p}/>)}>Rebuild discovery</button>}{p.identity.role==='admin'&&r.mode!=='hosted'&&<button onClick={()=>p.open('Source configuration · '+r.name,<Configuration repository={r.name}{...p}/>)}>Sources</button>}{p.identity.role==='admin'&&r.mode==='hosted'&&r.format==='maven'&&<button onClick={()=>p.open('Snapshot policy · '+r.name,<Configuration repository={r.name}{...p}/>)}>Snapshot policy</button>}</td></tr>)}</tbody></table></div></Panel>)}<ListPages data={data.data}state={search}label="Repository pages"loading={data.loading}/></>;
}
function RepositorySettings({repository:r,...p}:Common&{repository:Repository}){
  const [review,setReview]=useState(r.require_review);
  const quota=(r.settings as {quota?:{max_bytes?:number;max_artifacts?:number}}).quota;const [maxBytes,setMaxBytes]=useState(String(quota?.max_bytes??0));const [maxArtifacts,setMaxArtifacts]=useState(String(quota?.max_artifacts??0));
  return <><h3>Review policy</h3><MutationForm client={p.client}label="Save review policy"onDone={p.done}build={()=>({method:'PUT',path:`/api/v1/repositories/${r.name}/policy`,body:{require_review:review}})}><p><strong>{r.name}</strong> · {r.format} · {r.mode}</p><label className="checkbox"><input type="checkbox"checked={review}onChange={e=>setReview(e.target.checked)}/>Require review before unassessed download</label><p className="message">{review?'Unassessed downloads will be denied until an exact-digest approval.':'Unassessed bytes will be downloadable. This does not constitute a security assessment.'}</p></MutationForm><RepositoryAccess repository={r}{...p}/>{r.mode!=='group'&&<><h3>Quota</h3><MutationForm client={p.client}label="Save quota"onDone={p.done}build={()=>({method:'PUT',path:`/api/v1/repositories/${r.name}/quota`,body:{max_bytes:Number(maxBytes),max_artifacts:Number(maxArtifacts)}})}><label htmlFor="quota-bytes">Maximum bytes</label><input id="quota-bytes"type="number"min="0"step="1"required value={maxBytes}onChange={e=>setMaxBytes(e.target.value)}/><label htmlFor="quota-artifacts">Maximum artifacts</label><input id="quota-artifacts"type="number"min="0"step="1"required value={maxArtifacts}onChange={e=>setMaxArtifacts(e.target.value)}/><p className="field-help">{r.mode==='proxy'?'Cache fills past the quota answer 507 and cache nothing; cached content is still served.':'Writes past the quota answer 507 and store nothing.'} Zero removes a limit, and lowering a quota removes nothing.</p></MutationForm></>}{p.identity.role==='admin'&&r.mode==='hosted'&&<VulnerabilityPolicyEditor repository={r}{...p}/>}{p.identity.role==='admin'&&<RepositoryAdministration repository={r}{...p}/>}<Details title="Current repository configuration"value={r}/>{r.access==='restricted'&&<PathSelectors repository={r.name}{...p}/>}</>;
}
// RepositoryAccess lists who has a grant on a repository and changes one grant,
// of an actor or of a team that the identity provider keeps.
type Grant={actor?:string;team?:string;read:boolean;write:boolean};
function RepositoryAccess({repository:r,...p}:Common&{repository:Repository}){
  const [team,setTeam]=useState(false);const [name,setName]=useState('');const [read,setRead]=useState(true);const [write,setWrite]=useState(false);
  const grants=useResource<{items:Grant[];next?:string}>(p.client,`/api/v1/repositories/${encodeURIComponent(r.name)}/grants?limit=1000`,p.revision);const items=grants.data?.items??[];
  return <><h3>Access</h3><p className="field-help">{r.access==='tenant'?'Everybody in this tenant can read this repository. Grants count once it is restricted.':'Administrators have access, and those who are listed here.'}</p>
    {grants.error&&<ErrorBox error={grants.error}retry={grants.refresh}stale={!!grants.data}/>}
    {grants.data&&(items.length?<div className="table-wrap"role="region"aria-label="Current grants"tabIndex={0}><table><thead><tr><th scope="col">Who</th><th scope="col">Access</th></tr></thead><tbody>{items.map(g=><tr key={g.team?'team '+g.team:g.actor}><td>{g.team?<>Team <strong>{g.team}</strong></>:<strong>{g.actor}</strong>}</td><td>{g.write?'Read and write':'Read'}</td></tr>)}</tbody></table></div>:<p>Nobody has a grant.</p>)}
    {grants.data?.next&&<p className="field-help">The list shows the first 1,000. Read the rest from the API.</p>}
    <MutationForm client={p.client}label={team?'Save team grant':'Save actor grant'}onDone={p.done}build={()=>({method:'PUT',path:`/api/v1/repositories/${r.name}/grants`,body:{...(team?{team:name}:{actor:name}),read,write}})}><label htmlFor="grant-kind">Give access to</label><select id="grant-kind"value={team?'team':'actor'}onChange={e=>{setTeam(e.target.value==='team');setName('')}}><option value="actor">One actor</option><option value="team">A team of the identity provider</option></select><label htmlFor="grant-name">{team?'Team name':'Actor name'}</label><input id="grant-name"required maxLength={team?1024:63}pattern={team?undefined:'[a-z][a-z0-9-]{0,62}'}value={name}onChange={e=>setName(e.target.value)}/><label className="checkbox"><input type="checkbox"checked={read}onChange={e=>{setRead(e.target.checked);if(!e.target.checked)setWrite(false)}}/>Read</label><label className="checkbox"><input type="checkbox"checked={write}onChange={e=>{setWrite(e.target.checked);if(e.target.checked)setRead(true)}}/>Write</label><p className="field-help">A credential’s role still limits its actions. {team?'A team is a group that SCIM provisions; its active members have the access.':''} Clear both rights to take the grant away.</p></MutationForm></>;
}
type SelectorList={selectors?:{selector:string;write:boolean}[]};
// PathSelectors shows and replaces one actor's path selectors on a restricted
// repository: access to chosen paths without a repository grant, for direct
// path requests only.
function PathSelectors({repository,...p}:Common&{repository:string}){
  const [actor,setActor]=useState('');const [shown,setShown]=useState('');const [read,setRead]=useState('');const [write,setWrite]=useState('');
  const lines=(text:string)=>text.split('\n').map(l=>l.trim()).filter(Boolean);
  return <><h3>Path selectors</h3><MutationForm client={p.client}label="Save path selectors"onDone={p.done}build={()=>({method:'PUT',path:`/api/v1/repositories/${repository}/selectors`,body:{actor,selectors:[...lines(read).map(selector=>({selector,write:false})),...lines(write).map(selector=>({selector,write:true}))]}})}><p className="field-help">Selectors give one actor chosen paths of this restricted repository without a repository grant. A selector ending in / covers every path below it; any other selects one exact path. Selected access works only for direct path requests, never for listings, search or indexes.</p><label htmlFor="selector-actor">Selector actor</label><input id="selector-actor"required pattern="[a-z][a-z0-9-]{0,62}"value={actor}onChange={e=>setActor(e.target.value)}/><button type="button"onClick={()=>setShown(actor.trim())}disabled={!actor.trim()}>Show current selectors</button>{shown&&<CurrentSelectors key={shown}repository={repository}actor={shown}{...p}/>}<label htmlFor="selector-read">Read-only selectors, one per line</label><textarea id="selector-read"rows={3}value={read}onChange={e=>setRead(e.target.value)}/><label htmlFor="selector-write">Writable selectors, one per line</label><textarea id="selector-write"rows={2}value={write}onChange={e=>setWrite(e.target.value)}/><p className="field-help">Saving replaces the actor's selectors; save both lists empty to revoke them. A credential's role still limits writes.</p></MutationForm></>;
}
function CurrentSelectors({repository,actor,...p}:Common&{repository:string;actor:string}){
  const data=useResource<SelectorList>(p.client,`/api/v1/repositories/${repository}/selectors?`+new URLSearchParams({actor}).toString(),p.revision);const items=data.data?.selectors??[];
  return <>{data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!data.data}/>}{data.data&&(items.length?<ul aria-label={'Selectors for '+actor}>{items.map(s=><li key={s.selector}className="break">{s.selector} · {s.write?'read and write':'read'}</li>)}</ul>:<p className="small muted">{actor} has no path selectors here.</p>)}</>;
}
type Template={name:string;definition:{format:string;mode:string;access:string;require_review:boolean};labels?:Record<string,string>;revision:number};
// Templates lists the tenant's repository templates, defines hosted ones and
// creates repositories from them; later template changes never alter
// repositories already created.
function Templates(p:Common){
  const data=useResource<{items?:Template[]}>(p.client,'/api/v1/templates',p.revision);const items=data.data?.items??[];
  return <>{data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!data.data}/>}<h3>Define a template</h3><TemplateEditor {...p}/>{data.data&&(items.length?items.map(t=><TemplateEntry key={t.name}template={t}{...p}/>):<p className="small muted">No templates yet.</p>)}</>;
}
function TemplateEditor(p:Common){
  const [name,setName]=useState('');const [format,setFormat]=useState(p.identity.formats[0]??'generic');const [access,setAccess]=useState('tenant');const [review,setReview]=useState(true);const [labels,setLabels]=useState('');
  return <MutationForm client={p.client}label="Save template"onDone={p.done}build={()=>({method:'PUT',path:`/api/v1/templates/${encodeURIComponent(name)}`,body:{definition:{format,mode:'hosted',access,require_review:review},labels:keyValues(labels)}})}><label htmlFor="template-name">Template name</label><input id="template-name"required pattern="[a-z][a-z0-9-]{0,62}"maxLength={63}value={name}onChange={e=>setName(e.target.value)}/><div className="form-grid"><div><label htmlFor="template-format">Template format</label><select id="template-format"value={format}onChange={e=>setFormat(e.target.value)}>{p.identity.formats.map(f=><option key={f}value={f}>{f}</option>)}</select></div><div><label htmlFor="template-access">Template access</label><select id="template-access"value={access}onChange={e=>setAccess(e.target.value)}><option value="tenant">Tenant roles</option><option value="restricted">Actor grants</option></select></div></div><label className="checkbox"><input type="checkbox"checked={review}onChange={e=>setReview(e.target.checked)}/>Require review before unassessed download</label><label htmlFor="template-labels">Template labels, one KEY=VALUE per line</label><textarea id="template-labels"rows={3}value={labels}onChange={e=>setLabels(e.target.value)}/><p className="field-help">This form defines hosted repositories; define proxy and group templates through the API. Saving an existing name replaces it for repositories created afterwards.</p></MutationForm>;
}
function TemplateEntry({template:t,...p}:Common&{template:Template}){
  const [name,setName]=useState('');
  return <section aria-label={'Template '+t.name}><h3>{t.name}</h3><p className="small">{t.definition.format} · {t.definition.mode} · {t.definition.access==='tenant'?'Tenant roles':'Actor grants'} · {t.definition.require_review?'review required':'unassessed permitted'} · revision {t.revision}</p><MutationForm client={p.client}label={'Create repository from '+t.name}onDone={p.done}build={()=>({method:'POST',path:'/api/v1/repositories',body:{name,template:t.name}})}><label htmlFor={'template-repository-'+t.name}>{'New repository name from '+t.name}</label><input id={'template-repository-'+t.name}required pattern="[a-z][a-z0-9-]{0,62}"maxLength={63}value={name}onChange={e=>setName(e.target.value)}/></MutationForm><MutationForm client={p.client}label={'Delete template '+t.name}onDone={p.done}build={()=>({method:'DELETE',path:`/api/v1/templates/${encodeURIComponent(t.name)}`,body:null})}><p className="field-help">Repositories created from this template are unchanged.</p></MutationForm></section>;
}
// RepositoryAdministration edits a repository's labels, owners and archive
// state from their current values, which it reads first.
function RepositoryAdministration({repository:r,...p}:Common&{repository:Repository}){
  const base=`/api/v1/repositories/${encodeURIComponent(r.name)}`;
  const labels=useResource<{labels?:Record<string,string>}>(p.client,base+'/labels',p.revision);const owners=useResource<{owners?:string[]}>(p.client,base+'/owners',p.revision);const state=useResource<{state:string;revision:number}>(p.client,base+'/state',p.revision);
  return <>{labels.error&&<ErrorBox error={labels.error}retry={labels.refresh}stale={!!labels.data}/>}{labels.data&&<RepositoryLabels repository={r}current={labels.data.labels??{}}{...p}/>}{owners.error&&<ErrorBox error={owners.error}retry={owners.refresh}stale={!!owners.data}/>}{owners.data&&<RepositoryOwners repository={r}current={owners.data.owners??[]}{...p}/>}{state.error&&<ErrorBox error={state.error}retry={state.refresh}stale={!!state.data}/>}{state.data&&<RepositoryState repository={r}current={state.data}{...p}/>}</>;
}
function RepositoryLabels({repository:r,current,...p}:Common&{repository:Repository;current:Record<string,string>}){
  const [text,setText]=useState(Object.entries(current).map(([k,v])=>k+'='+v).join('\n'));
  return <><h3>Labels</h3><MutationForm client={p.client}label="Save labels"onDone={p.done}build={()=>({method:'PUT',path:`/api/v1/repositories/${encodeURIComponent(r.name)}/labels`,body:{labels:keyValues(text)}})}><label htmlFor="repository-labels">Labels, one KEY=VALUE per line</label><textarea id="repository-labels"rows={4}value={text}onChange={e=>setText(e.target.value)}/><p className="field-help">Labels organize and select repositories; they grant nothing. Keys use lowercase letters, digits, dots, dashes and underscores; an empty list removes every label.</p></MutationForm></>;
}
function RepositoryOwners({repository:r,current,...p}:Common&{repository:Repository;current:string[]}){
  const [text,setText]=useState(current.join(', '));
  return <><h3>Owners</h3><MutationForm client={p.client}label="Save owners"onDone={p.done}build={()=>({method:'PUT',path:`/api/v1/repositories/${encodeURIComponent(r.name)}/owners`,body:{owners:text.split(',').map(v=>v.trim()).filter(Boolean)}})}><label htmlFor="repository-owners">Owners, comma separated</label><input id="repository-owners"value={text}onChange={e=>setText(e.target.value)}/><p className="field-help">Owners manage this repository’s grants, review policy and labels, and get no content access from ownership. Leave empty to remove every owner.</p></MutationForm></>;
}
function RepositoryState({repository:r,current,...p}:Common&{repository:Repository;current:{state:string;revision:number}}){
  const [reason,setReason]=useState('');const archived=current.state==='archived';
  if(r.mode!=='hosted'||(current.state!=='active'&&!archived))return <><h3>Repository state</h3><p>State: <strong>{current.state}</strong> · revision {current.revision}</p></>;
  return <><h3>Repository state</h3><MutationForm client={p.client}label={archived?'Unarchive repository':'Archive repository'}onDone={p.done}build={()=>({method:'PUT',path:`/api/v1/repositories/${encodeURIComponent(r.name)}/state`,body:{action:archived?'unarchive':'archive',expected_revision:current.revision,reason,dry_run:false}})}><p>State: <strong>{current.state}</strong> · revision {current.revision}</p><label htmlFor="repository-state-reason">Archive or unarchive reason</label><input id="repository-state-reason"required maxLength={1024}value={reason}onChange={e=>setReason(e.target.value)}/><p className="field-help">{archived?'Unarchiving accepts uploads, deletions and property changes again.':'An archived repository keeps serving reads and refuses uploads, deletions and property changes until it is unarchived.'}</p></MutationForm></>;
}
export function ClientConfiguration({repository:r,publicURL}:{repository:Repository;publicURL:string}){
  const base=publicURL.replace(/\/$/,'');let endpoint=base+'/'+({npm:'npm',pypi:'pypi',oci:'v2',nuget:'nuget',go:'go',cargo:'cargo',apt:'apt',composer:'composer',conda:'conda',cran:'cran','helm-http':'helm',swift:'swift',rubygems:'rubygems',terraform:'terraform','git-lfs':'lfs',pub:'pub',luarocks:'luarocks',conan:'conan',ansible:'ansible',huggingface:'huggingface',bazel:'bazel',puppet:'puppet',chef:'chef',cocoapods:'cocoapods',rpm:'rpm',apk:'apk',opkg:'opkg',hex:'hex',p2:'p2',bower:'bower',jetbrains:'jetbrains','ai-editor-extensions':'vscode','agent-plugins':'artifactory','ml-repository':'artifactory','nvidia':'nvidia',skills:'skills',vcs:'vcs',vagrant:'vagrant',nix:'nix',generic:'r',maven:'r'}[r.format]??'r')+'/'+r.name+'/';if(r.format==='nuget')endpoint+='index.json';if(r.format==='cargo')endpoint='sparse+'+endpoint+'index/';
  const authority=new URL(base).host;let snippet='';
  if(r.format==='npm')snippet=`registry=${endpoint}\n//${authority}/npm/${r.name}/:_authToken=\${CRATECTL_TOKEN}\nstrict-ssl=true\ncafile=/private/path/ca.crt\n`;
  else if(r.format==='pypi')snippet=`# pip: use a private NETRC file for authentication\nexport NETRC=/private/path/tenant.netrc\nexport PIP_CERT=/private/path/ca.crt\nexport PIP_INDEX_URL=${endpoint}simple/\npip install PACKAGE\n\n# twine: supply TWINE_USERNAME=token and TWINE_PASSWORD privately\nexport TWINE_REPOSITORY_URL=${endpoint}\nexport REQUESTS_CA_BUNDLE=/private/path/ca.crt\ntwine upload dist/*`;
  else if(r.format==='oci')snippet=`oras login ${authority} --ca-file /private/path/ca.crt --registry-config /private/path/registry.json --username token --password-stdin < /private/path/tenant.token\noras pull ${authority}/${r.name}/IMAGE:TAG --ca-file /private/path/ca.crt --registry-config /private/path/registry.json`;
  else if(r.format==='go')snippet=`# Use a private NETRC with machine ${new URL(base).host}, login token and your reader token.
export NETRC=/private/path/tenant.netrc
export SSL_CERT_FILE=/private/path/ca.crt
export GOAUTH=netrc
export GOPROXY=${endpoint}
# Keep private module paths away from public checksum and VCS services.
export GOPRIVATE=YOUR_PRIVATE_MODULE_PREFIX
export GONOPROXY=none
export GONOSUMDB=YOUR_PRIVATE_MODULE_PREFIX
export GOVCS='*:off'
go mod download MODULE@VERSION

# Publish a complete ZIP using your private writer configuration and a stable time.
cratectl --config /private/path/writer.json --method PUT --path '/go/${r.name}/ESCAPED_MODULE/@v/VERSION.zip' --upload-file MODULE.zip --go-module-time COMMIT_TIME_RFC3339
# Proxy retrieval and legacy ZIPs without go.mod remain unsupported. Publish to a hosted source; groups are read-only.`;
  else if(r.format==='cargo')snippet=`# Cargo config.toml
[registries.cratectl]
index = "${endpoint}"
credential-provider = "cargo:token"

[http]
cainfo = "/private/path/ca.crt"

# Supply CARGO_REGISTRIES_CRATECTL_TOKEN from your secret provider.
# Depend on crates here with registry = "cratectl", then use cargo fetch.
${r.mode==='hosted'?'cargo publish --registry cratectl':'cargo fetch'}`;
  else if(r.format==='apt'){
    const layout=r.settings?.debian_distribution as {suite:string;component:string}|undefined;
    snippet=`# Save as a private, operator-managed APT source
Types: deb
URIs: ${endpoint}
Suites: ${layout?.suite??'./'}
${layout?'Components: '+layout.component+'\n':''}Signed-By: /private/path/signer.gpg

# Trust the registry CA and configure a scoped APT auth.conf entry.
machine ${endpoint}
login token
password READER_TOKEN`;
  }
  else if(r.format==='composer')snippet=`# Add this repository entry to composer.json
{"type":"composer","url":"${endpoint}"}

# Add scoped HTTP Basic credentials in private auth.json
{"http-basic":{"${authority}":{"username":"token","password":"READER_TOKEN"}}}

# Trust the registry CA and install the locked library dependencies
composer install --no-scripts --no-plugins`;
  else if(r.format==='conda'){
    const channel=r.mode==='group'
      ?`# Resolve the current group snapshot before configuring micromamba
CHANNEL=$(cratectl --config /private/path/reader.json --path /conda/${r.name}/snapshot.json | jq -er '.channel')`
      :`CHANNEL="${endpoint}"`;
    snippet=`${channel}

# Scope the reader credential to the resolved channel
micromamba auth login "$CHANNEL" --username token --password-stdin < /private/path/reader.token

# Resolve and fetch the native platform and noarch packages
micromamba create --download-only --name cratectl --override-channels --channel "$CHANNEL" --ssl-verify /private/path/ca.crt PACKAGE`;
  }
  else if(r.format==='cran')snippet=`# Run in R with the registry CA and a private reader token file
Sys.setenv(CURL_CA_BUNDLE = "/private/path/ca.crt")
repo <- "${endpoint}"
headers <- c(Authorization = paste("Bearer", readLines("/private/path/reader.token", n = 1)))
index <- available.packages(repos = repo, type = "source", method = "libcurl", headers = headers)
download.packages("PACKAGE", destdir = ".", available = index, repos = repo,
                  type = "source", method = "libcurl", headers = headers)`;
  else if(r.format==='nuget')snippet=`<!-- Save as a private NuGet.Config. Set CRATECTL_READER_TOKEN
     from your secret provider and trust the operator CA. -->
<configuration>
  <packageSources><clear/><add key="cratectl" value="${endpoint}"/></packageSources>
  <packageSourceCredentials><cratectl>
    <add key="Username" value="token"/>
    <add key="ClearTextPassword" value="%CRATECTL_READER_TOKEN%"/>
  </cratectl></packageSourceCredentials>
</configuration>

dotnet restore --configfile /private/path/NuGet.Config
# Hosted push reads the service index with the source's credentials (a writer token
# in CRATECTL_READER_TOKEN serves), then publishes with the writer API key.
dotnet nuget push PACKAGE.nupkg --source cratectl --configfile /private/path/NuGet.Config --api-key="$CRATECTL_WRITER_TOKEN" --skip-duplicate
# nuget.exe takes the same file with -ConfigFile. Chocolatey keeps a source of its own:
# choco source add --name=cratectl --source=${endpoint} --user=token --password=READER_TOKEN`;
  else if(r.format==='swift')snippet=`# Use this registry for packages resolved by identifier (scope.name)
# Trust the operator CA in the system trust store first
swift package-registry set '${endpoint}'
# SwiftPM posts a login URL that has a path as given: name the registry's login endpoint
swift package-registry login '${endpoint}login' --token-file /private/path/reader.token --no-confirm
# Package.swift: .package(id: "SCOPE.NAME", from: "VERSION")
swift package resolve
`+(r.mode==='proxy'?`
# A proxy is read-only: releases are cached only after their archive matches the remote checksum`:r.mode==='group'?`
# A group is read-only: each package identity comes from the member that owns it; publish to a hosted member`:`
# Publish with a writer token (unsigned releases; signed publication is refused)
swift package-registry publish SCOPE.NAME VERSION --url '${endpoint}'`);
  else if(r.format==='rubygems')snippet=`# Gemfile (Bundler): credentials come from bundle config, not the Gemfile
source '${endpoint}'
bundle config set --global '${endpoint}' "reader:$(cat /private/path/reader.token)"

# gem: keep the credential in the source URL only on a trusted machine
gem install NAME --clear-sources --source 'https://reader:TOKEN@${endpoint.replace(/^https?:\/\//,'')}'

`+(r.mode==='proxy'?`
# A proxy is read-only: archives are pinned to the upstream SHA-256`:r.mode==='group'?`
# A group is read-only: each gem name comes from the member that owns it; push to a hosted member`:`
# Publish with a writer token stored in ~/.gem/credentials under this endpoint
gem push NAME-VERSION.gem --host '${endpoint.replace(/\/$/,'')}'`);
  else if(r.format==='git-lfs')snippet=r.mode==='group'?`# A group is read-only. Keep your existing Git remote.
git config lfs.url '${endpoint.replace(/\/$/,'')}'
git lfs pull
# Objects come from the first matching member unless an exact object ID has a designated owner.`:r.mode==='proxy'?`# Fetch LFS objects through this proxy; Git itself stays on its own remote
git config lfs.url '${endpoint.replace(/\/$/,'')}'

# Git LFS asks Git's credential helper for this URL: any username, a reader token as the password
git lfs pull

# A proxy is read-only: objects are kept only when they hash to their object ID; push to the remote or a hosted repository`:`# Commit .lfsconfig so every clone sends LFS objects here; Git itself stays on its own remote
git config -f .lfsconfig lfs.url '${endpoint.replace(/\/$/,'')}'
git add .lfsconfig

# Git LFS asks Git's credential helper for this URL: any username, a reader or writer token as the password
git lfs track '*.bin'
git push origin main`;
  else if(r.format==='pub')snippet=`# dart and flutter read the token from an environment variable at each request
dart pub token add '${endpoint.replace(/\/$/,'')}' --env-var CRATECTL_PUB_TOKEN

# Resolve every hosted dependency here
export PUB_HOSTED_URL='${endpoint.replace(/\/$/,'')}'
dart pub get
`+(r.mode==='proxy'?`
# A proxy is read-only: archives are pinned to the upstream SHA-256`:`
# Publish with a writer token: set publish_to in pubspec.yaml to the same URL
dart pub publish`);
  else if(r.format==='luarocks')snippet=`# luarocks checks no server certificate until told to; the downloader it runs
# (curl or wget) must also trust the operator's CA, curl through CURL_CA_BUNDLE.
# Add the setting to your user configuration: luarocks config cannot set it in
# LuaRocks 3.8 (Ubuntu 24.04's)
CONFIG=$(luarocks config config_files.user.file)
mkdir -p "$(dirname "$CONFIG")" && echo 'check_certificates = true' >> "$CONFIG"

# Install and search: a reader token in the server URL on a trusted machine only
luarocks install NAME --only-server='https://reader:TOKEN@${endpoint.replace(/^https?:\/\//,'').replace(/\/$/,'')}'
`+(r.mode==='proxy'?`
# A proxy is read-only: a source rock is cached only when it carries its cached rockspec, and cached rocks never change`:r.mode==='group'?`
# A group is read-only: each rock name comes from the member that owns it; upload to a hosted member`:`
# Publish with a writer token. luarocks upload checks no certificate even so (LuaSec
# skips the check; LuaSocket without LuaSec sends plain HTTP), so send the rockspec,
# then its packed source rock under the version ID cratectl returns, with curl
luarocks pack NAME-VERSION.rockspec
API="${endpoint}api/1/$(cat /private/path/writer.token)"
ID=$(printf 'url = "%s/upload"\\n' "$API" | curl --fail --silent --show-error --config - --form rockspec_file=@NAME-VERSION.rockspec | jq -er .version.id)
printf 'url = "%s/upload_rock/%s"\\n' "$API" "$ID" | curl --fail --silent --show-error --config - --form rock_file=@NAME-VERSION.src.rock`);
  else if(r.format==='huggingface')snippet=`# huggingface_hub: keep the token private; HTTP LFS uploads need Xet disabled
export HF_ENDPOINT='${endpoint.replace(/\/$/,'')}'
export HF_TOKEN="$CRATECTL_TOKEN" HF_HUB_DISABLE_XET=1

# Download with a reader token; upload with a writer token
hf download NAMESPACE/NAME --local-dir ./model
hf upload NAMESPACE/NAME ./model --repo-type model`;
  else if(r.format==='ansible')snippet=`# ansible.cfg: keep the token in a private file
[galaxy]
server_list = ${r.name}

[galaxy_server.${r.name}]
url = ${endpoint}
token = TOKEN

# Install with a reader token
ansible-galaxy collection install NAMESPACE.NAME
`+(r.mode==='proxy'?`
# A proxy is read-only: artifacts are pinned to the upstream SHA-256`:r.mode==='group'?`
# A group is read-only: publish to a hosted member`:`
# Publish with a writer token
ansible-galaxy collection publish NAMESPACE-NAME-VERSION.tar.gz

# Roles: install with a reader token
ansible-galaxy role install NAMESPACE.NAME
# Publish a role version: a gzip tar holding meta/main.yml at its root or under one top-level directory
curl --fail --header @/private/path/writer.header --upload-file NAME-VERSION.tar.gz \\
  '${endpoint}roles/NAMESPACE/NAME/VERSION.tar.gz'`);
  else if(r.format==='conan')snippet=`# Conan 2 asks for credentials when the server requires them; give it a token
conan remote add ${r.name} '${endpoint.replace(/\/$/,'')}'
export CONAN_LOGIN_USERNAME_${r.name.toUpperCase().replace(/-/g,'_')}=reader CONAN_PASSWORD_${r.name.toUpperCase().replace(/-/g,'_')}="$CRATECTL_TOKEN"
conan install --requires=NAME/VERSION -r ${r.name}
`+(r.mode==='group'?`
# A group is read-only: each recipe name comes from the member that owns it; upload to a hosted member`:r.mode==='proxy'?`
# A proxy is read-only: revisions come from its remote once they verify; upload to a hosted repository`:`
# Publish recipe and binaries with a writer token
conan upload 'NAME/VERSION' -r ${r.name} --confirm`);
  else if(r.format==='terraform')snippet=`# Module source: HOST/${r.name}__NAMESPACE/NAME/SYSTEM (service discovery at /.well-known/terraform.json)
# ~/.terraformrc or the file named by TF_CLI_CONFIG_FILE; keep the token in a private file
credentials "${base.replace(/^https?:\/\//,'')}" {
  token = "READER_TOKEN"
}
# module "example" {
#   source  = "${base.replace(/^https?:\/\//,'')}/${r.name}__NAMESPACE/NAME/SYSTEM"
#   version = "~> 1.0"
# }
tofu init
`+(r.mode==='group'?`
# Provider source: HOST/${r.name}/TYPE (the group name is the provider namespace)
# A group is read-only: each module and provider type comes from the member that owns it; publish to a hosted member`:r.mode==='proxy'?`
# Provider source: HOST/${r.name}/TYPE (the remote's ${r.name}/TYPE providers)
# A proxy is read-only: versions come from its remote once they verify; publish to a hosted repository`:`
# Publish a version (a .tar.gz with .tf files at its root) with a writer token
curl --fail -X PUT -H "Authorization: Bearer $(cat /private/path/writer.token)" \\
  --data-binary @module.tar.gz '${endpoint}v1/modules/NAMESPACE/NAME/SYSTEM/VERSION'

# Provider source: HOST/${r.name}/TYPE (the repository name is the provider namespace)
# Publish a signed release: an uncompressed tar of the platform zips, SHA256SUMS,
# SHA256SUMS.sig, the _manifest.json and the publisher key as signing-key.asc
curl --fail -X PUT -H "Authorization: Bearer $(cat /private/path/writer.token)" \\
  --data-binary @release.tar '${endpoint}v1/providers/${r.name}/TYPE/VERSION'`);
  else if(r.format==='bazel')snippet=`# Bazel reads credentials from a helper; keep the reader token in a private file
# /private/path/credential-helper (chmod 700):
#   #!/bin/sh
#   cat >/dev/null
#   printf '{"headers":{"Authorization":["Bearer %s"]}}' "$(cat /private/path/reader.token)"
bazel build //... --registry=${endpoint} --registry=https://bcr.bazel.build/ \\
  --credential_helper=${authority.split(':')[0]}=/private/path/credential-helper
`+(r.mode==='hosted'?`
# Publish a module version: a gzip tar with one top-level directory whose MODULE.bazel declares it
curl --fail --header @/private/path/writer.header --upload-file NAME-VERSION.tar.gz \\
  '${endpoint}archives/NAME/VERSION/NAME-VERSION.tar.gz'`:`
# This ${r.mode} is read-only. Publish through a hosted registry.`);
  else if(r.format==='puppet')snippet=`# Install with a reader token from a private file
puppet module install OWNER-NAME --module_repository ${endpoint.replace(/\/$/,'')} \\
  --forge_authorization "Bearer $(cat /private/path/reader.token)"
`+(r.mode==='hosted'?`
# Publish a release: a gzip tar with one top-level directory holding metadata.json
curl --fail --header @/private/path/writer.header --upload-file OWNER-NAME-VERSION.tar.gz \\
  '${endpoint}v3/files/OWNER-NAME-VERSION.tar.gz'`:`
# This ${r.mode} is read-only. Publish through a hosted repository.`);
  else if(r.format==='chef')snippet=`# Berksfile: take the reader token from the environment, never the file.
# Berkshelf prints source URLs, including this token; keep its logs private.
source "${endpoint.replace(/\/$/,'').replace('://','://token:#{ENV.fetch(\'CRATECTL_TOKEN\')}@')}"
cookbook "NAME", "VERSION"
# knife takes the same address as knife[:supermarket_site] in its config.rb. Then:
# knife supermarket download NAME VERSION
`+(r.mode==='hosted'?`
# Publish a cookbook: a gzip tar with one top-level directory holding metadata.json
curl --fail --header @/private/path/writer.header --upload-file NAME-VERSION.tar.gz \\
  '${endpoint}cookbooks/NAME/VERSION/NAME-VERSION.tar.gz'`:`
# This ${r.mode} is read-only. Publish through a hosted repository.`);
  else if(r.format==='cocoapods')snippet=`# Podfile: CocoaPods reads the reader token from ~/.netrc (mode 0600):
#   machine ${new URL(base).hostname} login token password READER_TOKEN
source '${endpoint}'
pod 'NAME', '~> VERSION'
`+(r.mode==='hosted'?`
# Publish a pod: the source archive first, then its JSON podspec
curl --fail --header @/private/path/writer.header --upload-file NAME-VERSION.tar.gz \\
  '${endpoint}pods/NAME/VERSION/NAME-VERSION.tar.gz'
curl --fail --header @/private/path/writer.header --upload-file NAME.podspec.json \\
  '${endpoint}pods/NAME/VERSION/NAME.podspec.json'`:`
# This ${r.mode} is read-only. Publish through a hosted repository.`);
  else if(r.format==='nix')snippet=`# nix.conf: Nix reads credentials from a private netrc file
#   machine ${new URL(base).hostname} login token password READER_TOKEN
netrc-file = /private/path/netrc
substituters = ${endpoint.replace(/\/$/,'')}
trusted-public-keys = YOUR-SIGNING-KEY-NAME:PUBLIC-KEY
`+(r.mode==='hosted'?`
# Upload a closure, signed with your key (writer credentials in the netrc file)
nix copy --to '${endpoint.replace(/\/$/,'')}?secret-key=/private/path/signing.sec&compression=xz' STORE-PATH`:`
# This ${r.mode} is read-only. Upload to a hosted cache.`);
  else if(r.format==='vagrant')snippet=`# Vagrant sends VAGRANT_CLOUD_TOKEN to the host named in VAGRANT_SERVER_URL,
# for both catalogs and box downloads. Keep the token in a private environment.
export VAGRANT_SERVER_URL='${base}'
export VAGRANT_CLOUD_TOKEN="$(cat /private/path/reader.token)"
vagrant box add --cacert /private/path/ca.crt '${endpoint}ORG/BOX'
`+(r.mode==='hosted'?`
# Publish a box (tar, tar.gz or zip with metadata.json naming the provider)
curl --fail --header @/private/path/writer.header --upload-file package.box '${endpoint}ORG/BOX/VERSION/PROVIDER.box'`:`
# This ${r.mode} is read-only. Publish through a hosted repository.`);
  else if(r.format==='vcs')snippet=`# git reads the token from ~/.netrc: machine ${location.hostname} login git password TOKEN
git clone --branch v1.0.0 ${endpoint}OWNER/PROJECT.git`+(r.mode==='hosted'?`
# Publish release tags (writer token); tags are immutable and branches are not accepted
git push ${endpoint}OWNER/PROJECT.git v1.0.0`:'');
  else if(r.format==='nvidia'){
    endpoint=base+'/nvidia/'+r.name+'/';
    const at=new URL(base);
    snippet=`# A NIM container reads these variables. The endpoints have no scheme.
export NGC_API_KEY='READER_TOKEN'
export NGC_API_ENDPOINT='${at.host}/nvidia/${r.name}'
export NGC_AUTH_ENDPOINT='${at.host}/nvidia/${r.name}'
export NGC_API_SCHEME='${at.protocol.replace(':','')}'
docker run --rm -e NGC_API_KEY -e NGC_API_ENDPOINT -e NGC_AUTH_ENDPOINT -e NGC_API_SCHEME NIM_IMAGE`+(r.mode==='hosted'?`
# Publish one model file with a writer's private header file. A version never changes.
MODEL="$NGC_API_SCHEME://$NGC_API_ENDPOINT/v2/org/ORG/team/TEAM/models/MODEL/versions/VERSION"
curl --fail --header @/private/path/writer.header --upload-file MODEL_FILE "$MODEL/files/MODEL_FILE"
curl --fail --header @/private/path/writer.header --request PUT "$MODEL" \\
  -d '{"files":[{"path":"MODEL_FILE","size":SIZE,"sha256":"SHA256"}]}'`:`
# This ${r.mode} is read-only. Publish to a hosted repository.`);
  }
  else if(r.format==='ml-repository'){
    endpoint=base+'/artifactory/'+r.name+'/';
    snippet=`# FrogML 3 (pip install frogml) reads the installation's address and a scoped token
export JF_URL='${base}'
export JF_ACCESS_TOKEN='READER_TOKEN'
python3 - <<'PY'
import frogml
frogml.files.load_model(repository="${r.name}", model_name="MODEL", version="VERSION", target_path="model")
PY`+(r.mode==='hosted'?`
# Publish one model file with a writer token. A version never changes.
export JF_ACCESS_TOKEN='WRITER_TOKEN'
python3 - <<'PY'
import frogml
frogml.files.log_model(source_path="MODEL_FILE", repository="${r.name}", model_name="MODEL", version="VERSION", register_in_jml=False)
PY`:`
# This ${r.mode} is read-only. Publish to a hosted repository.`);
  }
  else if(r.format==='agent-plugins'){
    endpoint=(base.startsWith('https://')?base:'')+'/artifactory/'+r.name+'/marketplace.json';
    snippet=`# ${base.startsWith('https://')?'Use the public HTTPS origin for both JF CLI profiles.':'Configure an HTTPS public URL first.'}
# Configure a reader profile named plugins-read with a scoped token.
# Review marketplace.json, then download the chosen ZIP without running it.
jf rt dl "${r.name}/marketplace.json" ./ --flat=true --fail-no-op --server-id=plugins-read
jf rt dl "${r.name}/notes/1.10.0/notes-1.10.0.zip" ./ --flat=true --fail-no-op --server-id=plugins-read
# Compare the ZIP digest with the sha256 value in the marketplace link.
# Install into an agent on this machine. JFrog's evidence is not served here, so
# JF CLI asks before it installs, and refuses in CI unless it is told to accept that.
# jf agent plugins install notes --repo=${r.name} --harness=codex --server-id=plugins-read`+
      (r.mode==='hosted'?`
# Publish with a different writer profile. Match the name and version in every plugin.json.
jf agent plugins publish ./notes --repo=${r.name} --version=1.10.0 --server-id=plugins-write`:r.mode==='proxy'?`
# This proxy is read-only. Publish at its source.`:`
# This group is read-only. Publish to a hosted member.`);
  }
  else if(r.format==='ai-editor-extensions'){
    endpoint=(base.startsWith('https://')?base:'')+'/vscode/'+r.name+'/_apis/public/gallery';
    snippet=`# Set the editor gallery service URL behind an authenticated gateway.
# Keep credentials out of gallery URLs. Use a scoped registry reader.
${base.startsWith('https://')?endpoint:'# Configure an HTTPS public URL first. The gallery path is '+endpoint}
# Allow POST to /extensionquery and GET for version metadata and assets.`+
      (r.mode==='hosted'?`
# Use a separate HTTPS writer origin. Publish a universal VSIX.
# Match publisher.name and version in both extension manifests.
curl --fail --proto '=https' --header @/private/path/writer.header --upload-file helpers.vsix "\${CRATECTL_WRITER_URL}/vscode/${r.name}/extensions/cratectl.helpers/1.10.0.vsix"`:r.mode==='proxy'?`
# This proxy is read-only. Follow the SHA-256 links in the local gallery.
# With review enabled, only approved cached releases are listed.`:`
# This group is read-only. Publish to a hosted member.`);
  }
  else if(r.format==='jetbrains'){
    endpoint=(base.startsWith('https://')?base:'')+'/jetbrains/'+r.name+'/updatePlugins.xml';
    snippet=`# Add this HTTPS feed in Manage Plugin Repositories.
# The authenticated gateway checks each caller and supplies a scoped reader.
${base.startsWith('https://')?endpoint:'# Configure an HTTPS public URL first. The gallery path is '+endpoint}`+
      (r.mode==='hosted'?`
# Set CRATECTL_WRITER_URL to your separate HTTPS writer origin.
# Match the plugin.xml ID, numeric version and archive extension.
curl --fail --proto '=https' --header @/private/path/writer.header --upload-file editor.zip "\${CRATECTL_WRITER_URL}/jetbrains/${r.name}/plugins/dev.example.editor/1.10.zip"`:r.mode==='proxy'?`
# This proxy is read-only. Use the SHA-256 download links in the gallery.
# A reviewed proxy lists only cached plugins with an approved digest.`:`
# This group is read-only. Publish to a hosted member.`);
  }
  else if(r.format==='skills')snippet=`# clawhub (ClawHub CLI) stores the token for this registry
export CLAWHUB_REGISTRY=${endpoint.replace(/\/$/,'')}
clawhub login --token READER_TOKEN --no-browser
clawhub search weather && clawhub install weather`+(r.mode==='hosted'?`
# Publish a skill folder whose SKILL.md is at its root (writer token)
clawhub skill publish ./weather --slug weather --name Weather --version 1.0.0`:`
# This group is read-only. Publish through a hosted member.`);
  else if(r.format==='bower')snippet=`// .bowerrc; git reads the same token from ~/.netrc (machine ${location.hostname} login bower password READER_TOKEN)
{"registry": {"search": ["${endpoint.replace('://','://bower:READER_TOKEN@').replace(/\/$/,'')}"]}}`+(r.mode==='hosted'?`
# Publish a version (bower.json must name the package)
curl --fail --header @/private/path/writer.header --upload-file greet-1.0.0.tar.gz '${endpoint}greet/1.0.0.tar.gz'`:'');
  else if(r.format==='p2')snippet=`<!-- Tycho pom.xml; settings.xml server "cratectl" carries the reader token as its password -->
<repository><id>cratectl</id><layout>p2</layout><url>${endpoint.replace(/\/$/,'')}</url></repository>`+(r.mode==='hosted'?`
# Publish a repository built without xz: artifacts first, then the indexes
for f in plugins/*.jar features/*.jar artifacts.jar content.jar; do [ -e "$f" ] && curl --fail --header @/private/path/writer.header --upload-file "$f" "${endpoint}$f"; done`:'');
  else if(r.format==='hex')snippet=`# mix trusts the registry key you signed it with, and checks the registry's own name:
# mix hex.registry build public --name=${r.name.replace(/-/g,'_')} --private-key=private_key.pem
mix hex.repo add ${r.name.replace(/-/g,'_')} ${endpoint.replace(/\/$/,'')} --public-key public/public_key --auth-key READER_TOKEN
# mix.exs: {:package, "~> 1.0", repo: "${r.name.replace(/-/g,'_')}"}`+(r.mode==='hosted'?`
# Publish the built registry: public_key (administrator) first, then tarballs, packages, versions, names
curl --fail --header @/private/path/admin.header --upload-file public/public_key '${endpoint}public_key'
for f in public/tarballs/*.tar public/packages/* public/versions public/names; do
  curl --fail --header @/private/path/writer.header --upload-file "$f" "${endpoint}\${f#public/}"; done`:'');
  else if(r.format==='opkg')snippet=`# /etc/opkg/customfeeds.conf: opkg sends the reader token as Basic credentials
src/gz cratectl_${r.name.replace(/-/g,'_')} ${endpoint.replace('://','://token:READER_TOKEN@').replace(/\/$/,'')}
# Trust your feed-signing key: opkg-key add KEY.pub
`+(r.mode==='hosted'||r.mode==='group'?`
# Sign the live Packages with usign, then publish the signature
curl --fail --header @/private/path/admin.header -o Packages '${endpoint}Packages'
usign -S -m Packages -s KEY.sec -x Packages.sig
curl --fail --header @/private/path/admin.header --upload-file Packages.sig '${endpoint}Packages.sig'`:'')+(r.mode==='hosted'?`
# Publish a package (ipkg-build output)
curl --fail --header @/private/path/writer.header --upload-file NAME_VERSION_ARCH.ipk '${endpoint}NAME_VERSION_ARCH.ipk'`:`
# This ${r.mode} is read-only for packages. Publish through a hosted feed.`);
  else if(r.format==='apk')snippet=`# /etc/apk/repositories: apk sends the reader token as Basic credentials
${endpoint.replace('://','://token:READER_TOKEN@').replace(/\/$/,'')}
# Trust your index-signing key: copy KEYNAME.rsa.pub into /etc/apk/keys/
`+(r.mode==='hosted'||r.mode==='group'?`
# Sign the live index for each architecture with abuild-sign, then publish it
curl --fail --header @/private/path/admin.header -o APKINDEX.tar.gz '${endpoint}ARCH/APKINDEX.unsigned.tar.gz'
abuild-sign -k KEYNAME.rsa APKINDEX.tar.gz
curl --fail --header @/private/path/admin.header --upload-file APKINDEX.tar.gz '${endpoint}ARCH/APKINDEX.tar.gz'`:'')+(r.mode==='hosted'?`
# Publish a package (abuild output) under its architecture, or noarch/
curl --fail --header @/private/path/writer.header --upload-file NAME-VERSION.apk '${endpoint}ARCH/NAME-VERSION.apk'`:`
# This ${r.mode} is read-only for packages. Publish through a hosted repository.`);
  else if(r.format==='rpm')snippet=`# /etc/yum.repos.d/cratectl-${r.name}.repo (mode 0600): dnf sends the reader token as Basic credentials
[cratectl-${r.name}]
name=cratectl ${r.name}
baseurl=${endpoint}
sslcacert=/private/path/ca.crt
username=token
password=READER_TOKEN
gpgcheck=1
gpgkey=file:///private/path/package-signing-key.asc
`+(r.mode==='hosted'?`
# Publish a package signed with your own key (rpmsign) at its canonical location
curl --fail --header @/private/path/writer.header --upload-file NAME-VERSION-RELEASE.ARCH.rpm \\
  '${endpoint}Packages/FIRST-LETTER/NAME-VERSION-RELEASE.ARCH.rpm'`:`
# This ${r.mode} is read-only. Publish through a hosted repository.`);
  else if(r.format==='helm-http')snippet=`# Add the chart repository with a reader token from a private file
helm repo add cratectl '${endpoint.replace(/\/$/,'')}' --ca-file /private/path/ca.crt --username token --password-stdin < /private/path/reader.token
helm repo update cratectl
helm search repo cratectl/ --versions
helm pull cratectl/CHART --version VERSION
${r.mode!=='hosted'?`
# This ${r.mode} is read-only. Publish through a hosted repository.`:`
# Publish a packaged chart (helm package) with a writer token in a private curl config
curl --config /private/path/writer.curl.conf --cacert /private/path/ca.crt --upload-file CHART-VERSION.tgz '${endpoint}charts/CHART-VERSION.tgz'`}`;
  else if(r.format==='maven')snippet=`<repository>\n  <id>cratectl-${r.name}</id>\n  <url>${endpoint}</url>\n</repository>\n\n<!-- Private Maven settings.xml: same server id, username token,\n     password from your secret provider. Trust the operator CA. -->`;
  else snippet=`# Private curl config contains the scoped Authorization header; --fail keeps an error response out of the file.\ncurl --fail --config /private/path/reader.curl.conf --cacert /private/path/ca.crt --output artifact.bin '${endpoint}PATH'`;
  if(r.format==='go'&&r.mode!=='hosted')snippet=snippet.split('\n# Publish a complete ZIP')[0]+`\n# This ${r.mode} is read-only. Publish through a hosted repository.`;
  return <><p><strong>{r.name}</strong> · {r.format} · {r.mode}</p><label>{['ai-editor-extensions','jetbrains','agent-plugins'].includes(r.format)&&!base.startsWith('https://')?'Gallery path · HTTPS required':'Native endpoint'}</label><code className="endpoint">{endpoint}</code><Copy text={endpoint}label="Copy endpoint"/><p>{r.access==='tenant'?'Tenant readers can read this repository; tenant writers and administrators can publish to it.':'Only actors granted access can read this repository, and only those granted write access can publish to it; administrators manage the grants.'} {r.mode!=='hosted'?`This ${r.mode} is read-only; publish through a hosted repository.`:''} Use the least-privileged credential: a reader to consume, a writer only to publish. Trust the operator’s CA; keep native credential files private.</p>{r.format==='npm'&&<p>Save the following as a private npmrc. Supply <code>CRATECTL_TOKEN</code> from your private credential, then set <code>NPM_CONFIG_USERCONFIG</code> to the npmrc’s absolute path.</p>}<pre className="json"role="region"tabIndex={0}aria-label="Repository client configuration">{snippet}</pre><Copy text={snippet}label="Copy configuration template"/><p className="small muted">Templates contain placeholders, never this tab’s credential. Adapt the private paths and package coordinate. {r.require_review?'This repository requires an exact-digest decision before unassessed bytes can be served.':'This repository explicitly permits unassessed bytes.'}</p></>;
}
type SearchHit={repository:string;path:string;digest:string;size:number;media_type?:string;decision:string};
// Search finds artifacts across every hosted and proxy repository the
// credential can read, by repository, path or digest, or by a KEY=VALUE
// property, under each repository's current grants, decisions and review.
export function Search(p:Common){
  const [q,setQ]=useState('');const [property,setProperty]=useState('');const [query,setQuery]=useState<{q:string;property:string}>();const [cursors,setCursors]=useState<string[]>(['']);
  const submit=(e:FormEvent)=>{e.preventDefault();setQuery({q:q.trim(),property:property.trim()});setCursors([''])};
  return <><Heading eyebrow="Artifact workspace"title="Search"description="Find artifacts across the repositories this credential can read, by repository, path or digest, or by a property."/><form className="search-form"onSubmit={submit}><div className="form-grid"><div><label htmlFor="search-query">Repository, path or digest contains</label><input id="search-query"maxLength={256}value={q}onChange={e=>setQ(e.target.value)}/></div><div><label htmlFor="search-property">Property, KEY=VALUE</label><input id="search-property"maxLength={1100}value={property}onChange={e=>setProperty(e.target.value)}/></div></div><button className="primary"type="submit"disabled={!q.trim()&&!property.trim()}>Search artifacts</button></form>{query&&<SearchResults query={query}cursor={cursors[cursors.length-1]}next={c=>setCursors([...cursors,c])}previous={cursors.length>1?()=>setCursors(cursors.slice(0,-1)):undefined}{...p}/>}</>;
}
function SearchResults({query,cursor,next,previous,...p}:Common&{query:{q:string;property:string};cursor:string;next:(cursor:string)=>void;previous?:()=>void}){
  const params=new URLSearchParams({limit:'50'});if(query.q)params.set('q',query.q);if(query.property)params.set('property',query.property);if(cursor)params.set('cursor',cursor);
  const data=useResource<{items?:SearchHit[];next?:string}>(p.client,'/api/v1/search?'+params.toString(),p.revision);const items=data.data?.items??[];
  return <>{data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!data.data}/>}<Freshness at={data.at}loading={data.loading}/>{data.data&&(!items.length?<Empty title="No matching artifacts">Nothing this credential can read matches, under current grants, decisions and review.</Empty>:<Panel title={`${items.length} ${items.length===1?'artifact':'artifacts'} on this page`}><div className="table-wrap"tabIndex={0}role="region"aria-label="Search results"><table><thead><tr><th>Repository</th><th>Path</th><th>Size</th><th>Decision</th></tr></thead><tbody>{items.map(a=><tr key={a.repository+'\u0000'+a.path}><td><a href={'#packages?repository='+encodeURIComponent(a.repository)}>{a.repository}</a></td><td><strong className="break">{a.path}</strong><code className="digest">sha256:{a.digest}</code></td><td className="nowrap">{bytes(a.size)}</td><td><Badge value={a.decision}/></td></tr>)}</tbody></table></div><nav className="inline"aria-label="Search result pages">{previous&&<button onClick={previous}>Previous page</button>}{data.data.next&&<button onClick={()=>next(data.data!.next!)}>Next page</button>}</nav></Panel>)}</>;
}
export function Packages(p:Common){
  const requested=new URLSearchParams(location.hash.split('?')[1]??'').get('repository')??'';const [selected,setSelected]=useState(requested);const search=useSearchPage();
  useEffect(()=>{setSelected(requested)},[requested]);
  const repos=useResource<Page<Repository>>(p.client,listURL('/api/v1/repositories',search),p.revision);const name=selected||requested||repos.data?.items[0]?.name||'';
  useEffect(()=>{if(!selected&&name)setSelected(name)},[selected,name]);
  const current=useResource<Repository>(p.client,name?'/api/v1/repositories/'+encodeURIComponent(name):'',p.revision);
  return <><Heading eyebrow="Exact artifact bytes"title="Packages"description="Inspect the recorded path, digest and decision before changing availability."/><Panel title="Choose a repository"><div className="chooser-content"><div className="view-toolbar"><ListSearch state={search}label="Find repository"/><label className="select-field">Repository<select value={name}onChange={e=>{setSelected(e.target.value);location.hash='packages?repository='+encodeURIComponent(e.target.value)}}><option value=""disabled>Choose a repository</option>{current.data&&!repos.data?.items.some(r=>r.name===current.data!.name)&&<option value={current.data.name}>{current.data.name} · {current.data.format}</option>}{repos.data?.items.map(r=><option key={r.name}value={r.name}>{r.name} · {r.format}</option>)}</select></label><Freshness at={repos.at}loading={repos.loading}/></div>{repos.error&&<ErrorBox error={repos.error}retry={repos.refresh}/>}<ListPages data={repos.data}state={search}label="Repository chooser pages"loading={repos.loading}/></div></Panel>{current.error&&<ErrorBox error={current.error}retry={current.refresh}/>}<p className="small muted">Find searches all currently visible repositories. The chooser loads one page at a time; the selected repository remains selected while you browse.</p>{name?<ArtifactList key={name}repository={name}format={current.data?.format}mode={current.data?.mode}{...p}/>:repos.data&&<Empty title="No repository selected">Create or request access to a repository, then publish with a native client.</Empty>}</>;
}
function ReferenceDetail({artifact,repository,...p}:Common&{artifact:Artifact;repository:string}){
  const data=useResource<Artifact>(p.client,`/api/v1/repositories/${encodeURIComponent(repository)}/artifacts/reference?path=${encodeURIComponent(artifact.path)}`,p.revision);
  if(data.error?.status===403)return <ErrorBox error={data.error}retry={data.refresh}/>;
  return <><p><strong>{repository}</strong></p><Details title="Observed reference summary"value={artifact}/><Freshness at={data.at}loading={data.loading}/>{data.error&&<ErrorBox error={data.error}retry={data.refresh}/>}<Details title="Current full reference and metadata"value={data.data??'Waiting for the current authorized reference.'}/><p>A manual allowance governs availability. It is separate from malware, vulnerability and signature evidence.</p><ArtifactScan artifact={artifact}repository={repository}{...p}/><ArtifactProperties artifact={artifact}repository={repository}{...p}/></>;
}
// ArtifactProperties shows a stored artifact's properties and lets a writer
// replace them; search filters repositories' artifacts by them.
function ArtifactProperties({artifact,repository,...p}:Common&{artifact:Artifact;repository:string}){
  const data=useResource<{properties?:Record<string,string>}>(p.client,`/api/v1/repositories/${encodeURIComponent(repository)}/properties?path=${encodeURIComponent(artifact.path)}`,p.revision);
  if(data.error?.status===404)return <><h3>Properties</h3><p className="small muted">This reference has no properties here.</p></>;
  return <><h3>Properties</h3>{data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!data.data}/>}{data.data&&(p.identity.role==='reader'?<Details title="Current properties"value={data.data.properties??{}}/>:<PropertiesForm artifact={artifact}repository={repository}current={data.data.properties??{}}{...p}/>)}</>;
}
function PropertiesForm({artifact,repository,current,...p}:Common&{artifact:Artifact;repository:string;current:Record<string,string>}){
  const [text,setText]=useState(Object.entries(current).map(([k,v])=>k+'='+v).join('\n'));
  return <MutationForm client={p.client}label="Save properties"onDone={p.done}build={()=>({method:'PUT',path:`/api/v1/repositories/${encodeURIComponent(repository)}/properties`,body:{path:artifact.path,properties:keyValues(text)}})}><label htmlFor="artifact-properties">Properties, one KEY=VALUE per line</label><textarea id="artifact-properties"rows={4}value={text}onChange={e=>setText(e.target.value)}/><p className="field-help">Properties describe a stored artifact, for example its build, and search filters by them with property=KEY=VALUE. They grant nothing; an empty list removes them.</p></MutationForm>;
}
function ArtifactList({repository,format,mode,...p}:Common&{repository:string;format?:string;mode?:string}){
  const search=useSearchPage();const data=useResource<Page<Artifact>>(p.client,listURL(`/api/v1/repositories/${encodeURIComponent(repository)}/artifacts`,search,true),p.revision);const items=data.data?.items??[];
  return <><div className="view-toolbar"><ListSearch state={search}label="Search package paths or digests"/><Freshness at={data.at}loading={data.loading}/><button onClick={data.refresh}>Refresh packages</button></div><p className="small muted">{mode==='group'?'Groups list objects available from local sources. Inspect the source repository to manage an object.':p.identity.role==='admin'?'Administrator inventory includes unassessed and denied references.':'This credential sees currently permitted metadata.'} Search covers the selected repository across all pages. A page may be empty after current OCI graph checks; continue with Next page when available.</p>{data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!data.data}/>}<ListPages data={data.data}state={search}label="Package pages"loading={data.loading}/>{data.data&&(!items.length?<Empty title="No visible package references on this page">Continue to the next page if available, change the search or return to the first page. Publish to a hosted repository with its native client; group access also requires source access.</Empty>:<Panel title={`${items.length} ${items.length===1?'reference':'references'} in ${repository}`}><div className="table-wrap"role="region"aria-label="Package references"tabIndex={0}><table><thead><tr><th>Path / immutable digest</th><th>Size</th><th>Decision</th><th><span className="sr-only">Actions</span></th></tr></thead><tbody>{items.map(a=><tr key={a.path}><td><strong className="break">{a.path}</strong><code className="digest">sha256:{a.digest}</code>{mode==='group'&&a.repository&&<div className="small muted">Source · {a.repository}</div>}</td><td className="nowrap">{bytes(a.size)}</td><td><Badge value={a.decision}/>{a.lifecycle?.deleted&&<Badge value="deleted"/>}{a.lifecycle?.held&&<Badge value="held"/>}</td><td><button onClick={()=>p.open('Package reference · '+a.path,<ReferenceDetail artifact={a}repository={repository}{...p}/>)}>Inspect</button>{p.identity.role==='admin'&&mode&&mode!=='group'&&<><button onClick={()=>p.run('Allow exact digest','Allow this recorded SHA-256 for the selected path. This is a manual availability decision, not a completed security scan.',{method:'PUT',path:`/api/v1/repositories/${repository}/decisions`,body:{path:a.path,digest:a.digest,decision:'allowed'}})}>Allow</button><button onClick={()=>p.run('Deny exact digest','Deny the recorded SHA-256 for this path. Current serving policy is enforced by the server.',{method:'PUT',path:`/api/v1/repositories/${repository}/decisions`,body:{path:a.path,digest:a.digest,decision:'denied'}})}>Deny</button><button onClick={()=>p.open('Repair exact artifact bytes',<Repair repository={repository}artifact={a}{...p}/>)}>Repair bytes</button></>}{p.identity.role!=='reader'&&mode!=='group'&&hasReferenceLifecycle(format,a)&&<button onClick={()=>p.open('Artifact lifecycle',<Lifecycle repository={repository}path={a.path}{...p}/>)}>Lifecycle</button>}</td></tr>)}</tbody></table></div></Panel>)}</>;
}
