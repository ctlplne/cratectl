// SPDX-License-Identifier: BUSL-1.1
import {useId,useState} from 'react';
import type {Common} from './view-types';
import {Badge,Copy,CursorPages,Details,Empty,ErrorBox,Freshness,Heading,MutationForm,Panel,useResource} from './components';

// Tenant service credentials (ADR 0092) and the sessions that sign-in opened
// (ADR 0238). The console lists and revokes them;
// it never receives or displays a token. Issue and rotate stay with the CLI,
// which writes a new token only to a private file.
type Credential={id:string;actor:string;role:string;description:string;created_at:string|null;created_by:string|null;expires_at:string;revoked:boolean;revoked_at:string|null;revoked_by:string|null};
type Listing={credentials:Credential[];next:string|null};
const credentialID=(v:unknown)=>typeof v==='string'&&/^ctk_[a-f0-9]{32}$/.test(v);
function state(c:Credential,now:number){return c.revoked?'revoked':Date.parse(c.expires_at)<=now?'expired':'active'}
const when=(v:string|null)=>v?new Date(v).toLocaleString():'Not recorded';
const issue=`(
set -euC
umask 077
cratectl --url "$CRATECTL_URL" --token-file "$CRATECTL_ADMIN_TOKEN_FILE" \\
  --method POST --path /api/v1/credentials --idempotency-key "issue-$(date +%s)-ci" \\
  --body-file ./credential-request.json --token-output ./ci-reader.token
)`;
export function Credentials(p:Common){
  const [after,setAfter]=useState('');
  if(p.identity.role!=='admin')return <><Heading eyebrow="Access"title="Credentials"description="Review, rotate and revoke this tenant’s service credentials."/><div className="message"role="status"><h2>Administrator access required</h2><p>This credential has the <strong>{p.identity.role}</strong> role. Only a tenant administrator can list or revoke service credentials.</p></div></>;
  return <CredentialsAllowed {...p}after={after}setAfter={setAfter}/>;
}
function CredentialsAllowed(p:Common&{after:string;setAfter:(v:string)=>void}){
  const data=useResource<Listing>(p.client,`/api/v1/credentials?limit=100${p.after?'&after='+encodeURIComponent(p.after):''}`,p.revision);
  const items=(data.data?.credentials??[]).filter(c=>credentialID(c.id));const now=data.at||Date.now();const next=data.data?.next;
  return <><Heading eyebrow="Access"title="Credentials"description="Tenant service credentials for package clients and automation. Tokens are shown only once, to the CLI that issues them."action={<div className="inline"><button onClick={()=>p.open('End sign-in sessions',<EndSessions {...p}/>)}>End sign-in sessions</button><button onClick={()=>p.open('Issue or rotate a credential',<IssueHelp/>)}>Issue or rotate</button></div>}/><div className="view-toolbar"><Freshness at={data.at}loading={data.loading}/><button onClick={data.refresh}>Refresh credentials</button><span className="muted small">Revocation applies to the next request from every client, including grants and sessions sealed earlier.</span></div>{data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!data.data}/>}<Panel title="Tenant credentials">{data.data&&(items.length?<div className="table-wrap"role="region"aria-label="Tenant credentials"tabIndex={0}><table><thead><tr><th>Credential / description</th><th>Actor / role</th><th>State</th><th>Expires</th><th><span className="sr-only">Actions</span></th></tr></thead><tbody>{items.map(c=>{const s=state(c,now);return <tr key={c.id}><td><code className="break">{c.id}</code><span className="small muted block">{c.description||'No description'}</span></td><td><strong className="block">{c.actor}</strong><span className="role-label">{c.role}</span></td><td><Badge value={s}/>{c.revoked&&<span className="small muted block">by {c.revoked_by??'operator'} · {when(c.revoked_at)}</span>}</td><td>{when(c.expires_at)}</td><td><button disabled={s!=='active'}aria-label={`Revoke ${c.id}`}onClick={()=>p.open('Revoke credential',<Revoke credential={c}{...p}/>)}>Revoke</button><Details title={'Record · '+c.id}value={c}/></td></tr>})}</tbody></table></div>:<Empty title="No credentials on this page">Return to the first page, or issue a credential with the CLI.</Empty>)}</Panel>{data.data&&data.data.credentials.length!==items.length&&<p className="message error"role="alert">Some records carry an unexpected identifier and are hidden. Use the API to inspect them.</p>}<CursorPages after={p.after}next={next&&credentialID(next)?next:''}setAfter={p.setAfter}label="Credential pages"/></>;
}
function Revoke({credential,...p}:Common&{credential:Credential}){
  const [grace,setGrace]=useState(0);const field=useId();const self=credential.actor===p.identity.actor;
  return <MutationForm client={p.client}label={grace?'Shorten expiry':'Revoke now'}onDone={p.done}build={()=>({method:'POST',path:`/api/v1/credentials/${credential.id}/revoke`,body:{grace_seconds:grace}})}><p>Revoke <code>{credential.id}</code> for <strong>{credential.actor}</strong> ({credential.role}). A revoked credential cannot be restored; issue a new one instead.</p>{self&&<p className="message warning">This actor matches your own. A credential cannot revoke itself at once, and the last active administrator credential cannot be revoked.</p>}<label htmlFor={field}>When</label><select id={field}value={grace}onChange={e=>setGrace(Number(e.target.value))}><option value={0}>Revoke at once</option><option value={900}>Expire in 15 minutes</option><option value={3600}>Expire in 1 hour</option><option value={86400}>Expire in 24 hours</option></select><p className="small muted">A grace period only shortens the expiry, so deployments can switch to a replacement first.</p></MutationForm>;
}
type Ended={revoked:number;kept:number;more:boolean};
function EndSessions(p:Common){
  const [source,setSource]=useState('');const [actor,setActor]=useState('');const method=useId(),account=useId();
  function ended(value:unknown,replayed:boolean){p.done(value,replayed);const r=value as Ended;p.open('Sign-in sessions ended',<><p><strong>{r.revoked}</strong> {r.revoked===1?'session':'sessions'} ended. The next request from each is refused.</p>{r.kept>0&&<p>{r.kept} kept: your own session or the last active administrator.</p>}{r.more&&<p className="message warning">More sessions remain. End sessions again to continue.</p>}</>)}
  return <MutationForm client={p.client}label="End sessions"onDone={ended}build={()=>({method:'POST',path:'/api/v1/credentials/sessions/revoke',body:{...(source?{source}:{}),...(actor?{actor}:{})}})}><p>Ends active sessions that people opened by signing in. They can sign in again while their provider or passkey still allows it, so withdraw that first.</p><label htmlFor={method}>Sign-in method</label><select id={method}value={source}onChange={e=>setSource(e.target.value)}><option value="">Every method</option><option value="oidc">Single sign-on (OpenID Connect)</option><option value="saml">SAML</option><option value="passkey">Passkey</option></select><label htmlFor={account}>Account (empty for everyone)</label><input id={account}value={actor}maxLength={63}autoComplete="off"spellCheck={false}onChange={e=>setActor(e.target.value.trim())}/><p className="small muted">Service credentials keep working. Your own session is kept.</p></MutationForm>;
}
function IssueHelp(){
  return <><p>New and rotated tokens never pass through this console. Use the CLI, which writes the token to a new private file and prints only its metadata.</p><p>Request body (<code>credential-request.json</code>): actor, role (<code>reader</code>, <code>writer</code> or <code>admin</code>), <code>expires_at</code> no more than 400 days away and an optional description. To rotate, post <code>{'{"expires_at":"…","grace_seconds":3600}'}</code> to <code>/api/v1/credentials/ctk_…/rotate</code> with the same flags.</p><pre className="json"tabIndex={0}aria-label="Credential issue command">{issue}</pre><Copy text={issue}label="Copy issue command"/></>;
}
