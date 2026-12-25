// SPDX-License-Identifier: BUSL-1.1
import {useState} from 'react';
import type {Common} from './view-types';
import {ApiError,pending} from './api';
import {Empty,ErrorBox,Freshness,Heading,Panel,useResource} from './components';

// Passkeys (ADR 0143): registered with user verification and signed in
// without a stored secret. The console handles only the browser's public
// WebAuthn responses; the issued credential stays in this tab's memory.
type Passkey={id:string;actor:string;role:string;label:string;algorithm:number;max_session_seconds:number;created_at:string;last_used_at?:string|null};
const decode=(s:string)=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')+'==='.slice((s.length+3)%4)),c=>c.charCodeAt(0));
const encode=(b:ArrayBuffer)=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const algorithm=(n:number)=>n===-7?'ES256':n===-8?'EdDSA':n===-257?'RS256':String(n);
export const passkeysAvailable=()=>typeof window!=='undefined'&&!!window.PublicKeyCredential&&window.isSecureContext;

async function json(response:Response){const value=await response.json().catch(()=>undefined);if(!response.ok)throw new ApiError(response.status,value?.error?.code??'passkey_failed',value?.error?.action??'The passkey was not accepted.');return value}

// passkeySignIn runs the WebAuthn authentication ceremony for a tenant and
// returns the issued credential.
export async function passkeySignIn(tenant:string):Promise<string>{
  const base='/auth/passkey/'+encodeURIComponent(tenant)+'/';
  const options=await json(await fetch(base+'options',{method:'POST',cache:'no-store',credentials:'omit'}));
  const pk=options.publicKey;
  const credential=await navigator.credentials.get({publicKey:{challenge:decode(pk.challenge),rpId:pk.rpId,userVerification:'required',timeout:pk.timeout,allowCredentials:[]}}) as PublicKeyCredential|null;
  if(!credential)throw new ApiError(0,'passkey_cancelled','No passkey was chosen.');
  const r=credential.response as AuthenticatorAssertionResponse;
  const session=await json(await fetch(base+'assert',{method:'POST',cache:'no-store',credentials:'omit',headers:{'Content-Type':'application/json'},body:JSON.stringify({state:options.state,credential:{id:credential.id,type:credential.type,response:{clientDataJSON:encode(r.clientDataJSON),authenticatorData:encode(r.authenticatorData),signature:encode(r.signature)}}})}));
  return session.token as string;
}

export function Passkeys(p:Common){
  const [cursor,setCursor]=useState('');
  const data=useResource<{passkeys:Passkey[];next:string}>(p.client,'/api/v1/passkeys?limit=100'+(cursor?'&cursor='+encodeURIComponent(cursor):''),p.revision);
  const [label,setLabel]=useState('');const [busy,setBusy]=useState(false);const [error,setError]=useState('');
  async function register(){
    setBusy(true);setError('');
    try{
      const options=(await p.client.request<{state:string;publicKey:any}>('/api/v1/passkeys/registration',{mutation:pending({method:'POST',path:'/api/v1/passkeys/registration',body:{}})})).value;
      const pk=options.publicKey;
      const credential=await navigator.credentials.create({publicKey:{...pk,challenge:decode(pk.challenge),user:{...pk.user,id:decode(pk.user.id)},excludeCredentials:pk.excludeCredentials.map((c:{id:string})=>({type:'public-key',id:decode(c.id)}))}}) as PublicKeyCredential|null;
      if(!credential)throw new ApiError(0,'passkey_cancelled','No passkey was created.');
      const r=credential.response as AuthenticatorAttestationResponse;
      const body={state:options.state,label:label.trim()||'Passkey',credential:{id:credential.id,type:credential.type,response:{clientDataJSON:encode(r.clientDataJSON),attestationObject:encode(r.attestationObject)}}};
      const stored=await p.client.request('/api/v1/passkeys',{mutation:pending({method:'POST',path:'/api/v1/passkeys',body})});
      setLabel('');p.done(stored.value,stored.replayed);
    }catch(e){setError(e instanceof ApiError?e.message:e instanceof Error?e.message:'The passkey could not be registered.')}finally{setBusy(false)}
  }
  const items=data.data?.passkeys??[];
  return <><Heading eyebrow="Access"title="Passkeys"description="Sign in to this console with a passkey that verifies you on your device. Each passkey signs in as this account with its current role."/>
    <div className="view-toolbar"><Freshness at={data.at}loading={data.loading}/></div>
    {!passkeysAvailable()&&<p role="status"className="message">This browser or address does not support passkeys. Use the installation’s https address.</p>}
    <Panel title="Register a passkey"><form onSubmit={e=>{e.preventDefault();register()}}><label htmlFor="passkey-label">Passkey name</label><input id="passkey-label"maxLength={128}value={label}disabled={busy}placeholder="Work laptop"onChange={e=>setLabel(e.target.value)}/>{error&&<p role="alert"className="message error">{error}</p>}<button className="primary"type="submit"disabled={busy||!passkeysAvailable()}>{busy?'Waiting for your device…':'Register a passkey'}</button></form></Panel>
    {data.error?<ErrorBox error={data.error}retry={data.refresh}/>:items.length===0&&!cursor?<Empty title="No passkeys">Register a passkey to sign in without pasting a credential.</Empty>:
    <Panel title="Registered passkeys"><table><thead><tr><th>Name</th><th>Account</th><th>Role</th><th>Key</th><th>Last used</th><th><span className="visually-hidden">Actions</span></th></tr></thead><tbody>{items.map(k=><tr key={k.id}><td>{k.label}</td><td>{k.actor}</td><td>{k.role}</td><td>{algorithm(k.algorithm)}</td><td>{k.last_used_at?new Date(k.last_used_at).toLocaleString():'Never'}</td><td><button onClick={()=>p.run('Remove passkey',`Remove the passkey “${k.label}” for ${k.actor}. Credentials it already issued stay valid until they expire or are revoked.`,{method:'DELETE',path:'/api/v1/passkeys/'+k.id,body:null})}>Remove</button></td></tr>)}</tbody></table>{(cursor||data.data?.next)&&<div className="view-toolbar">{cursor&&<button onClick={()=>setCursor('')}>First page</button>}{data.data?.next&&<button onClick={()=>setCursor(data.data!.next)}>Next page</button>}</div>}</Panel>}
  </>;
}
