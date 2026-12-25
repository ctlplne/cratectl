// SPDX-License-Identifier: BUSL-1.1
import {useState} from 'react';
import type {Common} from './view-types';
import {Badge,Empty,ErrorBox,Freshness,Heading,MutationForm,Panel,useResource} from './components';

// Notifications (docs/operator/emergency-access.md, ADR 0159): a tenant's
// webhook endpoints for the changes that it selects,
// and the delivery of each notification, which a worker posts with its
// delivery key as the Idempotency-Key and retries under the events queue's
// policy. Administrators manage endpoints; the server validates them.
type Endpoint={name:string;upstream:{url:string;networks?:string[];credential_ref?:string};events:string[];repositories?:string[];revision?:number;updated_by?:string;updated_at?:string};
type Delivery={sequence:number;endpoint:string;key:string;state:string;attempts:number;last_error?:string;updated_at:string;finished_at?:string};
const events:[string,string][]=[['*.published','Publications: a package, an image or a file was published'],['release.*','Releases: recorded, decided, promoted, rolled back or distributed'],['artifact.quarantined','Quarantined content: a scan evaluation denied it'],['artifact.lifecycle.changed','Content deleted, restored, held or released from a hold'],['repository.*','Repositories: configuration, access, labels, quotas and policies'],['identity.emergency_access','Emergency access granted to provider staff']];
const common=(id:string)=>events.some(([known])=>known===id);
const label=(e:string)=>events.find(([id])=>id===e)?.[1]??e;
const when=(at?:string)=>at?new Date(at).toLocaleString():'';

export function Notifications(p:Common){
  if(p.identity.role!=='admin')return <><Heading eyebrow="Security operations"title="Notifications"description="Send the changes that you choose to your webhooks."/><div className="message"role="status"><h2>Administrator access required</h2><p>This credential has the <strong>{p.identity.role}</strong> role. Only a tenant administrator can manage notification endpoints or read deliveries.</p></div></>;
  return <NotificationAdministration {...p}/>;
}

function NotificationAdministration(p:Common){
  const endpoints=useResource<{items:Endpoint[]}>(p.client,'/api/v1/notifications/endpoints',p.revision);const deliveries=useResource<{items:Delivery[]}>(p.client,'/api/v1/notifications/deliveries',p.revision);
  const items=endpoints.data?.items??[],sent=deliveries.data?.items??[];
  const add=()=>p.open('Add a notification endpoint',<EndpointEditor {...p}/>);
  return <><Heading eyebrow="Security operations"title="Notifications"description="Send the changes that you choose to your webhooks."action={<button className="primary"onClick={add}>Add an endpoint</button>}/>
    <Panel title="Endpoints"><div className="view-toolbar"><Freshness at={endpoints.at}loading={endpoints.loading}/><button onClick={endpoints.refresh}>Refresh endpoints</button></div>{endpoints.error&&<ErrorBox error={endpoints.error}retry={endpoints.refresh}stale={!!endpoints.data}/>}
      {endpoints.data&&(!items.length?<Empty title="No notification endpoints"action={<button className="primary"onClick={add}>Add an endpoint</button>}>Add a webhook to hear about publications, releases, quarantined content and other changes as they happen. Without one, they are only journaled.</Empty>:<div className="table-wrap"tabIndex={0}role="region"aria-label="Notification endpoints"><table><thead><tr><th>Endpoint</th><th>Events</th><th>Updated</th><th><span className="sr-only">Actions</span></th></tr></thead><tbody>{items.map(e=><tr key={e.name}><td><strong>{e.name}</strong><span className="block break">{e.upstream.url}</span><span className="block small muted break">{(e.upstream.networks??[]).join(', ')}{e.upstream.credential_ref?' · credential '+e.upstream.credential_ref:''}</span></td><td>{e.events.map(x=><span key={x}className="block">{label(x)}</span>)}{!!e.repositories?.length&&<span className="block small muted break">Only about {e.repositories.join(', ')}</span>}</td><td>{e.updated_by&&<>{e.updated_by}<span className="block small muted">{when(e.updated_at)}{e.revision?' · revision '+e.revision:''}</span></>}</td><td><button onClick={()=>p.open('Edit notification endpoint · '+e.name,<EndpointEditor endpoint={e}{...p}/>)}aria-label={'Edit endpoint '+e.name}>Edit</button><button onClick={()=>p.open('Remove notification endpoint · '+e.name,<MutationForm client={p.client}label="Remove endpoint"onDone={p.done}build={()=>({method:'DELETE',path:'/api/v1/notifications/endpoints/'+encodeURIComponent(e.name),body:null})}><p>Events stop going to <strong className="break">{e.upstream.url}</strong>. Deliveries already recorded keep their state.</p></MutationForm>)}aria-label={'Remove endpoint '+e.name}>Remove</button></td></tr>)}</tbody></table></div>)}</Panel>
    <Panel title="Deliveries"><div className="view-toolbar"><p className="small muted">A worker run with notification delivery posts each one, with its delivery key as the Idempotency-Key, and retries transport failures and 408, 425, 429 and 5xx answers.</p><Freshness at={deliveries.at}loading={deliveries.loading}/><button onClick={deliveries.refresh}>Refresh deliveries</button></div>{deliveries.error&&<ErrorBox error={deliveries.error}retry={deliveries.refresh}stale={!!deliveries.data}/>}
      {deliveries.data&&(!sent.length?<p className="small muted">No notifications have been recorded.</p>:<div className="table-wrap"tabIndex={0}role="region"aria-label="Notification deliveries"><table><thead><tr><th>Delivery</th><th>Endpoint</th><th>State</th><th>Attempts</th><th>Last error</th><th>Updated</th></tr></thead><tbody>{sent.map(d=><tr key={d.sequence}><td>{d.sequence}<code className="digest">{d.key}</code></td><td>{d.endpoint}</td><td><Badge value={d.state}/></td><td>{d.attempts}</td><td className="break">{d.last_error||<span className="muted">None</span>}</td><td>{when(d.updated_at)}{d.finished_at&&<span className="block small muted">finished {when(d.finished_at)}</span>}</td></tr>)}</tbody></table></div>)}</Panel></>;
}

function EndpointEditor({endpoint:e,...p}:Common&{endpoint?:Endpoint}){
  const [name,setName]=useState(e?.name??'');const [url,setURL]=useState(e?.upstream.url??'https://');const [networks,setNetworks]=useState((e?.upstream.networks??[]).join('\n'));
  const [credential,setCredential]=useState(e?.upstream.credential_ref??'');const [chosen,setChosen]=useState<string[]>(e?.events.filter(common)??['artifact.quarantined']);
  const [others,setOthers]=useState((e?.events??[]).filter(id=>!common(id)).join('\n'));const [repositories,setRepositories]=useState((e?.repositories??[]).join('\n'));
  const lines=(t:string)=>t.split('\n').map(l=>l.trim()).filter(Boolean);
  return <MutationForm client={p.client}label={e?'Save endpoint':'Add endpoint'}onDone={p.done}build={()=>({method:'PUT',path:'/api/v1/notifications/endpoints/'+encodeURIComponent(name.trim()),body:{upstream:{url:url.trim(),networks:lines(networks),...(credential.trim()?{credential_ref:credential.trim()}:{})},events:[...events.map(([id])=>id).filter(id=>chosen.includes(id)),...lines(others)],...(lines(repositories).length?{repositories:lines(repositories)}:{})}})}>
    <label htmlFor="endpoint-name">Endpoint name</label><input id="endpoint-name"required pattern="[a-z][a-z0-9-]{0,62}"disabled={!!e}value={name}onChange={x=>setName(x.target.value)}/>
    <label htmlFor="endpoint-url">Webhook URL</label><input id="endpoint-url"type="url"required maxLength={2048}value={url}onChange={x=>setURL(x.target.value)}/>
    <label htmlFor="endpoint-networks">Allowed networks, one CIDR per line</label><textarea id="endpoint-networks"rows={2}required value={networks}onChange={x=>setNetworks(x.target.value)}/>
    <label htmlFor="endpoint-credential">Credential reference (optional)</label><input id="endpoint-credential"maxLength={64}value={credential}onChange={x=>setCredential(x.target.value)}/>
    <fieldset><legend className="small">Events</legend>{events.map(([id,text])=><label key={id}className="checkbox"><input type="checkbox"checked={chosen.includes(id)}onChange={x=>setChosen(x.target.checked?[...chosen,id]:chosen.filter(c=>c!==id))}/>{text}</label>)}</fieldset>
    <label htmlFor="endpoint-others">Other events, one per line (optional)</label><textarea id="endpoint-others"rows={2}value={others}onChange={x=>setOthers(x.target.value)}/>
    <label htmlFor="endpoint-repositories">Only about these repositories, one per line (optional)</label><textarea id="endpoint-repositories"rows={2}value={repositories}onChange={x=>setRepositories(x.target.value)}/>
    <p className="field-help">An event is a kind from the audit journal, such as <code>npm.tag.changed</code>, a family such as <code>storage.*</code> or an ending such as <code>*.deleted</code>.</p>
    <p className="field-help">The URL's address must fall within the allowed networks. A credential reference names an entry in the worker's upstream credentials file; the console never sees the credential. Saving an existing name replaces the endpoint.</p>
  </MutationForm>;
}
