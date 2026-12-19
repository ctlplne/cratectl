// SPDX-License-Identifier: BUSL-1.1
import {useState} from 'react';
import type {FormEvent} from 'react';
import type {Page,Repository} from './api';
import type {Common} from './view-types';
import {ErrorBox,Freshness,Heading,Panel,useResource} from './components';

// Intelligence feeds (docs/operator/assessment.md): the signed vulnerability
// snapshots scans run against. For each feed, the current snapshot's
// version, publication time, age and archives; a snapshot older than the
// feed's maximum age is stale, and content it allowed becomes unassessed
// until a newer snapshot is imported and the content rescanned. Feeds named
// by the vulnerability policies of a page of repositories are listed for
// administrators, who see repository settings; anyone can look a feed up.
type Snapshot={feed:string;version:number;published_at:string;archives:Record<string,{path:string;sha256:string}>;repository?:string;stale:boolean;age_seconds:number};

function age(seconds:number){
  return seconds<120?`${seconds} seconds`:seconds<7200?`${Math.round(seconds/60)} minutes`:seconds<172800?`${Math.round(seconds/3600)} hours`:`${Math.round(seconds/86400)} days`;
}

export function Intelligence(p:Common){
  const [cursor,setCursor]=useState('');const [selected,setSelected]=useState('');const [lookup,setLookup]=useState('');
  const data=useResource<Page<Repository>>(p.client,'/api/v1/repositories?'+new URLSearchParams({limit:'100',cursor}).toString(),p.revision);
  const feeds=new Map<string,string[]>();
  for(const r of data.data?.items??[]){const feed=(r.settings?.vulnerability_policy as {feed?:string}|undefined)?.feed;if(feed)feeds.set(feed,[...(feeds.get(feed)??[]),r.name])}
  const find=(e:FormEvent)=>{e.preventDefault();setSelected(lookup.trim())};
  return <><Heading eyebrow="Supply-chain security"title="Intelligence"description="Check the signed vulnerability snapshots that scans run against: their version, age and archives."/>
    <Panel title="Feeds in use"><div className="view-toolbar"><p className="small muted">Feeds named by the vulnerability policies of the repositories on this page.</p><Freshness at={data.at}loading={data.loading}/><button onClick={data.refresh}>Refresh repositories</button></div>{data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!data.data}/>}
      {data.data&&(!feeds.size?<p className="small muted">{p.identity.role==='admin'?'No repository on this page has a vulnerability policy.':'Policies are shown to administrators. Look a feed up by name.'}</p>:<div className="table-wrap"tabIndex={0}role="region"aria-label="Feeds in use"><table><thead><tr><th>Feed</th><th>Repositories</th><th><span className="sr-only">Actions</span></th></tr></thead><tbody>{[...feeds].map(([feed,repos])=><tr key={feed}><td><strong>{feed}</strong></td><td className="break">{repos.join(', ')}</td><td><button onClick={()=>setSelected(feed)}aria-label={'Show feed '+feed}>Show feed</button></td></tr>)}</tbody></table></div>)}
      <nav className="pagination"aria-label="Repository pages"><button disabled={data.loading||!data.data?.previous}onClick={()=>setCursor(data.data!.previous!)}>Previous page</button><button disabled={data.loading||!cursor}onClick={()=>setCursor('')}>First page</button><span>Live result page</span><button disabled={data.loading||!data.data?.next}onClick={()=>setCursor(data.data!.next!)}>Next page</button></nav>
      <form onSubmit={find}><label htmlFor="feed-lookup">Look up a feed by name</label><div className="inline"><input id="feed-lookup"required pattern="[a-z][a-z0-9-]{0,62}"value={lookup}onChange={e=>setLookup(e.target.value)}/><button type="submit">Show feed status</button></div></form></Panel>
    {selected&&<Panel title={'Feed · '+selected}><FeedStatus key={selected}feed={selected}{...p}/></Panel>}</>;
}

function FeedStatus({feed,...p}:Common&{feed:string}){
  const data=useResource<Snapshot>(p.client,'/api/v1/intelligence/feeds/'+encodeURIComponent(feed),p.revision);const s=data.data;
  return <>{data.error?.status===404?<div role="alert"className="message warning"><strong>No current snapshot</strong><p>This feed is not configured, or no signed snapshot has been imported. Scans under a policy that names it cannot complete, and content they would assess stays unassessed.</p></div>:data.error&&<ErrorBox error={data.error}retry={data.refresh}stale={!!s}/>}<Freshness at={data.at}loading={data.loading}/>
    {s&&<>
      {s.stale&&<div role="alert"className="message warning"><strong>Stale snapshot</strong><p>The current snapshot is older than the feed's maximum age. Content it allowed is unassessed until a newer snapshot is imported and the content rescanned.</p></div>}
      <dl className="facts">
        <div><dt>Current snapshot</dt><dd>Version {s.version}</dd></div>
        <div><dt>Published</dt><dd>{new Date(s.published_at).toLocaleString()} ({age(s.age_seconds)} ago)</dd></div>
        <div><dt>State</dt><dd>{s.stale?'Stale':'Current'}</dd></div>
        <div><dt>Archives held in</dt><dd>{s.repository??'Not visible to this credential'}</dd></div>
      </dl>
      <div className="table-wrap"tabIndex={0}role="region"aria-label="Snapshot archives"><table><thead><tr><th>Ecosystem</th><th>Archive</th></tr></thead><tbody>{Object.entries(s.archives).sort(([a],[b])=>a.localeCompare(b)).map(([ecosystem,a])=><tr key={ecosystem}><td><strong>{ecosystem}</strong></td><td><span className="break">{a.path}</span><code className="digest">sha256:{a.sha256}</code></td></tr>)}</tbody></table></div>
      <p className="small muted">Snapshots are signed manifests of archive digests; an older snapshot is never reactivated. Import newer ones with POST /api/v1/intelligence/feeds/{feed}/snapshots.</p>
    </>}
    <button onClick={data.refresh}>Refresh feed status</button></>;
}
