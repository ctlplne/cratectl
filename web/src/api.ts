// SPDX-License-Identifier: BUSL-1.1
export type Identity={tenant:string;actor:string;role:'admin'|'writer'|'reader';public_url:string;formats:string[]};
export type Repository={source_revision:number;name:string;format:string;mode:string;access:string;require_review:boolean;settings:Record<string,unknown>};
export type Artifact={repository?:string;lifecycle?:{deleted:boolean;held:boolean;revision:number};path:string;digest:string;size:number;decision:string;media_type:string;created_at:string;metadata:unknown;metadata_omitted?:boolean};
export type Job={sequence:number;task:string;handler:string;kind:string;queue:string;state:string;attempts:number;generation:number;last_error:string;updated_at:string;target:Record<string,unknown>};
export type Audit={sequence:number;payload:string;hash:string;previous_hash:string;created_at:string;omitted?:{bytes:number;actor:string;kind:string;time:string}};
export type Page<T>={items:T[];next?:string;previous?:string;more?:boolean;limit?:number;scope?:string};
export type RequestSpec={method:'POST'|'PUT'|'PATCH'|'DELETE';path:string;body:unknown};
export type PendingRequest={method:'POST'|'PUT'|'PATCH'|'DELETE';path:string;body:string;key:string};
export class ApiError extends Error {
  // broken means that the connection was lost before the answer was complete.
  constructor(public status:number,public code:string,message:string,readonly broken=false){super(message)}
}
type RequestOptions={signal?:AbortSignal;mutation?:PendingRequest;upload?:{file:File;key:string}};
type Answer<T>={value:T;replayed:boolean;status:number};
export class Client {
  private controller=new AbortController();
  private active=0;
  private waiting:(()=>void)[]=[];
  readonly id=crypto.randomUUID();
  constructor(private token:string,private unauthorized:()=>void){}
  get closed(){return this.controller.signal.aborted}
  dispose(){this.controller.abort();this.token=''}
  // At most six requests are under way. A view that needs more waits its turn; a
  // request that is cancelled meanwhile is never sent.
  private turn(cancelled:AbortSignal){
    if(cancelled.aborted)return Promise.reject(cancelled.reason);
    if(this.active<6){this.active++;return Promise.resolve()}
    return new Promise<void>((resolve,reject)=>{
      const start=()=>{cancelled.removeEventListener('abort',stop);resolve()};
      const stop=()=>{this.waiting=this.waiting.filter(other=>other!==start);reject(cancelled.reason)};
      this.waiting.push(start);cancelled.addEventListener('abort',stop,{once:true});
    });
  }
  private finished(){const next=this.waiting.shift();if(next)next();else this.active--}
  async request<T>(path:string,options:RequestOptions={}):Promise<Answer<T>>{
    if(!path.startsWith('/api/v1/')||path.length>8192)throw new ApiError(0,'invalid_path','Use a management endpoint on this server.');
    if(options.mutation&&options.upload)throw new ApiError(0,'invalid_request','Send a JSON plan or a repair source file in one request.');
    const cancelled=AbortSignal.any([this.controller.signal,...(options.signal?[options.signal]:[])]);
    try{await this.turn(cancelled)}catch{throw new DOMException('Request cancelled','AbortError')}
    try{
      try{return await this.send<T>(path,options,cancelled)}
      catch(e){
        // A server or a proxy may close an idle connection just as it is used
        // again. A read is asked once more then. A change is not: it may have
        // happened, and its form offers to repeat the same request.
        if(!(e instanceof ApiError)||!e.broken||options.mutation||options.upload)throw e;
      }
      return await this.send<T>(path,options,cancelled);
    }finally{this.finished()}
  }
  private async send<T>(path:string,options:RequestOptions,cancelled:AbortSignal):Promise<Answer<T>>{
    const late=AbortSignal.timeout(options.upload?600000:20000),signal=AbortSignal.any([cancelled,late]);
    try{
      const headers:Record<string,string>={Authorization:`Bearer ${this.token}`};
      const mutation=options.mutation;
      if(mutation){headers['Content-Type']='application/json';headers['Idempotency-Key']=mutation.key}
      if(options.upload){headers['Content-Type']='application/octet-stream';headers['Idempotency-Key']=options.upload.key}
      const response=await fetch(path,{method:mutation?.method??(options.upload?'PUT':'GET'),headers,body:mutation?.body??options.upload?.file,signal,redirect:'error',cache:'no-store',credentials:'omit'});
      if(signal.aborted)throw signal.reason;
      if(response.status===401){this.dispose();this.unauthorized();throw new ApiError(401,'credential_required','The credential expired, was revoked or is not valid for this console. Reconnect with a current tenant credential.')}
      const reader=response.body?.getReader();let size=0;const chunks:Uint8Array[]=[];
      if(reader)for(;;){const next=await reader.read();if(next.done)break;size+=next.value.byteLength;if(size>4*1024*1024){await reader.cancel();throw new ApiError(0,'response_limit','This response exceeds the console budget. Use a smaller page or a narrower query.')}chunks.push(next.value)}
      const bytes=new Uint8Array(size);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.byteLength}
      let data:unknown;
      try{data=JSON.parse(new TextDecoder().decode(bytes))}catch{throw new ApiError(response.status,'invalid_response','The server returned an unreadable response. Refresh or inspect service health.')}
      if(!response.ok){
        const e=(data as {error?:{code?:unknown;action?:unknown}})?.error;
        throw new ApiError(response.status,typeof e?.code==='string'?e.code.slice(0,128):'request_failed',typeof e?.action==='string'?e.action.slice(0,4096):'The request was rejected. Refresh the current state before retrying.');
      }
      if(signal.aborted)throw signal.reason;
      return {value:data as T,replayed:response.headers.get('Idempotent-Replayed')==='true',status:response.status};
    }catch(e){
      if(e instanceof ApiError)throw e;
      if(cancelled.aborted)throw new DOMException('Request cancelled','AbortError');
      throw new ApiError(0,'connection_lost','The response was not confirmed. Check connectivity and service health; a mutation may already have committed.',!late.aborted);
    }
  }
}
export function pending(spec:RequestSpec):PendingRequest{return {method:spec.method,path:spec.path,body:JSON.stringify(spec.body),key:'console-'+crypto.randomUUID()}}
export function jobID(j:Job){return `${j.sequence}:${j.task}`}
