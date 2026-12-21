import {routes} from './connect-routes.mjs'
export class ConnectClient {
 #token; #origin; #server; #fetch
 constructor({origin,server,token,fetcher=globalThis.fetch}){const u=new URL(origin);if(u.protocol!=='https:'||u.username||u.password||u.pathname!=='/'||u.search||u.hash||!/^[-\w.]{1,64}$/.test(server)||typeof token!=='string'||!token.startsWith('nv1_'))throw Error('Invalid scope');this.#origin=u.origin;this.#server=server;this.#token=token;this.#fetch=fetcher}
 #url(route,query={}){if(!Object.hasOwn(routes,route))throw Error('Unknown operation');const u=new URL(routes[route],this.#origin);u.searchParams.set('server',this.#server);for(const [k,v] of Object.entries(query)){if(!['after','limit','nonce','at'].includes(k))throw Error('Unknown argument');u.searchParams.set(k,String(v))}return u}
 async request(route,query={}){const r=await this.#fetch(this.#url(route,query),{headers:{Authorization:`Bearer ${this.#token}`},redirect:'error',signal:AbortSignal.timeout(8000),cache:'no-store'});if(!r.ok)throw Error(`Connect request denied (${r.status})`);const reader=r.body.getReader(),chunks=[];let size=0;try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>1048576)throw Error('Response limit');chunks.push(value)}}finally{await reader.cancel().catch(()=>{})}const b=new Uint8Array(size);let offset=0;for(const c of chunks){b.set(c,offset);offset+=c.length}return JSON.parse(new TextDecoder().decode(b))}
 capabilities(){return this.request('capabilities')}
 health(){return this.request('health')}
 incidents(after=0,limit=50){return this.request('incidents',{after,limit})}
 events(after=0,limit=50){return this.request('events',{after,limit})}
 // Inject a server-side WebSocket implementation accepting headers (e.g. ws). Browser WebSocket is intentionally unsupported.
 stream(WebSocketImpl,after=0,limit=50){const u=this.#url('stream',{after,limit});u.protocol='wss:';return new WebSocketImpl(u,{headers:{Authorization:`Bearer ${this.#token}`},followRedirects:false,maxPayload:1048576,handshakeTimeout:8000,perMessageDeflate:false})}
}
