export interface Facts {health:string;ready:boolean;players:number|null;productVersion:string;runtimeBuild:number;generation:number;maintenance:string;updateAvailable:boolean}
export interface Event {version:1;server:string;id:number;at:number;type:'health.changed';facts:Facts}
export interface EventPage {version:1;events:Event[];cursor:number;gap:boolean}
export interface Incident {id:number;at:number;generation:number;severity:string;acknowledged:boolean}
export interface Capabilities {version:1;server:string;scopes:string[];eventTTLSeconds:number;maxPage:number;streamTTLSeconds:number;maxEvents:number;mutations:false}
export class ConnectClient {
 constructor(options:{origin:string;server:string;token:string;fetcher?:typeof fetch});
 request(route:string,query?:Record<string,string|number>):Promise<unknown>;
 capabilities():Promise<Capabilities>;
 health():Promise<{version:1;server:string;at:number;facts:Facts}>;
 events(after?:number,limit?:number):Promise<EventPage>;
 incidents(after?:number,limit?:number):Promise<{version:1;server:string;incidents:Incident[];cursor:number}>;
 stream<T>(implementation:new(url:URL,options:{headers:Record<string,string>;followRedirects:boolean;maxPayload:number;handshakeTimeout:number;perMessageDeflate:boolean})=>T,after?:number,limit?:number):T;
}
