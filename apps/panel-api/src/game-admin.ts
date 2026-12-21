import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { DomainError, type Actor } from './moderation.ts'

type Row = Record<string,unknown>
const sessionPattern=/^[A-Za-z0-9_-]{43}\.[a-z0-9]+\.[a-z0-9]+$/
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/
const digest=(s:string)=>createHash('sha256').update(s).digest('hex')
const fail=(code:string):never=>{throw new DomainError(code)}
const text=(v:unknown,max=240)=>typeof v==='string'&&v.trim()&&v.length<=max&&!/[\p{Cc}\p{Cf}]/u.test(v)&&!/\b(?:license2?|discord|steam|fivem|ip):[a-z0-9:.]+/i.test(v)?v.trim():fail('invalid_text')
const validSession=(v:unknown)=>typeof v==='string'&&sessionPattern.test(v)?v:fail('stale_session')
type Binding={token:string;actor:string;session:string;expires:number;last:number}
type Pending={actor:string;session:string;effect:string;target:string;expires:number}
const nativeActions=['teleport','bring','bring_return','return','freeze','unfreeze','heal','revive','spectate','noclip','vehicle_lock','vehicle_unlock','revive_all','world_set']
const resourceActions=['resource.start','resource.stop','resource.restart','resource.refresh']
export class GameAdmin {
 private codes=new Map<string,Binding>();private bindings=new Map<string,Binding>();private pending=new Map<string,Pending>();private messages:{actor:string;body:string;at:number}[]=[]
 constructor(private actor:(token:string)=>Actor,private live:(session:string)=>boolean,private moderation:(token:string,input:Row)=>Row,private community:(token:string,input:Row)=>Row,private audit:(actor:string,kind:string,target:string,detail:Row)=>void,private now=Date.now){}
 private sweep(){const now=this.now();for(const [k,v] of this.codes)if(v.expires<=now)this.codes.delete(k);for(const [k,v] of this.bindings)if(v.expires<=now)this.bindings.delete(k);for(const [k,v] of this.pending)if(v.expires<=now){this.pending.delete(k);this.audit(v.actor,'game.unknown',v.target,{id:k,effect:v.effect})}this.messages=this.messages.filter(x=>x.at>now-300000).slice(-50)}
 private check(b:Binding){const a=this.actor(b.token);if(a.id!==b.actor||(!a.owner&&!a.permissions.includes('profiles.read'))||!this.live(b.session))return fail('unauthorized');return a}
 issue(token:string,sessionValue:unknown){this.sweep();const session=validSession(sessionValue),a=this.actor(token);if(!a.owner&&!a.permissions.includes('profiles.read'))fail('forbidden');if(!this.live(session))fail('stale_session');for(const [k,b] of this.codes)if(b.actor===a.id)this.codes.delete(k);if(this.codes.size>=128)fail('pairing_capacity');const code=randomBytes(16).toString('hex');this.codes.set(digest(code),{token,actor:a.id,session,expires:this.now()+120000,last:0});this.audit(a.id,'game.pair.issue',session,{});return {code,expires:this.now()+120000}}
 private get(session:string){const b=this.bindings.get(session);if(!b) return fail('pair_required');try{return {b,a:this.check(b)}}catch(e){this.bindings.delete(session);throw e}}
 private caps(a:Actor){const has=(p:string)=>a.owner||a.permissions.includes(p);return {profiles:has('profiles.read'),notes:has('profiles.note'),moderate:has('moderation.propose')&&(!a.owner||a.recent),duty:has('duty.manage'),cases:has('community.review'),gameplay:a.owner&&a.recent,resources:a.owner&&a.recent,world:a.owner,staffChat:true}}
 dispatch(input:Row):Row{this.sweep();const session=validSession(input.session),op=input.op;const target=typeof input.target==='string'?input.target:'';const args=input.args&&typeof input.args==='object'&&!Array.isArray(input.args)?input.args as Row:{}
  if(op==='pair'){if(typeof args.code!=='string'||!/^[a-f0-9]{32}$/.test(args.code))fail('invalid_pair');const k=digest(String(args.code)),b=this.codes.get(k);if(!b||b.session!==session) return fail('invalid_pair');const a=this.check(b);this.codes.delete(k);if(this.bindings.size>=128&&!this.bindings.has(session))fail('pairing_capacity');this.bindings.set(session,{...b,expires:this.now()+600000,last:0});this.audit(a.id,'game.pair.accept',session,{});return {status:'paired',capabilities:this.caps(a)}}
  if(op==='receipt'){const id=args.id;if(typeof id!=='string'||!uuid.test(id))fail('invalid_receipt');const p=this.pending.get(id as string);if(!p||p.session!==session||!['observed','dispatched','queued','rejected','unknown'].includes(String(args.state)))return fail('invalid_receipt');this.pending.delete(id as string);this.audit(p.actor,'game.'+args.state,p.target,{id,effect:p.effect});return {status:'recorded'}}
  if(op==='close'){this.bindings.delete(session);return {status:'closed'}}
  const {a,b}=this.get(session),caps=this.caps(a);const now=this.now();if(op!=='check'&&op!=='resource_check'){if(now-b.last<200)fail('rate_limited');b.last=now}
  if(op==='check')return {status:'authorized',capabilities:caps,expires:b.expires}
  if(op==='resource_check')return {status:caps.resources?'authorized':'denied'}
  const req=randomUUID(),profile=()=>this.moderation(b.token,{op:'profile_for_session',session:validSession(target)})
  if(op==='profile')return profile()
  if(op==='moderate'||op==='note'){const p=profile();if(args.confirm!==true)fail('confirmation_required');if(op==='note')return this.moderation(b.token,{op:'note',player:p.id,body:text(args.reason,500),requestId:req});if(!['warn','kick','ban'].includes(String(args.kind)))fail('invalid_kind');return this.moderation(b.token,{op:'moderate',player:p.id,session:target,kind:args.kind,reason:text(args.reason),minutes:args.kind==='ban'?args.minutes:null,requestId:req})}
  if(op==='duty')return this.moderation(b.token,{op:'duty',enabled:args.enabled,requestId:req})
  if(op==='cases'){const q=this.community(b.token,{op:'queue'});return {cases:q.cases}}
  if(op==='case_detail')return this.community(b.token,{op:'detail',id:args.id})
  if(op==='case_claim'||op==='case_close'){if(args.confirm!==true)fail('confirmation_required');return this.community(b.token,{op:op==='case_claim'?'claim':'close',id:args.id,revision:args.revision,body:op==='case_close'?text(args.reason,500):undefined,requestId:req})}
  if(op==='staff_status'){if(!caps.duty)fail('forbidden');const state=this.moderation(b.token,{op:'staff'});return {duty:(Array.isArray(state.duty)?state.duty as Row[]:[]).filter(d=>d.actor===a.id).slice(0,10)}}
  if(op==='announcements'){if(!caps.gameplay)fail('step_up_required');const state=this.community(b.token,{op:'admin'});return {items:(Array.isArray(state.publicItems)?state.publicItems as Row[]:[]).filter(p=>p.kind==='announcement'&&p.published===1&&Number(p.expires)>now).map(p=>({id:p.id,title:p.title,expires:p.expires})),deliveries:(Array.isArray(state.gameDeliveries)?state.gameDeliveries as Row[]:[]).slice(0,12)}}
  if(op==='announce'){if(!caps.gameplay||args.confirm!==true)fail('step_up_required');return this.community(b.token,{op:'game_enqueue',id:args.id,message:text(args.message,136),requestId:req})}
  if(op==='staff_chat'){if(args.body!==undefined){const body=text(args.body,240);this.messages.push({actor:a.id,body,at:now});this.audit(a.id,'game.staff_chat',session,{})}return {messages:this.messages.slice(-50).map(m=>({author:m.actor===a.id?'You':'Staff',body:m.body,at:m.at}))}}
  if(nativeActions.includes(String(op))||resourceActions.includes(String(op))){if(['teleport','bring','bring_return','freeze','unfreeze','heal','revive','spectate'].includes(String(op))&&!this.live(validSession(target)))fail('stale_session');if(!caps.gameplay||args.confirm!==true)fail('step_up_required');if(op==='world_set'){const int=(v:unknown,max:number)=>typeof v==='number'&&Number.isInteger(v)&&v>=0&&v<=max;if(!int(args.hour,23)||!int(args.minute,59)||typeof args.weather!=='string'||!['EXTRASUNNY','CLEAR','NEUTRAL','SMOG','FOGGY','OVERCAST','CLOUDS','CLEARING','RAIN','THUNDER','SNOW','BLIZZARD','SNOWLIGHT','XMAS','HALLOWEEN'].includes(args.weather)||typeof args.freezeTime!=='boolean'||typeof args.freezeWeather!=='boolean'||typeof args.blackout!=='boolean')fail('invalid_world_state')}const reason=text(args.reason);if(this.pending.size>=256)fail('operation_capacity');const id=randomUUID();this.audit(a.id,'game.accepted',target||session,{id,effect:op,reason,...(op==='world_set'?{hour:args.hour,minute:args.minute,weather:args.weather,freezeTime:args.freezeTime,freezeWeather:args.freezeWeather,blackout:args.blackout}:{})});this.pending.set(id,{actor:a.id,session,effect:String(op),target:target||session,expires:now+15000});return {status:'authorized',id}}
  return fail('unknown_game_operation')
 }
}
