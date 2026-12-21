import { createHash, createPublicKey, randomUUID, verify } from 'node:crypto'
import type { DatabaseSync } from 'node:sqlite'
import { DomainError, type Actor } from './moderation.ts'

export const alertMigration = `
CREATE TABLE nv_alert_provider (id TEXT PRIMARY KEY, public_key TEXT NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), updated INTEGER NOT NULL) STRICT;
CREATE TABLE nv_alert (provider TEXT NOT NULL, event TEXT NOT NULL, digest TEXT NOT NULL, at INTEGER NOT NULL, received INTEGER NOT NULL, category TEXT NOT NULL, confidence INTEGER NOT NULL, summary TEXT NOT NULL, session TEXT, player TEXT, case_id TEXT, state TEXT NOT NULL, PRIMARY KEY(provider,event)) STRICT;
CREATE INDEX nv_alert_received ON nv_alert(received);
CREATE TABLE nv_world_action (id TEXT PRIMARY KEY, actor TEXT NOT NULL, reason TEXT NOT NULL, at INTEGER NOT NULL) STRICT;
`
const deny=(code:string):never=>{throw new DomainError(code)}
const providerID=/^[a-z0-9][a-z0-9_-]{0,47}$/
const eventID=/^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$/
const sessionID=/^[A-Za-z0-9_.-]{1,128}$/
const publicKey=/^[0-9a-f]{64}$/
const signature=/^[0-9a-f]{128}$/
const stringField=(v:unknown,re:RegExp)=>typeof v==='string'&&re.test(v)?v:deny('invalid_alert_field')
const summaryField=(v:unknown)=>typeof v==='string'&&v.trim()&&v.length<=500&&!/[\p{Cc}\p{Cf}]/u.test(v)&&!/\b(?:license2?|discord|steam|fivem|ip):[a-z0-9:.]+/i.test(v)?v.trim():deny('invalid_alert_summary')
export class AlertBridge {
 constructor(readonly db:DatabaseSync, readonly clock:()=>number=Date.now){}
 admin(actor:Actor,input:Record<string,unknown>){
  if(!actor.owner)deny('forbidden')
  const now=this.clock()
  if(input.op==='list')return {providers:this.db.prepare('SELECT id,public_key,enabled,updated FROM nv_alert_provider ORDER BY id').all(),alerts:this.db.prepare('SELECT provider,event,at,received,category,confidence,summary,session,player,case_id,state FROM nv_alert ORDER BY received DESC LIMIT 100').all()}
  if(!actor.recent)deny('step_up_required')
  if(input.op==='configure'){
   const id=stringField(input.provider,providerID),key=stringField(input.publicKey,publicKey)
   if(typeof input.enabled!=='boolean'||input.confirmed!==true)deny('confirmation_required')
   if(!this.db.prepare('SELECT id FROM nv_alert_provider WHERE id=?').get(id)&&Number(this.db.prepare('SELECT count(*) n FROM nv_alert_provider').get()?.n)>=8)deny('provider_quota')
   this.db.prepare('INSERT INTO nv_alert_provider VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET public_key=excluded.public_key,enabled=excluded.enabled,updated=excluded.updated').run(id,key,Number(input.enabled),now)
   this.audit(actor.id,'alert.provider',id,{enabled:input.enabled});return {status:'configured'}
  }
  if(input.op==='dismiss'){
   const p=stringField(input.provider,providerID),e=stringField(input.event,eventID),reason=summaryField(input.reason)
   const updated=this.db.prepare("UPDATE nv_alert SET state='dismissed' WHERE provider=? AND event=? AND state='review'").run(p,e)
   if(updated.changes!==1)deny('unknown_alert');this.audit(actor.id,'alert.dismiss',p+':'+e,{reason});return {status:'dismissed'}
  }
  if(input.op==='retention'){
   if(this.db.prepare('SELECT legal_hold FROM setup_privacy_policy WHERE singleton=1').get()?.legal_hold===1)deny('retention_hold')
   const cutoff=now-30*86400000
   const result=this.db.prepare("DELETE FROM nv_alert WHERE received<? AND (case_id IS NULL OR NOT EXISTS(SELECT 1 FROM cv_case WHERE id=case_id AND state!='closed'))").run(cutoff)
   this.db.prepare('DELETE FROM nv_world_action WHERE at<?').run(cutoff);this.audit(actor.id,'alert.retention','local',{removed:Number(result.changes)});return {removed:Number(result.changes)}
  }
  return deny('unknown_operation')
 }
 private audit(actor:string,kind:string,target:string,detail:unknown){this.db.prepare('INSERT INTO nv_event(actor,kind,target,at,detail) VALUES(?,?,?,?,?)').run(actor,kind,target,this.clock(),JSON.stringify(detail))}
 intake(input:Record<string,unknown>){
  const raw=input.raw,sig=input.signature,provider=stringField(input.provider,providerID)
  if(typeof raw!=='string'||Buffer.byteLength(raw)>4096||typeof sig!=='string'||!signature.test(sig))return deny('invalid_alert_signature')
  const config=this.db.prepare('SELECT public_key,enabled FROM nv_alert_provider WHERE id=?').get(provider)
  if(!config||config.enabled!==1)return deny('invalid_alert_signature')
  const key=createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),Buffer.from(String(config.public_key),'hex')]),format:'der',type:'spki'})
  if(!verify(null,Buffer.from(raw,'utf8'),key,Buffer.from(sig,'hex')))return deny('invalid_alert_signature')
  let parsed:unknown;try{parsed=JSON.parse(raw)}catch{return deny('invalid_alert_payload')}
  if(!parsed||typeof parsed!=='object'||Array.isArray(parsed))return deny('invalid_alert_payload')
  const p=parsed as Record<string,unknown>
  if(Object.keys(p).some(k=>!['schema','provider','event','at','category','confidence','summary','session'].includes(k))||p.schema!==1||p.provider!==provider)return deny('invalid_alert_payload')
  const event=stringField(p.event,eventID),category=stringField(p.category,providerID),summary=summaryField(p.summary),now=this.clock()
  if(typeof p.at!=='number'||!Number.isSafeInteger(p.at)||Math.abs(now-p.at)>120000||typeof p.confidence!=='number'||!Number.isSafeInteger(p.confidence)||p.confidence<0||p.confidence>100)return deny('invalid_alert_payload')
  const session=p.session===undefined?null:stringField(p.session,sessionID)
  const digest=createHash('sha256').update(raw).digest('hex')
  const old=this.db.prepare('SELECT digest,case_id,state FROM nv_alert WHERE provider=? AND event=?').get(provider,event)
  if(old){if(old.digest!==digest)return deny('alert_id_conflict');return {status:'duplicate',caseId:old.case_id}}
  if(Number(this.db.prepare('SELECT count(*) n FROM nv_alert').get()?.n)>=10000)return deny('alert_quota')
  // The Core independently checks the exact opaque session against the live roster.
  const subject=session&&input.liveSession===session?this.db.prepare(`SELECT p.id FROM nv_session s JOIN nv_player p ON p.person=s.person WHERE s.id=? AND s.ended IS NULL AND s.interrupted=0 AND s.generation>0 AND s.last_seen>=?`).get(session,now-10000):undefined
  const player=subject?String(subject.id):null,caseId=player?randomUUID():null
  if(caseId&&player){
   this.db.prepare("INSERT INTO cv_case VALUES(?,?, 'report',?,?,'open',NULL,1,?,?,NULL,NULL,?)").run(caseId,'alert:'+provider,player,'Anti-cheat alert: '+category,now,now,digest)
   this.db.prepare("INSERT INTO cv_message VALUES(?,?,?,'staff',?,NULL,?)").run(randomUUID(),caseId,'alert:'+provider,`Unverified provider alert (${p.confidence}% provider confidence): ${summary}`,now)
  }
  this.db.prepare("INSERT INTO nv_alert VALUES(?,?,?,?,?,?,?,?,?,?,?,'review')").run(provider,event,digest,p.at,now,category,p.confidence,summary,player?session:null,player,caseId)
  this.audit('alert:'+provider,'alert.received',provider+':'+event,{linked:!!caseId,confidence:p.confidence});return {status:'review',caseId}
 }
 erasePlayer(player:string){this.db.prepare('DELETE FROM nv_alert WHERE player=?').run(player)}
}
