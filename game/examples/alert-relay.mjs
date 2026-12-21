// Reference adapter for an authorized third-party provider's documented server-side callback.
// This helper signs normalized evidence only; it does not subscribe to a proprietary service,
// perform moderation, or send network requests. The caller owns provider authentication.
import { createPrivateKey, sign } from 'node:crypto'
import { readFileSync, lstatSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
export function encodeAlert(event,privateKey){
 if(!event||typeof event!=='object'||Array.isArray(event)||Object.keys(event).some(k=>!['provider','event','at','category','confidence','summary','session'].includes(k)))throw new Error('invalid normalized event')
 const {provider,event:id,at,category,confidence,summary,session}=event
 if(!/^[a-z0-9][a-z0-9_-]{0,47}$/.test(provider)||!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$/.test(id)||!/^[a-z0-9][a-z0-9_-]{0,47}$/.test(category)||!Number.isSafeInteger(at)||!Number.isInteger(confidence)||confidence<0||confidence>100||typeof summary!=='string'||!summary.trim()||summary.length>500||/[\p{Cc}\p{Cf}]/u.test(summary)||/\b(?:license2?|discord|steam|fivem|ip):[a-z0-9:.]+/i.test(summary)||session!==undefined&&!/^[A-Za-z0-9_.-]{1,128}$/.test(session))throw new Error('invalid normalized event')
 const raw=JSON.stringify({schema:1,provider,event:id,at,category,confidence,summary,session});if(Buffer.byteLength(raw)>4096)throw new Error('event too large')
 const key=typeof privateKey==='string'||Buffer.isBuffer(privateKey)?createPrivateKey(privateKey):privateKey;if(key.asymmetricKeyType!=='ed25519')throw new Error('Ed25519 required')
 return {body:raw,headers:{'Content-Type':'application/json','X-NodeVeyr-Alert-Provider':provider,'X-NodeVeyr-Alert-Signature':sign(null,Buffer.from(raw),key).toString('hex')}}
}
if(process.argv[1]===fileURLToPath(import.meta.url)){
 const keyFile=process.argv[2];if(!keyFile)throw new Error('Usage: node alert-relay.mjs /private/relay-key.pem < normalized-event.json')
 const info=lstatSync(keyFile);if(!info.isFile()||(info.mode&0o077)!==0||info.uid!==process.getuid()||info.size>16384)throw new Error('private owner-only key file required')
 const raw=readFileSync(0,'utf8');if(Buffer.byteLength(raw)>4096)throw new Error('event too large');const out=encodeAlert(JSON.parse(raw),readFileSync(keyFile));process.stdout.write(JSON.stringify(out)+'\n')
}
