import test from 'node:test'
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import {SetupStore} from '../apps/panel-api/src/setup-store.ts'
import {ConnectClient} from '../packages/sdk/connect.mjs'
import {routes} from '../packages/sdk/connect-routes.mjs'
import {readFileSync} from 'node:fs'
test('Connect uses separate owner-only Guard policy, MFA and idempotent admission',t=>{
 let now=1760000000000;const s=new SetupStore(':memory:',()=>now);t.after(()=>s.close());const session=s.claimOwner(s.issueClaim().token,{username:'fixture',timezone:'UTC',passwordVerifier:'fixture'});s.enrollmentSecret(session,()=>Buffer.from('fixture'));const token=s.confirmEnrollment(session,()=>10).session;
 const req=action=>({action,operationId:randomUUID(),fingerprint:'a'.repeat(64)});
 assert.equal(s.admitConnect('0'.repeat(64),req('issue')),'unauthorized');const first=req('issue');assert.equal(s.admitConnect(token,first),'admitted');assert.notEqual(s.admitConnect(token,first),'admitted');for(const a of ['hook-enable','catalog','catalog-fetch','catalog-install','install','enable','rollback','remove','run','provider-read','peer-read'])assert.equal(s.admitConnect(token,req(a)),'admitted');assert.equal(s.admitConnect(token,req('console')),'denied');assert.equal(s.connectCommit(token),true);now+=6*60000;assert.equal(s.connectCommit(token),false);assert.equal(s.connectCommit(token,true),true);assert.equal(s.admitConnect(token,req('issue')),'step_up_required');for(const a of ['revoke','hook-disable','disable'])assert.equal(s.admitConnect(token,req(a)),'admitted');now+=60*60000;assert.equal(s.connectCommit(token,true),false)
})
test('Generated SDK binds credentials to the approved origin, route and server',async()=>{
 const schema=JSON.parse(readFileSync(new URL('../internal/connect/openapi.json',import.meta.url)));assert.deepEqual(routes,Object.fromEntries(Object.entries(schema.paths).map(([p,v])=>[v.get.operationId,p])));let captured;const c=new ConnectClient({origin:'https://example.invalid',server:'fixture',token:'nv1_fixture',fetcher:async(u,opts)=>{captured={u:String(u),opts};return new Response(JSON.stringify({version:1}),{status:200})}});assert.deepEqual(await c.health(),{version:1});assert.equal(captured.u,'https://example.invalid/connect/v1/health?server=fixture');assert.equal(captured.opts.redirect,'error');assert.equal(captured.opts.headers.Authorization,'Bearer nv1_fixture');await assert.rejects(c.request('https://elsewhere.invalid'));await assert.rejects(c.request('health',{server:'other'}));assert.throws(()=>new ConnectClient({origin:'http://example.invalid',server:'fixture',token:'nv1_fixture'}));let ws;class FixtureWS{constructor(url,options){ws={url:String(url),options}}}c.stream(FixtureWS,4,10);assert.equal(ws.url,'wss://example.invalid/connect/v1/stream?server=fixture&after=4&limit=10');assert.equal(ws.options.followRedirects,false);assert.equal(ws.options.headers.Authorization,'Bearer nv1_fixture')
})
