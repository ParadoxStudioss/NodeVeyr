import test from 'node:test'
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import {SetupStore} from '../apps/panel-api/src/setup-store.ts'

test('Intelligence owner, recent MFA, replay and emergency revocation',t=>{
 let now=1760000000000;const s=new SetupStore(':memory:',()=>now);t.after(()=>s.close());
 const session=s.claimOwner(s.issueClaim().token,{username:'fixture',timezone:'UTC',passwordVerifier:'fixture'});
 s.enrollmentSecret(session,()=>Buffer.from('fixture'));const token=s.confirmEnrollment(session,()=>10).session;
 const req={action:'thresholds',operationId:randomUUID(),fingerprint:'a'.repeat(64)};
 assert.equal(s.admitIntelligence('0'.repeat(64),req),'unauthorized');assert.equal(s.admitIntelligence(token,req),'admitted');assert.notEqual(s.admitIntelligence(token,req),'admitted');assert.equal(s.intelligenceCommit(token),true);
 assert.equal(s.admitIntelligence(token,{...req,action:'run-approve',operationId:randomUUID()}),'admitted');
 assert.equal(s.admitIntelligence(token,{...req,action:'shell.exec',operationId:randomUUID()}),'denied');
 now+=6*60000;assert.equal(s.intelligenceCommit(token),false);assert.equal(s.intelligenceCommit(token,true),true);assert.equal(s.admitIntelligence(token,{...req,operationId:randomUUID()}),'step_up_required');assert.equal(s.admitIntelligence(token,{...req,action:'revoke-ai',operationId:randomUUID()}),'admitted');assert.equal(s.admitIntelligence(token,{...req,action:'run-approve',operationId:randomUUID()}),'step_up_required');
 now+=60*60000;assert.equal(s.intelligenceCommit(token,true),false);assert.equal(s.admitIntelligence(token,{...req,action:'revoke-ai',operationId:randomUUID()}),'unauthorized');
})
