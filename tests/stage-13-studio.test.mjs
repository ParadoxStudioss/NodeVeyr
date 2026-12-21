import test from 'node:test'
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import {SetupStore} from '../apps/panel-api/src/setup-store.ts'
test('Studio owner-only read and recent-MFA write, replay and revocation',t=>{
 let now=1760000000000;const s=new SetupStore(':memory:',()=>now);t.after(()=>s.close());
 const session=s.claimOwner(s.issueClaim().token,{username:'fixture',timezone:'UTC',passwordVerifier:'fixture'});
 s.enrollmentSecret(session,()=>Buffer.from('fixture'));const token=s.confirmEnrollment(session,()=>10).session;
 const req={action:'write',operationId:randomUUID(),fingerprint:'a'.repeat(64)};
 assert.equal(s.studioRead('0'.repeat(64)),false);assert.equal(s.studioRead(token),true);
 assert.equal(s.admitStudio('0'.repeat(64),req),'unauthorized');assert.equal(s.admitStudio(token,req),'admitted');assert.notEqual(s.admitStudio(token,req),'admitted');assert.equal(s.studioCommit(token),true);
 now+=3600000;assert.equal(s.studioCommit(token),false);assert.notEqual(s.admitStudio(token,{...req,operationId:randomUUID()}),'admitted');
})
