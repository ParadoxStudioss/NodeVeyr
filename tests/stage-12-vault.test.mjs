import test from 'node:test'
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import {SetupStore} from '../apps/panel-api/src/setup-store.ts'
test('Vault owner MFA, operation replay and commit revalidation',t=>{
 let now=1760000000000;const s=new SetupStore(':memory:',()=>now);t.after(()=>s.close());
 const session=s.claimOwner(s.issueClaim().token,{username:'fixture',timezone:'UTC',passwordVerifier:'fixture'});
 s.enrollmentSecret(session,()=>Buffer.from('fixture'));const token=s.confirmEnrollment(session,()=>10).session;
 const req={action:'create',operationId:randomUUID(),fingerprint:'a'.repeat(64)};
 assert.equal(s.admitVault('0'.repeat(64),req),'unauthorized');
 assert.equal(s.admitVault(token,req),'admitted');assert.notEqual(s.admitVault(token,req),'admitted');
 assert.equal(s.vaultCommit(token),true);assert.equal(s.vaultCommit('0'.repeat(64)),false);
 now+=3600000;assert.equal(s.vaultCommit(token),false);assert.notEqual(s.admitVault(token,{...req,operationId:randomUUID()}),'admitted');
})
