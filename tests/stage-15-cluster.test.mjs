import test from 'node:test'
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import {SetupStore} from '../apps/panel-api/src/setup-store.ts'

test('Cluster owner membership administration uses Guard, recent MFA and replay rejection',t=>{
 let now=1760000000000;const s=new SetupStore(':memory:',()=>now);t.after(()=>s.close());
 const session=s.claimOwner(s.issueClaim().token,{username:'fixture',timezone:'UTC',passwordVerifier:'fixture'});
 s.enrollmentSecret(session,()=>Buffer.from('fixture'));const token=s.confirmEnrollment(session,()=>10).session;
 const req=action=>({action,operationId:randomUUID(),fingerprint:'a'.repeat(64)});
 assert.equal(s.admitCluster('0'.repeat(64),req('create')),'unauthorized');const create=req('create');assert.equal(s.admitCluster(token,create),'admitted');assert.notEqual(s.admitCluster(token,create),'admitted');
 for(const a of ['invite','join','reset-identity','queue','approve-command','policy','mapping','console-sharing','rollout','resume-rollout','rotate-key','batch','retry-batch','grant'])assert.equal(s.admitCluster(token,req(a)),'admitted');
 assert.equal(s.admitCluster(token,req('remote-console')),'denied');assert.equal(s.clusterCommit(token),true);
 now+=6*60000;assert.equal(s.clusterCommit(token),false);assert.equal(s.clusterCommit(token,true),true);assert.equal(s.admitCluster(token,req('invite')),'step_up_required');assert.equal(s.admitCluster(token,req('join')),'step_up_required');assert.equal(s.admitCluster(token,req('reset-identity')),'step_up_required');
 for(const a of ['revoke','leave','cancel-invites','revoke-grant','cancel-command','pause-rollout','hold-rollout','cancel-batch'])assert.equal(s.admitCluster(token,req(a)),'admitted');
 now+=60*60000;assert.equal(s.clusterCommit(token,true),false);assert.equal(s.admitCluster(token,req('revoke')),'unauthorized');
})

test('Mapped staff permissions intersect local role and expire across partition',async t=>{
 const {mkdtempSync,mkdirSync,writeFileSync,rmSync}=await import('node:fs');const {tmpdir}=await import('node:os');const {join}=await import('node:path');const {clusterStaffScope}=await import('../apps/panel-api/src/cluster-scope.ts');const root=mkdtempSync(join(tmpdir(),'nv-cluster-scope-'));t.after(()=>rmSync(root,{recursive:true,force:true}));const dir=join(root,'state','cluster');mkdirSync(dir,{recursive:true,mode:0o700});const instance='fixture',staff=randomUUID(),subject='a'.repeat(32),node='b'.repeat(32),cluster='c'.repeat(32),now=1760000000000,sec=now/1000;writeFileSync(join(dir,'membership.json'),JSON.stringify({installation:instance,role:'member',node,cluster}),{mode:0o600});const document={node,cluster,mappings:[{staff,subject}],lastSync:sec,policyUntil:sec+30,policy:{rules:[{kind:'staff',subject,expires:sec+60,permissions:['moderation.propose','moderation.approve']},{kind:'staff',subject,expires:sec+60,permissions:['moderation.propose']}]}};writeFileSync(join(dir,'control.json'),JSON.stringify(document),{mode:0o600});const local=['moderation.propose','community.read'];assert.deepEqual(clusterStaffScope(root,instance,staff,local,now),['moderation.propose']);assert.deepEqual(clusterStaffScope(root,instance,staff,local,now+31000),[]);assert.deepEqual(clusterStaffScope(root,instance,randomUUID(),local,now+31000),local);assert.deepEqual(clusterStaffScope(root,'wrong',staff,local,now),[])
})
