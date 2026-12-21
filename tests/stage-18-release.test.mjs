import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, mkdir, writeFile, rm, symlink } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { checksums, canonicalTar, verifyPayload, sha256 } from '../release/artifact-integrity.mjs'
import { snapshot, auditGateEvidence } from '../release/candidate-audit.mjs'
async function fixture(fn){const root=await mkdtemp(join(tmpdir(),'nv-s18-'));try{await fn(root)}finally{await rm(root,{recursive:true,force:true})}}
test('canonical payload verification rejects changed binary, panel, manifest, archive and extra paths',()=>fixture(async root=>{
  const tree=join(root,'tree');await mkdir(tree); const names=['nodeveyr','panel.cjs']
  for(const name of names)await writeFile(join(tree,name),name)
  const sums=await checksums(tree,names);await writeFile(join(root,'SHA256SUMS'),sums);const tar=join(root,'nodeveyr-linux-amd64.tar');canonicalTar(tree,tar)
  await verifyPayload(root,names)
  for(const name of names){await writeFile(join(tree,name),'tampered');await assert.rejects(verifyPayload(root,names),/checksum mismatch/);await writeFile(join(tree,name),name)}
  await writeFile(join(root,'SHA256SUMS'),'');await assert.rejects(verifyPayload(root,names),/checksum mismatch/);await writeFile(join(root,'SHA256SUMS'),sums)
  await writeFile(tar,'tampered');await assert.rejects(verifyPayload(root,names),/archive differs/);canonicalTar(tree,tar)
  await writeFile(join(tree,'foreign'),'x');await assert.rejects(verifyPayload(root,names),/file set differs/);await rm(join(tree,'foreign'));await verifyPayload(root,names)
}))
test('source checkpoint is path-independent, content-bound and rejects symlinks',()=>fixture(async root=>{
  await mkdir(join(root,'a'));await mkdir(join(root,'b'));for(const d of ['a','b'])await writeFile(join(root,d,'main.ts'),'fixture')
  assert.deepEqual(await snapshot(join(root,'a')),await snapshot(join(root,'b')))
  const before=await snapshot(join(root,'a'));await writeFile(join(root,'a','main.ts'),'modified');assert.notEqual((await snapshot(join(root,'a'))).sha256,before.sha256)
  await symlink('main.ts',join(root,'a','link'));await assert.rejects(snapshot(join(root,'a')),/Special file/)
}))
test('candidate review rejects source-only, missing, mismatched, nonpassing and tampered evidence',()=>fixture(async root=>{
  const id='a'.repeat(64);const record={kind:'runtime-candidate',candidateSha256:id,gates:[]}
  await assert.rejects(auditGateEvidence(root,{...record,kind:'source-checkpoint'},id),/identity/)
  await assert.rejects(auditGateEvidence(root,record,id),/Missing/)
  for(let n=1;n<=4;n++){const evidence=`gate-${n}.md`;await writeFile(join(root,evidence),'synthetic evidence');record.gates.push({id:`G18.0${n}`,status:'PASS',candidateSha256:id,observedAt:'2026-12-16T08:00:00Z',evidence,evidenceSha256:sha256('synthetic evidence')})}
  assert.deepEqual(await auditGateEvidence(root,record,id),{evidenceConsistent:true,releaseReady:false,requiresIndependentReview:true})
  await assert.rejects(auditGateEvidence(root,record,'b'.repeat(64)),/identity/)
  record.gates[0].status='NOT_RUN';await assert.rejects(auditGateEvidence(root,record,id),/Unproven/);record.gates[0].status='PASS'
  await writeFile(join(root,'gate-1.md'),'tampered');await assert.rejects(auditGateEvidence(root,record,id),/digest mismatch/)
  await rm(join(root,'gate-1.md'));await assert.rejects(auditGateEvidence(root,record,id),/ENOENT/)
}))

test('package verify-only checks non-web files and final tar, not just asset hashes',()=>fixture(async root=>{
  const {spawnSync}=await import('node:child_process');const {fileURLToPath}=await import('node:url');const {cp}=await import('node:fs/promises')
  const project=fileURLToPath(new URL('../',import.meta.url));const dist=join(root,'apps/panel-web/dist');const tree=join(root,'payload/tree');await mkdir(dist,{recursive:true});await mkdir(join(tree,'public'),{recursive:true});await mkdir(join(root,'release'))
  for(const name of ['package-lock.json','release/toolchain.json'])await cp(join(project,name),join(root,name))
  const body='<html>fixture</html>';const asset=JSON.stringify({'index.html':sha256(body)})
  for(const path of [dist,join(tree,'public')]){await writeFile(join(path,'index.html'),body);await writeFile(join(path,'asset-manifest.json'),asset)}
  const names=['nodeveyr','panel.cjs','sbom.json','THIRD_PARTY_NOTICES.txt','public/index.html','public/asset-manifest.json'].sort()
  for(const name of names.filter(n=>!n.startsWith('public/')))await writeFile(join(tree,name),'synthetic '+name)
  await writeFile(join(root,'payload/SHA256SUMS'),await checksums(tree,names));canonicalTar(tree,join(root,'payload/nodeveyr-linux-amd64.tar'))
  const invoke=()=>spawnSync(process.execPath,[join(project,'release/package.mjs'),'payload/tree/nodeveyr','payload','unused','--verify-only'],{cwd:root,encoding:'utf8'})
  assert.equal(invoke().status,0);await writeFile(join(tree,'panel.cjs'),'corrupted');const result=invoke();assert.notEqual(result.status,0);assert.match(result.stderr,/checksum mismatch/)
}))

test('preflight distinguishes available local tools from release qualification',async()=>{
  const {assess}=await import('../release/stage18-preflight.mjs')
  const pins={node:'24.24.0',nodeModuleABI:'137',npm:'11.21.3',go:'1.26.12'}
  const facts={node:pins.node,abi:pins.nodeModuleABI,npm:pins.npm,go:'go'+pins.go,pinsOK:true,dockerOK:true,buildxOK:true,lua:'Lua 5.4.7'}
  const ready=assess(pins,facts);assert.equal(ready.localPrerequisitesReady,true);assert.equal(ready.releaseReady,false);assert.equal(ready.fullGatesPassed,0)
  for(const key of Object.keys(facts)){const blocked=assess(pins,{...facts,[key]:null});assert.equal(blocked.localPrerequisitesReady,false,key)}
})
test('file hashing refuses symbolic links and hardlinks',()=>fixture(async root=>{
  const {fileDigest}=await import('../release/artifact-integrity.mjs');const {link}=await import('node:fs/promises')
  await writeFile(join(root,'file'),'original');assert.equal(await fileDigest(join(root,'file')),sha256('original'))
  await symlink('file',join(root,'symlink'));await assert.rejects(fileDigest(join(root,'symlink')))
  await link(join(root,'file'),join(root,'hardlink'));await assert.rejects(fileDigest(join(root,'file')),/independent regular/)
}))
test('gate evidence cannot reuse a path or a symlinked evidence root',()=>fixture(async root=>{
  const dir=join(root,'evidence');await mkdir(dir);const id='c'.repeat(64);const record={kind:'runtime-candidate',candidateSha256:id,gates:[]}
  for(let n=1;n<=4;n++){const evidence=`gate-${n}.md`;await writeFile(join(dir,evidence),'synthetic '+n);record.gates.push({id:`G18.0${n}`,status:'PASS',candidateSha256:id,observedAt:'2026-12-16T08:00:00Z',evidence,evidenceSha256:sha256('synthetic '+n)})}
  await symlink(dir,join(root,'alias'));await assert.rejects(auditGateEvidence(join(root,'alias'),record,id),/real directory/)
  record.gates[1].evidence=record.gates[0].evidence;record.gates[1].evidenceSha256=record.gates[0].evidenceSha256
  await assert.rejects(auditGateEvidence(dir,record,id),/Reused gate evidence/)
}))

test('reproducibility runner rejects unequal source exports and duplicate builder names before Docker',()=>fixture(async root=>{
  const {spawnSync}=await import('node:child_process');const {fileURLToPath}=await import('node:url')
  const script=fileURLToPath(new URL('../release/reproduce-linux.sh',import.meta.url));const a=join(root,'a'),b=join(root,'b');await mkdir(a);await mkdir(b);await writeFile(join(a,'main'),'a');await writeFile(join(b,'main'),'b')
  const mismatch=spawnSync('bash',[script,a,b],{encoding:'utf8'});assert.equal(mismatch.status,2);assert.match(mismatch.stderr,/Source exports differ/)
  const duplicate=spawnSync('bash',[script,a,b,'same','same'],{encoding:'utf8'});assert.equal(duplicate.status,2);assert.match(duplicate.stderr,/distinct/)
}))

test('independent build handoff compares transferred payloads without granting release readiness',()=>fixture(async root=>{
  const {capture,compare}=await import('../release/stage18-build-evidence.mjs')
  const source=join(root,'source'),payload=join(root,'payload'),tree=join(payload,'tree')
  await mkdir(join(source,'release'),{recursive:true});await mkdir(join(tree,'public'),{recursive:true})
  await writeFile(join(source,'release/toolchain.json'),JSON.stringify({target:'linux/amd64',sourceDateEpoch:0}))
  const names=['nodeveyr','panel.cjs','sbom.json','THIRD_PARTY_NOTICES.txt','public/index.html','public/asset-manifest.json'].sort()
  for(const name of names)await writeFile(join(tree,name),'fixture '+name)
  const rebuild=async()=>{await writeFile(join(payload,'SHA256SUMS'),await checksums(tree,names));canonicalTar(tree,join(payload,'nodeveyr-linux-amd64.tar'))}
  await rebuild(); const revision='a'.repeat(40),run='123.1',a=join(root,'a'),b=join(root,'b'),c=join(root,'c'),d=join(root,'d')
  const expected=(await snapshot(source)).sha256
  await capture(source,payload,a,{revision,builder:'a',run});await capture(source,payload,b,{revision,builder:'b',run})
  const result=await compare(a,b,revision,expected,run)
  assert.equal(result.payloadReproduced,true);assert.equal(result.releaseReady,false);assert.equal(result.signatureVerified,false);assert.equal(result.independenceRequiresReview,true)
  await assert.rejects(compare(a,b,'b'.repeat(40),expected,run),/mismatch/)
  await assert.rejects(compare(a,b,revision,expected,'123.2'),/mismatch/)
  await assert.rejects(compare(a,a,revision,expected,run),/Duplicate builder/)
  await writeFile(join(tree,'panel.cjs'),'different valid build');await rebuild()
  await capture(source,payload,c,{revision,builder:'c',run});await assert.rejects(compare(a,c,revision,expected,run),/Non-reproducible/)
  await writeFile(join(tree,'panel.cjs'),'corrupted after package');await assert.rejects(capture(source,payload,d,{revision,builder:'d',run}),/checksum mismatch/)
  await writeFile(join(b,'nodeveyr-linux-amd64.tar'),'tampered transfer');await assert.rejects(compare(a,b,revision,expected,run),/digest mismatch/)
}))
