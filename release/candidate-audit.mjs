// Source checkpoint identity and independent-review preflight. Never writes a release-ready record.
import { inventory, checksums, sha256, fileDigest } from './artifact-integrity.mjs'
import { readFile, writeFile, lstat } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
const digestPattern=/^[a-f0-9]{64}$/
export async function snapshot(root) {
  const files=await inventory(root,name=>name.split('/').some(p=>['.git','node_modules','dist','out','evidence'].includes(p)))
  const manifest=await checksums(root,files)
  return {format:1,kind:'source-checkpoint',sha256:sha256(manifest),files:files.length,manifest}
}
// All four Stage 18 gates must bind to the exact runtime artifact, not a source digest.
// This only checks evidence consistency: independent trust and Stage 19/20 decision remain mandatory.
export async function auditGateEvidence(root, record, expectedRuntimeSha256) {
  if (!digestPattern.test(expectedRuntimeSha256??'') || record?.kind!=='runtime-candidate' || record.candidateSha256!==expectedRuntimeSha256) throw Error('Runtime candidate identity mismatch or unavailable')
  if (!Array.isArray(record.gates)||record.gates.length!==4) throw Error('Missing Stage 18 gate evidence')
  if (!(await lstat(root)).isDirectory()) throw Error('Evidence root must be a real directory')
  const seen=new Set(), paths=new Set()
  for (const g of record.gates) {
    if (!/^G18\.0[1-4]$/.test(g.id)||seen.has(g.id)||g.status!=='PASS'||g.candidateSha256!==expectedRuntimeSha256||!digestPattern.test(g.evidenceSha256??'')||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(g.observedAt??'')||!Number.isFinite(Date.parse(g.observedAt))) throw Error('Unproven, duplicate or mismatched gate: '+g.id)
    seen.add(g.id)
    if (!/^[A-Za-z0-9_-]+\.md$/.test(g.evidence??'')) throw Error('Invalid evidence path')
    if (paths.has(g.evidence)) throw Error('Reused gate evidence path: '+g.evidence)
    paths.add(g.evidence)
    if (await fileDigest(join(root,g.evidence))!==g.evidenceSha256) throw Error('Evidence digest mismatch: '+g.id)
  }
  return {evidenceConsistent:true,releaseReady:false,requiresIndependentReview:true}
}
if (process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  const [mode,root,record,expected]=process.argv.slice(2)
  if (mode==='snapshot' && root && record) {
    const result=await snapshot(resolve(root)); await writeFile(record,JSON.stringify(result,null,2)+'\n',{flag:'wx'}); console.log(result.sha256)
  } else if (mode==='verify' && root && record) {
    const actual=await snapshot(resolve(root)); const saved=JSON.parse(await readFile(record,'utf8'))
    if (JSON.stringify(actual)!==JSON.stringify(saved)) throw Error('Source checkpoint identity mismatch')
    console.log('Source checkpoint matches; not a runtime release certification')
  } else if (mode==='audit-gates' && root && record && expected) {
    console.log(JSON.stringify(await auditGateEvidence(resolve(root),JSON.parse(await readFile(record,'utf8')),expected)))
  } else throw Error('Usage: candidate-audit.mjs snapshot|verify <source root> <manifest.json> OR audit-gates <evidence root> <record.json> <runtime sha256>')
}
