// Unsigned reproducibility evidence only. Never certifies signer trust or release readiness.
import { readFile, writeFile, copyFile, mkdir } from 'node:fs/promises'
import { resolve, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { snapshot } from './candidate-audit.mjs'
import { fileDigest, inventory, verifyPayload } from './artifact-integrity.mjs'
const digest = /^[a-f0-9]{64}$/
const revisionPattern = /^[a-f0-9]{40,64}$/
const label = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/
const files = ['SHA256SUMS', 'nodeveyr-linux-amd64.tar']
const receiptName = 'build-receipt.json'
export async function capture(source, payload, output, {revision, builder, run}) {
  if (!revisionPattern.test(revision) || !label.test(builder) || !label.test(run)) throw Error('Invalid build identity')
  const sourceIdentity = await snapshot(source)
  const pins = JSON.parse(await readFile(join(source,'release/toolchain.json'),'utf8'))
  if (pins.target !== 'linux/amd64' || pins.sourceDateEpoch !== 0) throw Error('Unexpected release target or epoch')
  const names = await inventory(join(payload,'tree'))
  await verifyPayload(payload,names,pins.sourceDateEpoch)
  for (const required of ['nodeveyr','panel.cjs','sbom.json','THIRD_PARTY_NOTICES.txt','public/index.html','public/asset-manifest.json']) if (!names.includes(required)) throw Error('Missing required payload file: '+required)
  await mkdir(output,{mode:0o700})
  const hashes = {}
  for (const name of files) {
    const expected = await fileDigest(join(payload,name))
    await copyFile(join(payload,name),join(output,name))
    const actual = await fileDigest(join(output,name))
    if (expected !== actual) throw Error('Payload changed during transfer: '+name)
    hashes[name] = actual
  }
  const record = {format:1,kind:'unsigned-build',revision,builder,run,sourceSha256:sourceIdentity.sha256,target:pins.target,hashes}
  await writeFile(join(output,receiptName),JSON.stringify(record,null,2)+'\n',{flag:'wx'})
  return record
}
async function readReceipt(root) {
  if (JSON.stringify(await inventory(root))!==JSON.stringify([...files,receiptName].sort())) throw Error('Unexpected build evidence file set')
  await fileDigest(join(root,receiptName))
  const r=JSON.parse(await readFile(join(root,receiptName),'utf8'))
  if (r?.format!==1 || r.kind!=='unsigned-build'||!revisionPattern.test(r.revision??'')||!label.test(r.builder??'')||!label.test(r.run??'')||!digest.test(r.sourceSha256??'')||r.target!=='linux/amd64'||!r.hashes||Object.keys(r.hashes).length!==files.length) throw Error('Invalid build receipt')
  for (const name of files) if (!digest.test(r.hashes[name]??'') || await fileDigest(join(root,name))!==r.hashes[name]) throw Error('Transferred artifact digest mismatch: '+name)
  return r
}
export async function compare(first, second, expectedRevision, expectedSource, expectedRun) {
  if (!revisionPattern.test(expectedRevision??'')||!digest.test(expectedSource??'')||!label.test(expectedRun??'')) throw Error('Independent expected identity required')
  const a=await readReceipt(first),b=await readReceipt(second)
  if (a.builder===b.builder) throw Error('Duplicate builder identity')
  for(const r of [a,b]) if(r.revision!==expectedRevision||r.sourceSha256!==expectedSource||r.run!==expectedRun) throw Error('Source revision or run mismatch')
  for(const name of files) if(a.hashes[name]!==b.hashes[name]) throw Error('Non-reproducible payload: '+name)
  return {format:1,kind:'unsigned-reproducibility',revision:expectedRevision,sourceSha256:expectedSource,run:expectedRun,builders:[a.builder,b.builder],runtimeSha256:a.hashes['nodeveyr-linux-amd64.tar'],payloadReproduced:true,independenceRequiresReview:true,signatureVerified:false,releaseReady:false}
}
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href){
  const [mode,a,b,c,d,e,f]=process.argv.slice(2)
  if(mode==='capture'&&[a,b,c,d,e,f].every(Boolean)) console.log(JSON.stringify(await capture(resolve(a),resolve(b),resolve(c),{revision:d,builder:e,run:f}),null,2))
  else if(mode==='compare'&&[a,b,c,d,e].every(Boolean)) console.log(JSON.stringify(await compare(resolve(a),resolve(b),c,d,e),null,2))
  else throw Error('Usage: capture <source> <payload> <output> <revision> <builder> <run> | compare <a> <b> <expected revision> <expected source SHA256> <expected run>')
}
