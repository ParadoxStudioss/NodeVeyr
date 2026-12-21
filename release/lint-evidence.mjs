// Historical manifest structural/integrity lint only; not release certification.
import { readFile, lstat } from 'node:fs/promises'
import { dirname, isAbsolute, resolve, join } from 'node:path'
import { fileDigest } from './artifact-integrity.mjs'
import { pathToFileURL } from 'node:url'
const states = new Set(['PASS', 'FAIL', 'NOT_RUN', 'BLOCKED_EXTERNAL', 'SKIPPED'])
const digest = /^[a-f0-9]{64}$/
export async function lintEvidence(path) {
  const directory = dirname(resolve(path))
  if (!(await lstat(directory)).isDirectory()) throw Error('Evidence directory is not a real directory')
  await fileDigest(path)
  const manifest = JSON.parse(await readFile(path, 'utf8'))
  const unique = new Set()
  if (manifest.version !== 1 || typeof manifest.stage !== 'string' || !Array.isArray(manifest.gates) || !manifest.gates.length) throw Error('Invalid evidence manifest')
  for (const gate of manifest.gates) {
    if (!gate || typeof gate.id !== 'string' || !/^[A-Z][A-Z0-9.]+$/.test(gate.id) || unique.has(gate.id) || !states.has(gate.status) || typeof gate.evidence !== 'string' || !gate.evidence.length || isAbsolute(gate.evidence) || /[\\\r\n\0]/.test(gate.evidence)) throw Error('Invalid or duplicate gate entry')
    unique.add(gate.id)
    const segments = gate.evidence.split('/')
    if (segments.some(s => !s || s === '.' || s === '..')) throw Error('Evidence path falls outside the stage directory or is not canonical')
    let report = directory
    for (const segment of segments.slice(0,-1)) {
      report = join(report,segment)
      if (!(await lstat(report)).isDirectory()) throw Error('Evidence parent is not a real directory')
    }
    report=join(report,segments.at(-1))
    const actual=await fileDigest(report)
    if (gate.evidenceSha256 !== undefined && (!digest.test(gate.evidenceSha256) || gate.evidenceSha256 !== actual)) throw Error('Evidence digest mismatch: '+gate.id)
    if (gate.status === 'PASS' && (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(gate.observedAt??'') || !Number.isFinite(Date.parse(gate.observedAt)) || !digest.test(gate.candidateSha256??''))) throw Error('Passed gate is missing its valid UTC time or candidate digest')
  }
  return {structurallyValid:true,releaseReady:false,gates:unique.size}
}
if (process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  if (!process.argv[2]) throw Error('Supply an evidence manifest path')
  await lintEvidence(process.argv[2])
}
