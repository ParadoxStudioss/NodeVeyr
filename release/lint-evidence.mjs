import { readFileSync, statSync } from 'node:fs'
import { dirname, isAbsolute, relative, resolve } from 'node:path'

const path = process.argv[2]
if (!path) throw new Error('Supply an evidence manifest path')
const manifest = JSON.parse(readFileSync(path, 'utf8'))
const states = new Set(['PASS', 'FAIL', 'NOT_RUN', 'BLOCKED_EXTERNAL', 'SKIPPED'])
const unique = new Set()
if (manifest.version !== 1 || typeof manifest.stage !== 'string' || !Array.isArray(manifest.gates) || !manifest.gates.length) {
  throw new Error('Invalid evidence manifest')
}
for (const gate of manifest.gates) {
  if (typeof gate.id !== 'string' || !/^[A-Z][A-Z0-9.]+$/.test(gate.id) || unique.has(gate.id) ||
      !states.has(gate.status) || typeof gate.evidence !== 'string' || !gate.evidence.length || isAbsolute(gate.evidence)) {
    throw new Error('Invalid or duplicate gate entry')
  }
  unique.add(gate.id)
  const directory = dirname(resolve(path))
  const report = resolve(directory, gate.evidence)
  const location = relative(directory, report)
  if (location.startsWith('..') || !statSync(report).isFile()) throw new Error('Evidence path falls outside the stage directory')
  if (gate.status === 'PASS' && (!gate.observedAt || !/^[a-f0-9]{64}$/.test(gate.candidateSha256 ?? ''))) {
    throw new Error('Passed gate is missing its UTC time or candidate digest')
  }
}
