import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'

const blocked = [/\b(?:ghp_|github_pat_)[a-zA-Z0-9_]{24,}\b/, /-----BEGIN [A-Z ]*PRIVATE KEY-----/, /\bAKIA[0-9A-Z]{16}\b/]
function check(directory) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name)
    if (entry.isDirectory() && !['dist', 'node_modules'].includes(entry.name)) check(path)
    if (!entry.isFile() || entry.name === 'check-source.mjs') continue
    if (/^(?:\.env(?:\..*)?|.*\.(?:pem|key|sqlite))$/i.test(entry.name)) throw new Error('Protected source filename: ' + path)
    if (!/\.(?:mjs|cjs|js|lua|ts|tsx|go|sh|json|yaml|yml|html|css)$/.test(path)) continue
    if (blocked.some(pattern => pattern.test(readFileSync(path, 'utf8')))) throw new Error('Possible credential in ' + path)
  }
}
for (const directory of ['.github', 'apps', 'cmd', 'docs', 'game', 'images', 'installer', 'internal', 'packages', 'release', 'tests']) check(directory)
