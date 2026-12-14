import { DatabaseSync } from 'node:sqlite'
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8')
const pins = JSON.parse(read('release/toolchain.json'))
const pkg = JSON.parse(read('package.json'))
const fail = message => { throw new Error(message) }
const sha256 = content => createHash('sha256').update(content).digest('hex')

if (process.versions.node !== pins.node || process.versions.modules !== pins.nodeModuleABI || pkg.engines.node !== pins.node) fail('Node version or ABI differs from pin')
const database = new DatabaseSync(':memory:')
const { version } = database.prepare('SELECT sqlite_version() AS version').get()
database.close()
if (version !== pins.sqlite) fail('Linked SQLite differs from pin')
if (pkg.packageManager !== 'npm@' + pins.npm || pkg.engines.npm !== pins.npm) fail('npm manifest differs from pin')
const npm = process.env.npm_execpath
if (npm && execFileSync(process.execPath, [npm, '--version'], { cwd: root, encoding: 'utf8' }).trim() !== pins.npm) fail('npm executable differs from pin')
if (sha256(read('package-lock.json').replaceAll('\r\n', '\n')) !== pins.npmLockSha256) fail('npm lock differs from reviewed checksum')
if (!read('go.mod').split(/\r?\n/).includes('toolchain go' + pins.go)) fail('Go manifest differs from pin')
const images = [...read('images/runtime/Dockerfile').matchAll(/^FROM --platform=linux\/amd64 (\S+)/gm)].map(match => match[1])
if (JSON.stringify(images) !== JSON.stringify([pins.goImage, pins.nodeImage, pins.nodeImage])) fail('Image digests differ from pins')
if (pins.target !== 'linux/amd64' || pins.sourceDateEpoch !== 0) fail('Packaging platform or epoch differs from policy')
