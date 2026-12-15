import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { chmod, copyFile, lstat, mkdir, readFile, readdir, writeFile } from 'node:fs/promises'
import { basename, join } from 'node:path'

const [binary, destination, goLicense, xzLicense] = process.argv.slice(2)
if (!binary || !destination) throw new Error('Usage: package.mjs <Go binary> <output directory> [<Go license> <XZ license>] [--verify-only]')
const tree = join(destination, 'tree')
const web = 'apps/panel-web/dist'
const lock = JSON.parse(await readFile('package-lock.json', 'utf8'))
const pins = JSON.parse(await readFile('release/toolchain.json', 'utf8'))
const assets = JSON.parse(await readFile(join(web, 'asset-manifest.json'), 'utf8'))
const approved = Object.keys(assets).sort()
if (!approved.includes('index.html') || approved.some(name => !/^(?:index\.html|assets\/[a-zA-Z0-9._-]+\.(?:js|css|svg|ico))$/.test(name))) {
  throw new Error('Web build emitted an unexpected path')
}
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')
const external = Object.entries(lock.packages).filter(([path, item]) => path.startsWith('node_modules/') && !item.dev && !item.link)
const metadata = ['nodeveyr', 'panel.cjs', 'sbom.json', 'THIRD_PARTY_NOTICES.txt']
const payload = [...metadata, 'public/asset-manifest.json', ...approved.map(name => 'public/' + name)].sort()

async function list(directory, prefix = '') {
  const paths = []
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const name = prefix + entry.name
    if (entry.isFile()) paths.push(name)
    else if (entry.isDirectory()) paths.push(...await list(join(directory, entry.name), name + '/'))
    else throw new Error('Refusing to package a special file: ' + name)
  }
  return paths.sort()
}
function assertFileSet(actual, expected) {
  if (actual.join('\n') !== expected.join('\n')) throw new Error('Release file set differs from its manifest')
}
async function verifyAssets(directory) {
  for (const name of approved) {
    if (sha256(await readFile(join(directory, name))) !== assets[name]) throw new Error('Web asset hash differs: ' + name)
  }
}
if (process.argv.includes('--verify-only')) {
  assertFileSet(await list(tree), payload)
  await verifyAssets(join(tree, 'public'))
  if ((await readFile(join(tree, 'public/asset-manifest.json'), 'utf8')) !== (await readFile(join(web, 'asset-manifest.json'), 'utf8'))) throw new Error('Payload asset manifest differs')
} else {
  assertFileSet(await list(web), [...approved, 'asset-manifest.json'].sort())
  await verifyAssets(web)
  const elf = await readFile(binary)
  if (elf.length < 20 || elf.readUInt32BE(0) !== 0x7f454c46 || elf[4] !== 2 || elf[5] !== 1 || elf.readUInt16LE(18) !== 62) throw new Error('Expected Linux amd64 executable')
  if (!(await lstat('apps/panel-api/dist/panel.cjs')).isFile()) throw new Error('Expected a regular Panel bundle')
  await mkdir(destination, { mode: 0o755 })
  await mkdir(join(tree, 'public/assets'), { recursive: true, mode: 0o755 })
  await copyFile(binary, join(tree, 'nodeveyr'))
  await chmod(join(tree, 'nodeveyr'), 0o755)
  await copyFile('apps/panel-api/dist/panel.cjs', join(tree, 'panel.cjs'))
  for (const name of [...approved, 'asset-manifest.json']) await copyFile(join(web, name), join(tree, 'public', name))

  const notices = ['Bundled production JavaScript license notices']
  const components = []
  for (const [path, item] of external.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) {
    const name = item.name ?? path.split('node_modules/').at(-1)
    if (!/^(?:Apache-2\.0|BSD-[23]-Clause|ISC|MIT)$/.test(item.license ?? '') || !item.integrity) throw new Error('Unreviewed production dependency: ' + name)
    const files = (await readdir(path)).filter(file => /^(?:licen[cs]e|copying|notice)(?:[._-].*)?$/i.test(file)).sort()
    const supplemental = name === 'abstract-logging' && item.version === '2.0.1' ? 'release/abstract-logging-2.0.1.LICENSE.txt' : undefined
    if (!files.length && !supplemental) throw new Error('Missing license notice for ' + name)
    notices.push(name + '@' + item.version + ' (' + item.license + ')')
    if (supplemental) notices.push((await readFile(supplemental, 'utf8')).replaceAll('\r\n', '\n').trim())
    for (const file of files) notices.push((await readFile(join(path, basename(file)), 'utf8')).replaceAll('\r\n', '\n').trim())
    components.push({ type: 'library', name, version: item.version, licenses: [{ license: { id: item.license } }] })
  }
  notices.push('Go standard library', (await readFile(goLicense, 'utf8')).replaceAll('\r\n', '\n').trim())
  components.push({ type: 'library', name: 'Go standard library', version: pins.go, licenses: [{ license: { id: 'BSD-3-Clause' } }] })
  const goMod = await readFile('go.mod', 'utf8')
  const xzVersion = goMod.match(/^require github\.com\/ulikunitz\/xz (v[\d.]+)$/m)?.[1]
  if (!xzVersion || !xzLicense) throw new Error('Missing reviewed XZ library version or license')
  notices.push('github.com/ulikunitz/xz@' + xzVersion, (await readFile(xzLicense, 'utf8')).replaceAll('\r\n', '\n').trim())
  components.push({ type: 'library', name: 'github.com/ulikunitz/xz', version: xzVersion, licenses: [{ license: { id: 'BSD-3-Clause' } }] })
  await writeFile(join(tree, 'THIRD_PARTY_NOTICES.txt'), notices.join('\n\n') + '\n')
  await writeFile(join(tree, 'sbom.json'), JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, components }, null, 2) + '\n')
  assertFileSet(await list(tree), payload)
  const hashes = await Promise.all(payload.map(async name => sha256(await readFile(join(tree, name))) + '  ' + name))
  await writeFile(join(destination, 'SHA256SUMS'), hashes.join('\n') + '\n')
  execFileSync('tar', [
    '--format=ustar', '--sort=name', '--mtime=@' + pins.sourceDateEpoch,
    '--owner=0', '--group=0', '--numeric-owner', '--mode=u+rwX,go+rX,go-w',
    '-cf', join(destination, 'nodeveyr-linux-amd64.tar'), '-C', tree, '.',
  ], { stdio: 'inherit' })
}
