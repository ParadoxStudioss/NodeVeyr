import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { cp, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import os from 'node:os'
import { join, resolve } from 'node:path'

const payload = resolve(process.argv[2] ?? 'out/stage-01')
const work = await mkdtemp(join(os.tmpdir(), 'nodeveyr-package-'))
const invoke = (tool, args = [], cwd = work) => spawnSync(process.execPath, [tool, ...args], { cwd, encoding: 'utf8' })
try {
  await mkdir(join(work, 'release'))
  await mkdir(join(work, 'images/runtime'), { recursive: true })
  await mkdir(join(work, 'apps/panel-web'), { recursive: true })
  for (const file of ['package.json', 'go.mod', 'images/runtime/Dockerfile', 'release/check-pins.mjs', 'release/toolchain.json']) {
    await cp(file, join(work, file))
  }
  const missing = invoke('release/check-pins.mjs')
  assert.notEqual(missing.status, 0)
  assert.match(missing.stderr, /package-lock\.json/)
  const lock = await readFile('package-lock.json', 'utf8')
  await writeFile(join(work, 'package-lock.json'), lock.replace('"version": "0.1.0"', '"version": "0.2.0"'))
  const changed = invoke('release/check-pins.mjs')
  assert.notEqual(changed.status, 0)
  assert.match(changed.stderr, /lock differs from reviewed checksum/)
  await writeFile(join(work, 'package-lock.json'), lock)
  assert.equal(invoke('release/check-pins.mjs').status, 0)

  await cp(join(payload, 'tree'), join(work, 'payload/tree'), { recursive: true })
  for (const name of ['SHA256SUMS', 'nodeveyr-linux-amd64.tar']) await cp(join(payload, name), join(work, 'payload', name))
  await cp(join(payload, 'tree/public'), join(work, 'apps/panel-web/dist'), { recursive: true })
  const checker = resolve('release/package.mjs')
  const args = ['payload/tree/nodeveyr', 'payload', 'unused', '--verify-only']
  assert.equal(invoke(checker, args).status, 0)
  await writeFile(join(work, 'payload/tree/public/preview.html'), 'test-only foreign asset')
  const extra = invoke(checker, args)
  assert.notEqual(extra.status, 0)
  assert.match(extra.stderr, /file set differs/)
  const marker = Buffer.from('NODEVEYR_STAGE01_BROWSER_FIXTURE_ONLY')
  const tree = join(payload, 'tree')
  for (const file of await readdir(tree, { recursive: true, withFileTypes: true })) {
    if (file.isFile()) assert.equal((await readFile(join(file.parentPath, file.name))).includes(marker), false)
  }
  console.log('PASS missing lock, changed pin, extra release file and fixture exclusion')
} finally {
  await rm(work, { recursive: true, force: true })
}
