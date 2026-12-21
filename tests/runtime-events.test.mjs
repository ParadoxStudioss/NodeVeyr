import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { mkdtempSync, mkdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { once } from 'node:events'
import test from 'node:test'
import { WebSocket } from 'ws'
import { attachRuntimeEvents } from '../apps/panel-api/src/runtime-events.ts'

const listen = (server, ...args) => new Promise((resolve, reject) => {
  server.once('error', reject); server.listen(...args, resolve)
})
const close = server => new Promise(resolve => server.close(resolve))

test('Stage 4 stream uses bounded console cursor and stops at authorization revocation', { timeout: 10000 }, async t => {
  const root = mkdtempSync(join(tmpdir(), 'nv-stream-'))
  mkdirSync(join(root, 'run', 'operator'), { recursive: true })
  const seen = []; let cursor = 0
  const core = createServer((req, res) => {
    const after = Number(new URL(req.url, 'http://operator.local').searchParams.get('after'))
    seen.push(after); cursor++
    res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({
      roster: { bridge: { state: 'ready' }, sessions: [] }, operations: { bridge: { state: 'ready' }, resources: [] },
      console: { cursor, gap: false, lines: [{ cursor, text: 'synthetic' }] },
    }))
  })
  const panel = createServer(); let allowed = true
  const detach = attachRuntimeEvents(panel, req => req.headers.authorization === 'Bearer fixture', {
    canReadRuntime: (token, action) => allowed && token === 'owner' && ['runtime.players.read', 'runtime.console.read', 'runtime.operations.read'].includes(action),
  }, root)
  t.after(async () => { detach(); await close(panel); await close(core); rmSync(root, { recursive: true, force: true }) })
  await listen(core, join(root, 'run', 'operator', 'setup.sock'))
  await listen(panel, 0, '127.0.0.1')
  const url = `ws://127.0.0.1:${panel.address().port}/runtime/events`
  const denied = new WebSocket(url, { headers: { authorization: 'Bearer fixture', 'x-nodeveyr-setup-session': 'staff' } })
  const deniedStatus = await new Promise(resolve => { denied.once('unexpected-response', (_req, res) => { res.resume(); resolve(res.statusCode); denied.terminate() }); denied.on('error', () => {}) })
  assert.equal(deniedStatus, 403)
  const client = new WebSocket(url, { headers: { authorization: 'Bearer fixture', 'x-nodeveyr-setup-session': 'owner' } })
  t.after(() => client.terminate())
  const first = JSON.parse(String((await once(client, 'message'))[0])); assert.equal(first.console.cursor, 1)
  const second = JSON.parse(String((await once(client, 'message'))[0])); assert.equal(second.console.cursor, 2)
  assert.deepEqual(seen, [0, 1]); allowed = false
  const [code] = await once(client, 'close'); assert.equal(code, 1008); assert.deepEqual(seen, [0, 1])
})
