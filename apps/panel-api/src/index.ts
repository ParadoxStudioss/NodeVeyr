import { timingSafeEqual } from 'node:crypto'
import { chmod } from 'node:fs/promises'
import { DatabaseSync } from 'node:sqlite'
import Fastify from 'fastify'
import pins from '../../../release/toolchain.json'
import { SchemaVersion, type PanelReady } from '@nodeveyr/contracts'
import { openAppState } from './app-state.ts'
import { OwnerClaim } from './owner-claim.ts'

interface ClaimInput {
  token: string
  username: string
  timezone: string
  password: string
}

function inspectRuntime(): PanelReady {
  if (process.versions.node !== pins.node || process.versions.modules !== pins.nodeModuleABI || process.arch !== 'x64') {
    throw new Error('Unsupported runtime ABI')
  }
  const database = new DatabaseSync(':memory:')
  try {
    const row = database.prepare('SELECT sqlite_version() AS version').get()
    if (row?.version !== pins.sqlite) throw new Error('Unsupported SQLite version')
    return { version: SchemaVersion, ready: true, node: pins.node, sqlite: pins.sqlite }
  } finally {
    database.close()
  }
}

async function start() {
  const readiness = inspectRuntime()
  if (process.argv[2] === '--probe') {
    process.stdout.write(JSON.stringify(readiness) + '\n')
    return
  }
  if (process.platform !== 'linux') throw new Error('Expected Linux')
  const path = process.env.NODEVEYR_PANEL_SOCKET
  const token = process.env.NODEVEYR_PANEL_TOKEN
  const dataRoot = process.env.NODEVEYR_PANEL_DATA
  if (!path || !dataRoot || !token || !/^[0-9a-f]{64}$/.test(token)) throw new Error('Incomplete Core launch context')
  const expected = Buffer.from('Bearer ' + token)
  const panel = Fastify({
    logger: false, bodyLimit: 2048, requestTimeout: 2000, connectionTimeout: 5000,
    ajv: { customOptions: { coerceTypes: false, removeAdditional: false } },
  })
  panel.addHook('onRequest', async (request, reply) => {
    const received = Buffer.from(request.headers.authorization ?? '')
    if (received.length !== expected.length || !timingSafeEqual(received, expected)) return reply.code(404).send()
    reply.header('Cache-Control', 'no-store')
  })
  panel.get('/ready', () => readiness)
  process.umask(0o077)
  const appState = openAppState(dataRoot)
  const ownerClaim = new OwnerClaim(appState)
  panel.get('/setup', () => ({ phase: appState.phase() }))
  panel.post('/operator/setup-claim', async (_request, reply) => {
    const claim = appState.issueClaim()
    return claim ? reply.code(201).send(claim) : reply.code(409).send({ code: 'already_claimed' })
  })
  panel.post<{ Body: ClaimInput }>('/setup/claim', {
    schema: {
      body: {
        type: 'object',
        additionalProperties: false,
        required: ['token', 'username', 'timezone', 'password'],
        properties: {
          token: { type: 'string', pattern: '^[0-9a-f]{64}$' },
          username: { type: 'string', minLength: 3, maxLength: 32 },
          timezone: { type: 'string', maxLength: 64 },
          password: { type: 'string', minLength: 15, maxLength: 256 },
        },
      },
    },
  }, async (request, reply) => {
    const code = await ownerClaim.submit(request.body)
    switch (code) {
      case 'claimed': return reply.code(201).send({ phase: 'mfa_enrollment' })
      case 'invalid_input': return reply.code(400).send({ code })
      case 'invalid_claim': return reply.code(403).send({ code })
      case 'busy': return reply.code(429).send({ code })
    }
  })
  panel.setErrorHandler((error, _request, reply) => {
    const { statusCode = 500 } = error as { statusCode?: number }
    return reply.code(statusCode).send({ code: statusCode >= 500 ? 'panel_error' : 'invalid_request' })
  })
  panel.addHook('onClose', (_instance, done) => {
    appState.close()
    done()
  })
  try {
    await panel.listen({ path })
    await chmod(path, 0o600)
  } catch (error) {
    await panel.close()
    throw error
  }
  const close = () => { void panel.close().catch(() => { process.exitCode = 1 }) }
  process.once('SIGTERM', close)
  process.once('SIGINT', close)
}

void start().catch(() => {
  process.stderr.write('Panel failed to initialize its pinned runtime, app storage or private readiness socket.\n')
  process.exitCode = 1
})
