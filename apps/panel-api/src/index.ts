import { timingSafeEqual } from 'node:crypto'
import { chmod } from 'node:fs/promises'
import { DatabaseSync } from 'node:sqlite'
import Fastify from 'fastify'
import pins from '../../../release/toolchain.json'
import { SchemaVersion, type PanelReady } from '@nodeveyr/contracts'
import { openAppState } from './app-state.ts'
import { OwnerClaim } from './owner-claim.ts'
import { OwnerEnrollment } from './owner-enrollment.ts'
import { readCredentialKey, sealCredential } from './credential-envelope.ts'
import { recoveryCodePattern } from './setup-store.ts'

interface Credentials {
  username: string
  password: string
}

interface ClaimInput extends Credentials {
  token: string
  timezone: string
}

interface ResumeInput extends Credentials {
  code?: string
  recoveryCode?: string
}

const codeProperty = { type: 'string', pattern: '^[0-9]{6}$' }

const credentialProperties = {
  username: { type: 'string', minLength: 3, maxLength: 32 },
  password: { type: 'string', minLength: 15, maxLength: 256 },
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
  const instanceId = process.env.NODEVEYR_PANEL_INSTANCE
  if (!path || !dataRoot || !token || !/^[0-9a-f]{64}$/.test(token) ||
      !instanceId || !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(instanceId)) {
    throw new Error('Incomplete Core launch context')
  }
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
  const keyPath = process.env.NODEVEYR_PANEL_APP_KEY
  const key = keyPath ? readCredentialKey(keyPath) : null
  const appState = openAppState(dataRoot, instanceId)
  const ownerClaim = new OwnerClaim(appState)
  const enrollment = key ? new OwnerEnrollment(appState, key) : null
  panel.get('/setup', request => {
    const phase = appState.phase()
    const session = request.headers['x-nodeveyr-setup-session']
    if (phase !== 'owner_claim' && typeof session === 'string' &&
        appState.canReadSetupSnapshot(session, phase !== 'mfa_enrollment')) {
      return phase === 'mfa_enrollment' ? { phase, canResume: true } :
        { phase, canResume: true, licenseConfigured: appState.hasStagedLicense() }
    }
    return { phase }
  })
  panel.post('/operator/setup-claim', async (_request, reply) => {
    const claim = appState.issueClaim()
    return claim ? reply.code(201).send(claim) : reply.code(409).send({ code: 'already_claimed' })
  })
  panel.post('/operator/setup-recover-owner', async (_request, reply) => {
    if (!enrollment) return reply.code(503).send({ code: 'app_key_required' })
    const result = await ownerClaim.recoverLocally()
    if (typeof result === 'object') return reply.code(201).send(result)
    return reply.code(result === 'busy' ? 429 : 409).send({ code: result })
  })
  panel.post<{ Body: ClaimInput }>('/setup/claim', {
    schema: {
      body: {
        type: 'object',
        additionalProperties: false,
        required: ['token', 'username', 'timezone', 'password'],
        properties: {
          ...credentialProperties,
          token: { type: 'string', pattern: '^[0-9a-f]{64}$' },
          timezone: { type: 'string', maxLength: 64 },
        },
      },
    },
  }, async (request, reply) => {
    const code = await ownerClaim.submit(request.body)
    if (typeof code === 'object') {
      return reply.header('X-NodeVeyr-Setup-Session', code.session)
        .code(201).send({ phase: 'mfa_enrollment' })
    }
    switch (code) {
      case 'invalid_input': return reply.code(400).send({ code })
      case 'invalid_claim': return reply.code(403).send({ code })
      case 'busy': return reply.code(429).send({ code })
    }
  })
  panel.post<{ Body: ResumeInput }>('/setup/resume', {
    schema: {
      body: {
        type: 'object',
        additionalProperties: false,
        required: ['username', 'password'],
        not: { required: ['code', 'recoveryCode'] },
        properties: {
          ...credentialProperties,
          code: codeProperty,
          recoveryCode: { type: 'string', pattern: recoveryCodePattern },
        },
      },
    },
  }, async (request, reply) => {
    const { code, recoveryCode } = request.body
    if (recoveryCode && !enrollment) return reply.code(503).send({ code: 'app_key_required' })
    const factor = recoveryCode ?? (code ? enrollment?.verifier(code) : undefined)
    const result = await ownerClaim.resume(request.body, factor)
    if (typeof result === 'object') {
      return reply.header('X-NodeVeyr-Setup-Session', result.session)
        .code(201).send({ phase: result.phase })
    }
    return reply.code(result === 'busy' ? 429 : 403).send({ code: result })
  })
  panel.post<{ Body: { code: string } }>('/setup/recovery-codes', {
    schema: {
      body: {
        type: 'object', additionalProperties: false, required: ['code'],
        properties: { code: codeProperty },
      },
    },
  }, (request, reply) => {
    const token = request.headers['x-nodeveyr-setup-session']
    if (typeof token !== 'string' || !appState.hasSetupSession(token, true)) {
      return reply.code(403).send({ code: 'setup_session_required' })
    }
    if (!enrollment) return reply.code(503).send({ code: 'app_key_required' })
    const outcome = enrollment.issueRecoveryCodes(token, request.body.code)
    if (typeof outcome === 'object') return reply.code(201).send(outcome)
    if (outcome === 'busy') return reply.code(429).send({ code: outcome })
    if (outcome === 'invalid_code') return reply.code(400).send({ code: outcome })
    return reply.code(403).send({ code: 'setup_session_required' })
  })
  panel.post<{ Body: Credentials & { code: string } }>('/setup/owner-credentials', {
    schema: {
      body: {
        type: 'object', additionalProperties: false, required: ['username', 'password', 'code'],
        properties: { ...credentialProperties, code: codeProperty },
      },
    },
  }, async (request, reply) => {
    const token = request.headers['x-nodeveyr-setup-session']
    if (typeof token !== 'string' || !appState.hasSetupSession(token, true)) {
      return reply.code(403).send({ code: 'setup_session_required' })
    }
    if (!enrollment) return reply.code(503).send({ code: 'app_key_required' })
    const result = await ownerClaim.changeCredentials(token, request.body, enrollment.verifier(request.body.code))
    switch (result) {
      case 'changed': return reply.send({ phase: 'mfa_enrollment' })
      case 'unauthorized': return reply.code(403).send({ code: 'setup_session_required' })
      case 'busy': return reply.code(429).send({ code: result })
      default: return reply.code(400).send({ code: result })
    }
  })
  panel.post('/setup/mfa/begin', {
    schema: { body: { type: 'object', additionalProperties: false } },
  }, async (request, reply) => {
    const token = request.headers['x-nodeveyr-setup-session']
    if (typeof token !== 'string' || !appState.hasSetupSession(token)) {
      return reply.code(403).send({ code: 'setup_session_required' })
    }
    if (!enrollment) return reply.code(503).send({ code: 'app_key_required' })
    const secret = enrollment.begin(token)
    return secret ? reply.send({ secret }) : reply.code(403).send({ code: 'setup_session_required' })
  })
  panel.post<{ Body: { code: string } }>('/setup/mfa/step-up', {
    schema: {
      body: {
        type: 'object', additionalProperties: false, required: ['code'],
        properties: { code: codeProperty },
      },
    },
  }, (request, reply) => {
    const token = request.headers['x-nodeveyr-setup-session']
    if (typeof token !== 'string' || !appState.hasSetupSession(token, true)) {
      return reply.code(403).send({ code: 'setup_session_required' })
    }
    if (!enrollment) return reply.code(503).send({ code: 'app_key_required' })
    const outcome = enrollment.stepUp(token, request.body.code)
    if (typeof outcome === 'object') {
      return reply.header('X-NodeVeyr-Setup-Session', outcome.session).code(201).send({ verified: true })
    }
    if (outcome === 'busy') return reply.code(429).send({ code: outcome })
    if (outcome === 'invalid_code') return reply.code(400).send({ code: outcome })
    return reply.code(403).send({ code: 'setup_session_required' })
  })
  panel.post<{ Body: { code: string } }>('/setup/mfa/confirm', {
    schema: {
      body: {
        type: 'object', additionalProperties: false, required: ['code'],
        properties: { code: codeProperty },
      },
    },
  }, async (request, reply) => {
    const token = request.headers['x-nodeveyr-setup-session']
    if (typeof token !== 'string' || !appState.hasSetupSession(token)) {
      return reply.code(403).send({ code: 'setup_session_required' })
    }
    if (!enrollment) return reply.code(503).send({ code: 'app_key_required' })
    const outcome = enrollment.confirm(token, request.body.code)
    if (typeof outcome === 'object') {
      return reply.header('X-NodeVeyr-Setup-Session', outcome.session)
        .code(201).send({ phase: outcome.phase })
    }
    switch (outcome) {
      case 'busy': return reply.code(429).send({ code: outcome })
      case 'enrollment_required': return reply.code(409).send({ code: outcome })
      case 'invalid_code': return reply.code(400).send({ code: outcome })
      case 'unauthorized': return reply.code(403).send({ code: outcome })
    }
  })
  panel.post<{ Body: { license: string } }>('/setup/license', {
    schema: {
      body: {
        type: 'object', additionalProperties: false, required: ['license'],
        properties: { license: { type: 'string', minLength: 1, maxLength: 256, pattern: '^[A-Za-z0-9_-]+$' } },
      },
    },
  }, (request, reply) => {
    const token = request.headers['x-nodeveyr-setup-session']
    if (typeof token !== 'string' || !appState.hasSetupSession(token, true)) {
      return reply.code(403).send({ code: 'setup_session_required' })
    }
    if (!key) return reply.code(503).send({ code: 'app_key_required' })
    const license = Buffer.from(request.body.license, 'ascii')
    try {
      const phase = appState.advanceGameSetup(token, 'stage', ownerId =>
        sealCredential(key, 'nodeveyr:game-license:' + ownerId, license))
      if (phase === 'unauthorized') return reply.code(403).send({ code: 'setup_session_required' })
      if (phase === 'step_up_required') return reply.code(403).send({ code: phase })
      if (phase === 'wrong_phase') return reply.code(409).send({ code: 'setup_phase_changed' })
      return { phase, licenseConfigured: true }
    } finally {
      license.fill(0)
    }
  })
  panel.post('/setup/defer', {
    schema: { body: { type: 'object', additionalProperties: false } },
  }, (request, reply) => {
    const token = request.headers['x-nodeveyr-setup-session']
    if (typeof token !== 'string') return reply.code(403).send({ code: 'setup_session_required' })
    const key = request.headers['idempotency-key']
    if (key !== undefined && (typeof key !== 'string' || !/^[A-Za-z0-9._-]{8,128}$/.test(key))) {
      return reply.code(400).send({ code: 'invalid_idempotency_key' })
    }
    const outcome = appState.advanceGameSetup(token, 'defer', undefined, key)
    if (outcome === 'unauthorized') return reply.code(403).send({ code: 'setup_session_required' })
    if (outcome === 'operation_conflict') return reply.code(409).send({ code: outcome })
    return { phase: 'game_deferred', licenseConfigured: appState.hasStagedLicense() }
  })
  panel.post('/setup/logout', {
    schema: { body: { type: 'object', additionalProperties: false } },
  }, request => {
    const token = request.headers['x-nodeveyr-setup-session']
    if (typeof token === 'string') appState.revokeSetupSession(token)
    return { signedOut: true }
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
