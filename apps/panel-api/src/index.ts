import { DiscordConnect } from './discord-connect.ts'
import { createHmac, timingSafeEqual } from 'node:crypto'
import { join } from 'node:path'
import { DomainError } from './moderation.ts'
import { chmod } from 'node:fs/promises'
import { DatabaseSync } from 'node:sqlite'
import Fastify from 'fastify'
import pins from '../../../release/toolchain.json'
import { SchemaVersion, type PanelReady } from '@nodeveyr/contracts'
import { openAppState } from './app-state.ts'
import { OwnerClaim } from './owner-claim.ts'
import { OwnerEnrollment } from './owner-enrollment.ts'
import { openCredential, readCredentialKey, sealCredential } from './credential-envelope.ts'
import { privacyDomains, recoveryCodePattern, runtimeEffects, type PrivacyRequest, type RuntimeRequest } from './setup-store.ts'
import { guardHeadFormat, type GuardCheckpoint } from './guard-audit.ts'
import { attachStaffEvents } from './staff-events.ts'
import { attachRuntimeEvents } from './runtime-events.ts'
import { staffInviteReasons, type StaffInviteReason } from './guard.ts'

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

const idempotencyKeySyntax = /^[A-Za-z0-9._-]{8,128}$/

function validIdempotencyKey(key: string | string[] | undefined): key is string | undefined {
  return key === undefined || (typeof key === 'string' && idempotencyKeySyntax.test(key))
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
  const authorizedPanel = (request: { headers: { authorization?: string } }) => {
    const received = Buffer.from(request.headers.authorization ?? '')
    return received.length === expected.length && timingSafeEqual(received, expected)
  }
  panel.addHook('onRequest', async (request, reply) => {
    if (!authorizedPanel(request)) return reply.code(404).send()
    reply.header('Cache-Control', 'no-store')
  })
  panel.get('/ready', () => readiness)
  process.umask(0o077)
  const keyPath = process.env.NODEVEYR_PANEL_APP_KEY
  const key = keyPath ? readCredentialKey(keyPath) : null
  const appState = openAppState(dataRoot, instanceId, key)
  const closeStaffEvents = attachStaffEvents(panel.server, authorizedPanel, appState)
  const closeRuntimeEvents = attachRuntimeEvents(panel.server, authorizedPanel, appState, dataRoot)
  const discord = new DiscordConnect(appState.community,key,fn=>appState.communityTransaction(fn))
  let discordJob:Promise<void>|undefined
  const discordTimer=setInterval(()=>{if(!discordJob)discordJob=(async()=>{for(let i=0;i<4;i++)await discord.syncOne();await discord.deliverOne()})().catch(()=>{}).finally(()=>{discordJob=undefined})},5000)
  discordTimer.unref()
  const communityError=(error:unknown,reply:import('fastify').FastifyReply)=>{
    const code=error instanceof DomainError?error.code:'community_unavailable'
    return reply.code(code==='invalid_interaction_signature'?401: ['unauthorized','forbidden','step_up_required','invalid_invite'].includes(code)?403:code==='community_unavailable'?503:409).send({code})
  }
  for(const path of ['/community/command','/community/portal','/community/accept','/community/public','/community/interaction'] as const) {
    panel.post<{Body:Record<string,unknown>}>(path,{bodyLimit:262144,schema:{body:{type:'object'}}},async(request,reply)=>{
      const session=request.headers['x-nodeveyr-setup-session'];const t=typeof session==='string'?session:'';const b=request.body
      try {
        if(path==='/community/public')return appState.community.publicFeed()
        if(path==='/community/interaction')return appState.communityTransaction(()=>discord.interaction(b))
        if(path==='/community/accept'){const result=appState.communityAccept(b.invite);return reply.header('X-NodeVeyr-Setup-Session',result.session).code(201).send({status:'accepted'})}
        if(path==='/community/portal'){
          const actor=appState.community.portalActor(t);if(!actor)throw new DomainError('unauthorized')
          if(b.op==='discord_identity')return discord.identity(actor)
          if(b.op==='discord_unlink')return appState.communityTransaction(()=>discord.unlink(actor))
          if(b.op==='discord_begin')return appState.communityTransaction(()=>discord.begin(actor))
          if(b.op==='discord_complete')return await discord.complete(actor,b,()=>appState.community.portalActor(t)?.id===actor.id)
          return appState.communityPortal(t,b)
        }
        if(typeof b.op==='string'&&b.op.startsWith('discord_'))return appState.communityTransaction(()=>discord.admin(appState.communityActor(t),b))
        if(b.op==='pre_enroll'){const personKey=readCredentialKey(join(dataRoot,'server-data','.nodeveyr-player-key')).export() as Buffer;try{return appState.communityRequest(t,b,personKey)}finally{personKey.fill(0)}}
        return appState.communityRequest(t,b)
      }catch(error){return communityError(error,reply)}
    })
  }
  panel.post<{Body:Record<string,unknown>}>('/alerts/admin',{bodyLimit:8192,schema:{body:{type:'object'}}},(request,reply)=>{
    const token=request.headers['x-nodeveyr-setup-session'];try{return appState.alertsAdmin(typeof token==='string'?token:'',request.body)}catch(error){return communityError(error,reply)}
  })
  panel.post<{Body:Record<string,unknown>}>('/operator/alerts/intake',{bodyLimit:16384,schema:{body:{type:'object'}}},(request,reply)=>{
    try{return appState.alertsIntake(request.body)}catch(error){if(error instanceof DomainError&&error.code==='invalid_alert_signature')return reply.code(401).send({code:error.code});return communityError(error,reply)}
  })
  panel.get('/operator/studio-read',(request,reply)=>{const token=request.headers['x-nodeveyr-setup-session'];return reply.code(typeof token==='string'&&appState.studioRead(token)?204:403).send()})
  panel.get('/operator/studio-commit',(request,reply)=>{const token=request.headers['x-nodeveyr-setup-session'];return reply.code(typeof token==='string'&&appState.studioCommit(token)?204:403).send()})
  panel.get('/operator/vault-commit',(request,reply)=>{const token=request.headers['x-nodeveyr-setup-session'];return reply.code(typeof token==='string'&&appState.vaultCommit(token)?204:403).send()})
  panel.get('/operator/observability-commit',(request,reply)=>{const token=request.headers['x-nodeveyr-setup-session'];return reply.code(typeof token==='string'&&appState.observabilityCommit(token)?204:403).send()})
  panel.get('/operator/world-commit',(request,reply)=>{const token=request.headers['x-nodeveyr-setup-session'];return reply.code(typeof token==='string'&&appState.worldCommit(token)?204:403).send()})
  const ownerClaim = new OwnerClaim(appState)
  const enrollment = key ? new OwnerEnrollment(appState, key) : null
  // This route is confined to the bearer-authenticated Core socket. No browser route forwards to it.
  // Private Core calls use the process bearer; no public proxy exposes these paths.
  panel.post<{Body:Record<string,unknown>}>('/operator/moderation/game-admin',{bodyLimit:8192,schema:{body:{type:'object'}}},(request,reply)=>{
    try{return appState.gameAdmin.dispatch(request.body)}catch(error){return communityError(error,reply)}
  })
  panel.post('/operator/moderation/observe', { bodyLimit: 8 * 1024 * 1024 }, (request, reply) => {
    try { return appState.moderationObserve(request.body as Parameters<typeof appState.moderationObserve>[0]) }
    catch { return reply.code(503).send({code:'moderation_unavailable'}) }
  })
  panel.post<{Body:{id:string;accepted:boolean}}>('/operator/moderation/notice-result',{schema:{body:{type:'object',additionalProperties:false,required:['id','accepted'],properties:{id:{type:'string',maxLength:36},accepted:{type:'boolean'}}}}},(request,reply)=>{try{appState.communityTransaction(()=>appState.community.noticeResult(request.body.id,request.body.accepted));return {status:'recorded'}}catch{return reply.code(503).send({code:'community_unavailable'})}})
  panel.post<{Body:{person:string}}>('/operator/moderation/admission', {schema:{body:{type:'object',additionalProperties:false,required:['person'],properties:{person:{type:'string',pattern:'^[A-Za-z0-9_-]{43}$'}}}}},(request,reply)=>{
    try { return appState.moderationAdmission(request.body.person) } catch { return reply.code(503).send({code:'moderation_unavailable'}) }
  })
  panel.post<{Body:{id:string}}>('/operator/moderation/authorize',{schema:{body:{type:'object',additionalProperties:false,required:['id'],properties:{id:{type:'string',maxLength:36}}}}},(request,reply)=>{
    try {return {allow:appState.moderation.effectAuthorized(request.body.id)}}catch{return reply.code(503).send({code:'moderation_unavailable'})}
  })
  panel.post<{Body:{id:string;accepted:boolean}}>('/operator/moderation/result',{schema:{body:{type:'object',additionalProperties:false,required:['id','accepted'],properties:{id:{type:'string',maxLength:36},accepted:{type:'boolean'}}}}},(request,reply)=>{
    try { appState.moderationResult(request.body.id,request.body.accepted);return {status:'recorded'} }catch{return reply.code(503).send({code:'moderation_unavailable'})}
  })
  panel.post<{Body:{invite:string}}>('/moderation/accept',{schema:{body:{type:'object',additionalProperties:false,required:['invite'],properties:{invite:{type:'string',pattern:'^[a-f0-9]{64}$'}}}}},(request,reply)=>{
    try { const result=appState.moderationAccept(request.body.invite);return reply.header('X-NodeVeyr-Setup-Session',result.session).code(201).send({status:'accepted'}) }catch{return reply.code(403).send({code:'invalid_invite'})}
  })
  panel.post<{Body:Record<string,unknown>}>('/moderation/command',{bodyLimit: 1024*1024,schema:{body:{type:'object',required:['op'],properties:{op:{type:'string',maxLength:40}}}}},(request,reply)=>{
    const session=request.headers['x-nodeveyr-setup-session'];if(typeof session!=='string')return reply.code(403).send({code:'unauthorized'})
    let personKey:Buffer|undefined
    try {
      if(request.body.op==='import_preview'||request.body.op==='import_commit') {try { personKey=readCredentialKey(join(dataRoot,'server-data','.nodeveyr-player-key')).export() as Buffer }catch{return reply.code(409).send({code:'identity_key_unavailable'})}}
      return appState.moderationRequest(session,request.body,personKey)
    } catch(error) { if(error instanceof DomainError) return reply.code(error.code==='unauthorized'||error.code==='forbidden'||error.code==='step_up_required'?403:409).send({code:error.code});return reply.code(503).send({code:'moderation_unavailable'}) }finally{personKey?.fill(0)}
  })
  panel.get('/operator/game-license', (_request, reply) => {
    const staged = appState.readStagedLicense()
    if (!key || !staged) return reply.code(409).send({ code: 'game_license_required' })
    const bytes = openCredential(key, 'nodeveyr:game-license:' + staged.ownerId, staged.envelope)
    const clear = () => bytes.fill(0)
    reply.raw.once('finish', clear).once('close', clear)
    return reply.type('application/octet-stream').send(bytes)
  })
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
  panel.get('/operator/runtime-status', (request, reply) => {
    const session = request.headers['x-nodeveyr-setup-session']
    return reply.code(typeof session === 'string' && appState.canReadRuntime(session, 'runtime.status.read') ? 204 : 403).send()
  })
  panel.get('/operator/runtime-players', (request, reply) => {
    const session = request.headers['x-nodeveyr-setup-session']
    return reply.code(typeof session === 'string' && appState.canReadRuntime(session, 'runtime.players.read') ? 204 : 403).send()
  })
  for (const view of ['map','characters','inventory','economy','network'] as const) {
    panel.get('/operator/world-'+view, (request,reply)=>{
      const token=request.headers['x-nodeveyr-setup-session']
      return reply.code(typeof token==='string' && appState.canReadRuntime(token,`world.${view}.read`)?204:403).send()
    })
  }
  panel.get('/operator/runtime-operations', (request, reply) => {
    const session = request.headers['x-nodeveyr-setup-session']
    return reply.code(typeof session === 'string' && appState.canReadRuntime(session, 'runtime.operations.read') ? 204 : 403).send()
  })
  panel.get('/operator/runtime-console', (request, reply) => {
    const session = request.headers['x-nodeveyr-setup-session']
    return reply.code(typeof session === 'string' && appState.canReadRuntime(session, 'runtime.console.read') ? 204 : 403).send()
  })
  panel.post<{ Body: { action: string; fingerprint: string; operationId: string } }>('/operator/update-admit', {
    schema: { body: { type: 'object', additionalProperties: false, required: ['action', 'fingerprint', 'operationId'], properties: {
      action: { type: 'string', enum: ['configure','check','approve','postpone'] },
      fingerprint: { type: 'string', pattern: '^[0-9a-f]{64}$' },
      operationId: { type: 'string', pattern: '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' },
    } } },
  }, (request, reply) => {
    const session = request.headers['x-nodeveyr-setup-session']
    const result = typeof session === 'string' ? appState.admitUpdate(session, request.body) : 'unauthorized'
    if (result === 'admitted') return reply.code(204).send()
    return reply.code(result === 'operation_conflict' ? 409 : 403).send({ code: result === 'step_up_required' ? result : 'update_access_denied' })
  })
  panel.post<{ Body: { action: string; fingerprint: string; operationId: string } }>('/operator/vault-admit', {
    schema: { body: { type: 'object', additionalProperties: false, required: ['action', 'fingerprint', 'operationId'], properties: {
      action: { type: 'string', enum: ['configure','create','verify','hold','release','cancel','purge','preview','untrash'] },
      fingerprint: { type: 'string', pattern: '^[0-9a-f]{64}$' },
      operationId: { type: 'string', pattern: '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' },
    } } },
  }, (request, reply) => {
    const session = request.headers['x-nodeveyr-setup-session']
    const result = typeof session === 'string' ? appState.admitVault(session, request.body) : 'unauthorized'
    if (result === 'admitted') return reply.code(204).send()
    return reply.code(result === 'operation_conflict' ? 409 : 403).send({ code: result === 'step_up_required' ? result : 'vault_access_denied' })
  })
  panel.get('/operator/cluster-commit',(request,reply)=>{const token=request.headers['x-nodeveyr-setup-session'];return reply.code(typeof token==='string'&&appState.clusterCommit(token)?204:403).send()})
  panel.get('/operator/cluster-emergency',(request,reply)=>{const token=request.headers['x-nodeveyr-setup-session'];return reply.code(typeof token==='string'&&appState.clusterCommit(token,true)?204:403).send()})
  panel.post<{ Body: { action: string; fingerprint: string; operationId: string } }>('/operator/cluster-admit', {
    schema: { body: { type: 'object', additionalProperties: false, required: ['action', 'fingerprint', 'operationId'], properties: {
      action: { type: 'string', enum: ['create','invite','join','revoke','leave','cancel-invites','reset-identity','queue','approve-command','cancel-command','policy','mapping','console-sharing','rollout','pause-rollout','hold-rollout','resume-rollout','rotate-key','batch','retry-batch','cancel-batch','grant','revoke-grant'] },
      fingerprint: { type: 'string', pattern: '^[0-9a-f]{64}$' },
      operationId: { type: 'string', pattern: '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' },
    } } },
  }, (request, reply) => {
    const session = request.headers['x-nodeveyr-setup-session']
    const result = typeof session === 'string' ? appState.admitCluster(session, request.body) : 'unauthorized'
    if (result === 'admitted') return reply.code(204).send()
    return reply.code(result === 'operation_conflict' ? 409 : 403).send({ code: result === 'step_up_required' ? result : 'cluster_access_denied' })
  })
  panel.get('/operator/connect-commit',(request,reply)=>{const token=request.headers['x-nodeveyr-setup-session'];return reply.code(typeof token==='string'&&appState.connectCommit(token)?204:403).send()})
  panel.get('/operator/connect-emergency',(request,reply)=>{const token=request.headers['x-nodeveyr-setup-session'];return reply.code(typeof token==='string'&&appState.connectCommit(token,true)?204:403).send()})
  panel.post<{ Body: { action: string; fingerprint: string; operationId: string } }>('/operator/connect-admit', {
    schema: { body: { type: 'object', additionalProperties: false, required: ['action', 'fingerprint', 'operationId'], properties: {
      action: { type: 'string', enum: ['issue','revoke','hook-enable','hook-disable','catalog','catalog-fetch','catalog-install','install','enable','disable','rollback','remove','run','provider-read','peer-read'] },
      fingerprint: { type: 'string', pattern: '^[0-9a-f]{64}$' },
      operationId: { type: 'string', pattern: '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' },
    } } },
  }, (request, reply) => {
    const session = request.headers['x-nodeveyr-setup-session']
    const result = typeof session === 'string' ? appState.admitConnect(session, request.body) : 'unauthorized'
    if (result === 'admitted') return reply.code(204).send()
    return reply.code(result === 'operation_conflict' ? 409 : 403).send({ code: result === 'step_up_required' ? result : 'connect_access_denied' })
  })
  panel.get('/operator/intelligence-commit',(request,reply)=>{const token=request.headers['x-nodeveyr-setup-session'];return reply.code(typeof token==='string'&&appState.intelligenceCommit(token)?204:403).send()})
  panel.get('/operator/intelligence-emergency',(request,reply)=>{const token=request.headers['x-nodeveyr-setup-session'];return reply.code(typeof token==='string'&&appState.intelligenceCommit(token,true)?204:403).send()})
  panel.post<{ Body: { action: string; fingerprint: string; operationId: string } }>('/operator/intelligence-admit', {
    schema: { body: { type: 'object', additionalProperties: false, required: ['action', 'fingerprint', 'operationId'], properties: {
      action: { type: 'string', enum: ['thresholds','feedback','consent-ai','revoke-ai','analyze','workflow-save','workflow-revoke','pause','resume','run-approve'] },
      fingerprint: { type: 'string', pattern: '^[0-9a-f]{64}$' },
      operationId: { type: 'string', pattern: '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' },
    } } },
  }, (request, reply) => {
    const session = request.headers['x-nodeveyr-setup-session']
    const result = typeof session === 'string' ? appState.admitIntelligence(session, request.body) : 'unauthorized'
    if (result === 'admitted') return reply.code(204).send()
    return reply.code(result === 'operation_conflict' ? 409 : 403).send({ code: result === 'step_up_required' ? result : 'intelligence_access_denied' })
  })
  panel.post<{ Body: { action: string; fingerprint: string; operationId: string } }>('/operator/studio-admit', {
    schema: { body: { type: 'object', additionalProperties: false, required: ['action', 'fingerprint', 'operationId'], properties: {
      action: { type: 'string', enum: ['write','delete','intake','git','git-remote','deployment-apply','database-apply','config-apply'] },
      fingerprint: { type: 'string', pattern: '^[0-9a-f]{64}$' },
      operationId: { type: 'string', pattern: '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' },
    } } },
  }, (request, reply) => {
    const session = request.headers['x-nodeveyr-setup-session']
    const result = typeof session === 'string' ? appState.admitStudio(session, request.body) : 'unauthorized'
    if (result === 'admitted') return reply.code(204).send()
    return reply.code(result === 'operation_conflict' ? 409 : 403).send({ code: result === 'step_up_required' ? result : 'studio_access_denied' })
  })
  panel.post<{ Body: RuntimeRequest }>('/operator/runtime-admit', {
    schema: { body: { type: 'object', additionalProperties: false,
      required: ['effect', 'generation', 'fingerprint', 'operationId'], properties: {
        effect: { type: 'string', enum: runtimeEffects },
        reason: {type:'string',maxLength:240},
        generation: { type: 'integer', minimum: 0, maximum: Number.MAX_SAFE_INTEGER },
        fingerprint: { type: 'string', pattern: '^[0-9a-f]{64}$' },
        operationId: { type: 'string', pattern: '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' },
      },
    } },
  }, (request, reply) => {
    const session = request.headers['x-nodeveyr-setup-session']
    const result = typeof session === 'string' ? appState.admitRuntimeEffect(session, request.body) : 'unauthorized'
    if (result === 'admitted') return reply.code(204).send()
    if (result === 'operation_conflict') return reply.code(409).send({ code: result })
    return reply.code(403).send({ code: result === 'step_up_required' ? result : 'runtime_access_denied' })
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
    if (!enrollment || !key) return reply.code(503).send({ code: 'app_key_required' })
    const idempotencyKey = request.headers['idempotency-key']
    if (!validIdempotencyKey(idempotencyKey)) {
      return reply.code(400).send({ code: 'invalid_idempotency_key' })
    }
    const guardRequest = idempotencyKey ? {
      key: idempotencyKey,
      fingerprint: createHmac('sha256', key).update('nodeveyr:owner-credentials-request:v1\0')
        .update(JSON.stringify([request.body.username.toLowerCase(), request.body.password])).digest('hex'),
    } : undefined
    const result = await ownerClaim.changeCredentials(token, request.body, enrollment.verifier(request.body.code), guardRequest)
    switch (result) {
      case 'changed': return reply.send({ phase: 'mfa_enrollment' })
      case 'operation_conflict': return reply.code(409).send({ code: result })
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
    const idempotencyKey = request.headers['idempotency-key']
    if (!validIdempotencyKey(idempotencyKey)) {
      return reply.code(400).send({ code: 'invalid_idempotency_key' })
    }
    const license = Buffer.from(request.body.license, 'ascii')
    try {
      const fingerprint = createHmac('sha256', key).update('nodeveyr:license-request:v1\0').update(license).digest('hex')
      const phase = appState.advanceGameSetup(token, 'stage', {
        fingerprint,
        seal: ownerId => sealCredential(key, 'nodeveyr:game-license:' + ownerId, license),
      }, idempotencyKey)
      if (phase === 'unauthorized') return reply.code(403).send({ code: 'setup_session_required' })
      if (phase === 'step_up_required') return reply.code(403).send({ code: phase })
      if (phase === 'operation_conflict') return reply.code(409).send({ code: phase })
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
    if (!validIdempotencyKey(key)) {
      return reply.code(400).send({ code: 'invalid_idempotency_key' })
    }
    const outcome = appState.advanceGameSetup(token, 'defer', undefined, key)
    if (outcome === 'unauthorized') return reply.code(403).send({ code: 'setup_session_required' })
    if (outcome === 'operation_conflict') return reply.code(409).send({ code: outcome })
    return { phase: 'game_deferred', licenseConfigured: appState.hasStagedLicense() }
  })
  panel.post<{ Body: { after?: number } }>('/setup/audit', {
    schema: {
      body: {
        type: 'object', additionalProperties: false,
        properties: { after: { type: 'integer', minimum: 0, maximum: Number.MAX_SAFE_INTEGER } },
      },
    },
  }, (request, reply) => {
    const token = request.headers['x-nodeveyr-setup-session']
    if (typeof token !== 'string') return reply.code(403).send({ code: 'setup_session_required' })
    const page = appState.readSetupAudit(token, request.body.after ?? 0)
    if (page === 'unauthorized') return reply.code(403).send({ code: 'setup_session_required' })
    if (page === 'invalid_cursor') return reply.code(400).send({ code: page })
    return page
  })
  panel.post('/setup/audit/verify', {
    schema: { body: { type: 'object', additionalProperties: false } },
  }, (request, reply) => {
    const token = request.headers['x-nodeveyr-setup-session']
    if (typeof token !== 'string') return reply.code(403).send({ code: 'setup_session_required' })
    const anchor = appState.verifySetupAudit(token)
    if (anchor === 'unauthorized') return reply.code(403).send({ code: 'setup_session_required' })
    if (anchor === 'anchor_unavailable') return reply.code(503).send({ code: 'anchor_unavailable' })
    return anchor
  })
  panel.post<{ Body: { after?: number, head?: GuardCheckpoint } }>('/setup/audit/export', {
    schema: {
      body: {
        type: 'object', additionalProperties: false,
        properties: {
          after: { type: 'integer', minimum: 0, maximum: Number.MAX_SAFE_INTEGER },
          head: {
            type: 'object', additionalProperties: false,
            required: ['instanceId', 'format', 'sequence', 'digest', 'authenticator'],
            properties: {
              instanceId: { type: 'string', minLength: 1, maxLength: 128 },
              format: { const: guardHeadFormat },
              sequence: { type: 'integer', minimum: 0, maximum: Number.MAX_SAFE_INTEGER },
              digest: { type: 'string', pattern: '^[a-f0-9]{64}$' },
              authenticator: { type: 'string', pattern: '^[a-f0-9]{64}$' },
            },
          },
        },
      },
    },
  }, (request, reply) => {
    const token = request.headers['x-nodeveyr-setup-session']
    if (typeof token !== 'string') return reply.code(403).send({ code: 'setup_session_required' })
    const result = appState.exportSetupAudit(token, request.body.after ?? 0, request.body.head)
    if (result === 'unauthorized') return reply.code(403).send({ code: 'setup_session_required' })
    if (result === 'invalid_cursor') return reply.code(400).send({ code: result })
    if (result === 'checkpoint_mismatch') return reply.code(409).send({ code: result })
    if (result === 'anchor_unavailable') return reply.code(503).send({ code: result })
    return result
  })
  panel.post<{ Body: PrivacyRequest }>('/setup/privacy', {
    schema: { body: { oneOf: [
      { type: 'object', additionalProperties: false, required: ['operation', 'domain'], properties: {
        operation: { const: 'export' }, domain: { type: 'string', enum: privacyDomains },
        after: { type: 'integer', minimum: 0, maximum: Number.MAX_SAFE_INTEGER },
      } },
      { type: 'object', additionalProperties: false, required: ['operation', 'domain'], properties: {
        operation: { type: 'string', enum: ['delete', 'retention'] }, domain: { type: 'string', enum: privacyDomains },
      } },
      { type: 'object', additionalProperties: false, required: ['operation', 'enabled'], properties: {
        operation: { const: 'hold' }, enabled: { type: 'boolean' },
      } },
    ] } },
  }, (request, reply) => {
    const token = request.headers['x-nodeveyr-setup-session']
    if (typeof token !== 'string') return reply.code(403).send({ code: 'setup_session_required' })
    const key = request.headers['idempotency-key']
    if (!validIdempotencyKey(key)) return reply.code(400).send({ code: 'invalid_idempotency_key' })
    const result = appState.applyPrivacyRequest(token, request.body, key)
    if (typeof result === 'object') return result
    if (result === 'operation_conflict' || result === 'legal_hold') return reply.code(409).send({ code: result })
    if (result === 'invalid_cursor') return reply.code(400).send({ code: result })
    return reply.code(403).send({ code: result === 'step_up_required' ? result : 'setup_session_required' })
  })
  panel.post<{ Body: { reason: StaffInviteReason } }>('/setup/staff/invite', {
    schema: {
      body: {
        type: 'object', additionalProperties: false, required: ['reason'],
        properties: { reason: { type: 'string', enum: staffInviteReasons } },
      },
    },
  }, (request, reply) => {
    const token = request.headers['x-nodeveyr-setup-session']
    if (typeof token !== 'string') return reply.code(403).send({ code: 'setup_session_required' })
    const key = request.headers['idempotency-key']
    if (!validIdempotencyKey(key)) return reply.code(400).send({ code: 'invalid_idempotency_key' })
    const invite = appState.issueStaffInvite(token, request.body.reason, key)
    if (typeof invite === 'object') return reply.code(201).send(invite)
    if (invite === 'step_up_required') return reply.code(403).send({ code: invite })
    if (invite === 'reason_required') return reply.code(400).send({ code: invite })
    if (invite === 'operation_conflict') return reply.code(409).send({ code: invite })
    return reply.code(403).send({ code: 'setup_session_required' })
  })
  panel.post<{ Body: { invitation: string } }>('/setup/staff/accept', {
    schema: {
      body: {
        type: 'object', additionalProperties: false, required: ['invitation'],
        properties: { invitation: { type: 'string', pattern: '^[a-f0-9]{64}$' } },
      },
    },
  }, (request, reply) => {
    const staff = appState.acceptStaffInvite(request.body.invitation)
    if (!staff) return reply.code(403).send({ code: 'invalid_staff_invitation' })
    return reply.header('X-NodeVeyr-Setup-Session', staff.session).code(201).send({ expiresAt: staff.expiresAt })
  })
  panel.post('/setup/staff/snapshot', {
    schema: { body: { type: 'object', additionalProperties: false } },
  }, (request, reply) => {
    const token = request.headers['x-nodeveyr-setup-session']
    const snapshot = typeof token === 'string' && appState.readStaffSetupSnapshot(token)
    return snapshot || reply.code(403).send({ code: 'staff_session_required' })
  })
  panel.post('/setup/staff/revoke', {
    schema: { body: { type: 'object', additionalProperties: false } },
  }, (request, reply) => {
    const token = request.headers['x-nodeveyr-setup-session']
    if (typeof token !== 'string') return reply.code(403).send({ code: 'setup_session_required' })
    const key = request.headers['idempotency-key']
    if (!validIdempotencyKey(key)) return reply.code(400).send({ code: 'invalid_idempotency_key' })
    const outcome = appState.revokeStaffAccess(token, key)
    if (outcome === 'revoked') return { revoked: true }
    if (outcome === 'operation_conflict') return reply.code(409).send({ code: outcome })
    return reply.code(403).send({ code: 'setup_session_required' })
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
  panel.addHook('preClose', done => {
    closeStaffEvents()
    closeRuntimeEvents()
    done()
  })
  panel.addHook('onClose', async () => {
    clearInterval(discordTimer)
    await discordJob
    appState.close()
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
