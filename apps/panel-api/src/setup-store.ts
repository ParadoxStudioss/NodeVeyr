import { chmodSync, lstatSync, mkdirSync, readdirSync, unlinkSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { createHash, randomBytes, randomUUID, timingSafeEqual, type KeyObject } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import {
  auditReceiptDigest, checkGuardAnchor, emptyGuardHead, guardHeadFormat, matchesGuardCheckpoint,
  readGuardHead, sealGuardAnchor, verifyGuardReceipts, type GuardCheckpoint,
} from './guard-audit.ts'
import { clusterStaffScope } from './cluster-scope.ts'
import { GameAdmin } from './game-admin.ts'
import { AlertBridge, alertMigration } from './alert-bridge.ts'
import { Community, communityMigration } from './community.ts'
import { Moderation, moderationMigration, DomainError, type Actor } from './moderation.ts'
import { decideGuard, type GuardAction, type GuardChallenge, type GuardTarget, type StaffInviteReason } from './guard.ts'

const claimLifetimeMs = 15 * 60 * 1000
const sessionLifetimeMs = 15 * 60 * 1000
const stepUpLifetimeMs = 5 * 60 * 1000
const staffInviteLifetimeMs = 5 * 60 * 1000
const tokenSyntax = /^[0-9a-f]{64}$/
const recoveryCodeCount = 8
export const recoveryCodePattern = '^[0-9a-f]{32}$'
const recoveryCodeSyntax = new RegExp(recoveryCodePattern)
export const privacyDomains = ['setup', 'credentials'] as const
type PrivacyDomain = typeof privacyDomains[number]
export type PrivacyRequest = { operation: 'export', domain: PrivacyDomain, after?: number } |
  { operation: 'delete' | 'retention', domain: PrivacyDomain } | { operation: 'hold', enabled: boolean }
export const runtimeEffects = ['start', 'stop', 'restart', 'command', 'schedule', 'cancel', 'postpone', 'player.kick', 'resource.start', 'resource.stop', 'resource.restart', 'resource.refresh', 'framework.duty', 'profile.capture', 'incident.ack', 'incident.bookmark', 'incident.export'] as const
export interface RuntimeRequest {
  effect: typeof runtimeEffects[number]
  generation: number
  fingerprint: string
  operationId: string
  reason?: string
}
const privacyRetentionMs = 30 * 24 * 60 * 60 * 1000
const privacyPageSize = 100
type VerifyTOTP = (ownerId: string, envelope: Uint8Array, now: number) => number | null

interface GuardRequest {
  key: string
  fingerprint: string
}

interface StagedLicense {
  fingerprint: string
  seal: (ownerId: string) => Buffer
}

const setupPhases = [
  'owner_claim', 'mfa_enrollment', 'secret_staging', 'allocation_readiness', 'game_deferred',
] as const
export type SetupPhase = typeof setupPhases[number]

const migrations = [{
  version: 1,
  sql: `
    CREATE TABLE installation_setup (
      singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
      phase TEXT NOT NULL CHECK (phase IN ('${setupPhases.join("','")}')),
      timezone TEXT,
      CHECK ((phase = 'owner_claim') = (timezone IS NULL))
    ) STRICT;
    INSERT INTO installation_setup (singleton, phase) VALUES (1, 'owner_claim');

    CREATE TABLE setup_claim (
      singleton INTEGER PRIMARY KEY REFERENCES installation_setup (singleton),
      digest BLOB NOT NULL CHECK (length(digest) = 32),
      expires_at INTEGER NOT NULL
    ) STRICT;

    CREATE TABLE installation_owner (
      singleton INTEGER PRIMARY KEY REFERENCES installation_setup (singleton),
      id TEXT NOT NULL UNIQUE,
      username TEXT NOT NULL,
      password_verifier TEXT NOT NULL,
      created_at INTEGER NOT NULL
    ) STRICT;

    CREATE TABLE setup_events (
      sequence INTEGER PRIMARY KEY,
      kind TEXT NOT NULL CHECK (kind IN ('claim_issued', 'claim_reissued', 'owner_claimed')),
      occurred_at INTEGER NOT NULL,
      owner_id TEXT REFERENCES installation_owner (id),
      CHECK ((kind = 'owner_claimed') = (owner_id IS NOT NULL))
    ) STRICT;
  `,
}, {
  version: 2,
  sql: `
    CREATE TABLE setup_session (
      singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
      owner_id TEXT NOT NULL REFERENCES installation_owner (id),
      digest BLOB NOT NULL CHECK (length(digest) = 32),
      expires_at INTEGER NOT NULL
    ) STRICT;
  `,
}, {
  version: 3,
  sql: `
    CREATE TABLE owner_totp (
      owner_id TEXT PRIMARY KEY REFERENCES installation_owner (id),
      envelope BLOB NOT NULL,
      last_used_step INTEGER
    ) STRICT;
  `,
}, {
  version: 4,
  sql: `
    ALTER TABLE setup_session ADD COLUMN mfa_verified INTEGER NOT NULL DEFAULT 0
      CHECK (mfa_verified IN (0, 1));
    CREATE TABLE staged_game_license (
      singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
      owner_id TEXT NOT NULL REFERENCES installation_owner (id),
      envelope BLOB NOT NULL
    ) STRICT;
  `,
}, {
  version: 5,
  sql: `
    CREATE TABLE owner_recovery_code (
      owner_id TEXT NOT NULL REFERENCES installation_owner (id),
      digest BLOB NOT NULL CHECK (length(digest) = 32),
      PRIMARY KEY (owner_id, digest)
    ) STRICT, WITHOUT ROWID;
  `,
}, {
  version: 6,
  sql: 'ALTER TABLE setup_session ADD COLUMN step_up_at INTEGER;',
}, {
  version: 7,
  sql: `
    CREATE TABLE owner_reenrollment (
      singleton INTEGER PRIMARY KEY CHECK (singleton = 1)
        REFERENCES installation_setup (singleton),
      resume_phase TEXT NOT NULL CHECK (resume_phase IN ('secret_staging', 'allocation_readiness', 'game_deferred'))
    ) STRICT;
    CREATE TABLE owner_credential_events (
      sequence INTEGER PRIMARY KEY,
      owner_id TEXT NOT NULL REFERENCES installation_owner (id),
      kind TEXT NOT NULL CHECK (kind = 'local_recovery'),
      occurred_at INTEGER NOT NULL
    ) STRICT;
  `,
}, {
  version: 8,
  sql: `
    ALTER TABLE owner_credential_events RENAME TO owner_credential_events_v7;
    CREATE TABLE owner_credential_events (
      sequence INTEGER PRIMARY KEY,
      owner_id TEXT NOT NULL REFERENCES installation_owner (id),
      kind TEXT NOT NULL CHECK (kind IN ('local_recovery', 'credentials_changed')),
      occurred_at INTEGER NOT NULL
    ) STRICT;
    INSERT INTO owner_credential_events SELECT * FROM owner_credential_events_v7;
    DROP TABLE owner_credential_events_v7;
  `,
}, {
  version: 9,
  sql: `
    CREATE TABLE guard_operations (
      id TEXT PRIMARY KEY,
      actor_id TEXT NOT NULL REFERENCES installation_owner (id),
      tenant TEXT NOT NULL,
      node TEXT NOT NULL,
      action TEXT NOT NULL,
      request_digest TEXT NOT NULL,
      key_digest TEXT NOT NULL,
      result TEXT NOT NULL,
      policy_revision INTEGER NOT NULL,
      UNIQUE(actor_id, tenant, node, key_digest)
    ) STRICT;
    CREATE TABLE guard_audit (
      sequence INTEGER PRIMARY KEY,
      operation_id TEXT NOT NULL REFERENCES guard_operations (id),
      occurred_at INTEGER NOT NULL,
      outcome TEXT NOT NULL CHECK(outcome IN ('ACCEPTED', 'CONFIRMED')),
      previous_digest TEXT NOT NULL,
      digest TEXT NOT NULL
    ) STRICT;
  `,
}, {
  version: 10,
  sql: `
    CREATE TABLE guard_audit_anchor (
      singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
      sequence INTEGER NOT NULL CHECK (sequence >= 0),
      digest TEXT NOT NULL CHECK (length(digest) = 64),
      mac BLOB CHECK (mac IS NULL OR length(mac) = 32)
    ) STRICT;
    INSERT INTO guard_audit_anchor (singleton, sequence, digest) VALUES (1, 0, '${emptyGuardHead.digest}');
  `,
}, {
  version: 11,
  sql: `
    CREATE TABLE setup_staff_access (
      singleton INTEGER PRIMARY KEY CHECK (singleton = 1)
        REFERENCES setup_session (singleton) ON DELETE CASCADE,
      actor_id TEXT NOT NULL,
      instance_id TEXT NOT NULL,
      kind TEXT NOT NULL CHECK (kind IN ('invite', 'session')),
      digest BLOB NOT NULL CHECK (length(digest) = 32),
      expires_at INTEGER NOT NULL
    ) STRICT;
  `,
}, {
  version: 12,
  sql: `
    CREATE TABLE setup_privacy_policy (
      singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
      legal_hold INTEGER NOT NULL CHECK (legal_hold IN (0, 1))
    ) STRICT;
    INSERT INTO setup_privacy_policy VALUES (1, 0);
  `,
}, { version: 13, sql: moderationMigration }, { version: 14, sql: communityMigration }, { version: 15, sql: alertMigration }]

export class SetupStore {
  private readonly db: DatabaseSync
  private readonly databasePath: string
  private readonly now: () => number
  private readonly instanceId: string
  private readonly auditKey: KeyObject | null
  readonly moderation: Moderation
  readonly community: Community
  readonly gameAdmin: GameAdmin

  constructor(databasePath: string, now: () => number = Date.now, instanceId = 'local', auditKey: KeyObject | null = null,
    journal: 'wal' | 'delete' = 'delete', clusterRoot?:string) {
    this.databasePath = databasePath
    this.now = now
    this.instanceId = instanceId
    this.auditKey = auditKey
    this.db = new DatabaseSync(databasePath, { timeout: 500 })
    this.moderation = new Moderation(this.db, now, clusterRoot?(id,perms,at)=>clusterStaffScope(clusterRoot,instanceId,id,perms,at):undefined)
    this.community = new Community(this.db, this.moderation, now)
    this.gameAdmin = new GameAdmin(token=>this.communityActor(token), session=>!!this.db.prepare('SELECT id FROM nv_session WHERE id=? AND ended IS NULL AND interrupted=0 AND generation>0 AND last_seen>=?').get(session,this.now()-15000), (token,input)=>this.moderationRequest(token,input), (token,input)=>this.communityRequest(token,input), (actor,kind,target,detail)=>{this.db.prepare('INSERT INTO nv_event(actor,kind,target,at,detail) VALUES(?,?,?,?,?)').run(actor,kind,target,this.now(),JSON.stringify(detail))}, now)
    try {
      const { journal_mode: activeJournal } = this.db.prepare(journal === 'wal' ? 'PRAGMA journal_mode = WAL' : 'PRAGMA journal_mode = DELETE').get() ?? {}
      if (databasePath !== ':memory:' && activeJournal !== journal) throw new Error('Unsupported app database journal mode')
      this.db.exec('PRAGMA synchronous = FULL; PRAGMA secure_delete = ON')
      this.transaction(() => {
        this.db.exec(`CREATE TABLE IF NOT EXISTS app_migrations (
          version INTEGER PRIMARY KEY, digest TEXT NOT NULL, applied_at INTEGER NOT NULL
        ) STRICT`)
        const applied = this.db.prepare('SELECT version, digest FROM app_migrations ORDER BY version').all()
        if (applied.length > migrations.length) throw new Error('Unsupported app database schema')
        for (const [index, migration] of migrations.entries()) {
          const digest = createHash('sha256').update(migration.sql).digest('hex')
          const previous = applied[index]
          if (previous) {
            if (previous.version !== migration.version || previous.digest !== digest) {
              throw new Error('App database migration does not match the recorded version')
            }
            continue
          }
          this.db.exec(migration.sql)
          this.db.prepare('INSERT INTO app_migrations VALUES (?, ?, ?)')
            .run(migration.version, digest, this.now())
        }
        if (this.auditKey && !checkGuardAnchor(this.db, this.instanceId, this.auditKey)) {
          const head = readGuardHead(this.db)
          verifyGuardReceipts(this.db, this.instanceId, head)
          sealGuardAnchor(this.db, this.instanceId, this.auditKey, head)
        }
      })
    } catch (error) {
      this.db.close()
      throw error
    }
  }

  close(): void {
    this.db.close()
  }

  phase(): SetupPhase {
    const row = this.db.prepare('SELECT phase FROM installation_setup WHERE singleton = 1').get()
    const phase = setupPhases.find(value => value === row?.phase)
    if (!phase) throw new Error('Invalid app database setup state')
    return phase
  }

  // Only the trusted local operator entry point may call this method.
  issueClaim(): { token: string, expiresAt: number } | null {
    return this.transaction(() => {
      if (this.phase() !== 'owner_claim') return null
      const token = randomBytes(32).toString('hex')
      const now = this.now()
      const expiresAt = now + claimLifetimeMs
      const existing = this.db.prepare('SELECT 1 FROM setup_claim WHERE singleton = 1').get()
      this.db.prepare(`INSERT INTO setup_claim VALUES (1, ?, ?)
        ON CONFLICT(singleton) DO UPDATE SET digest = excluded.digest, expires_at = excluded.expires_at`)
        .run(tokenDigest(token), expiresAt)
      this.db.prepare('INSERT INTO setup_events (kind, occurred_at) VALUES (?, ?)')
        .run(existing ? 'claim_reissued' : 'claim_issued', now)
      return { token, expiresAt }
    })
  }

  // The trusted application service supplies a validated username, timezone and derived password verifier.
  claimOwner(token: string, owner: { username: string, timezone: string, passwordVerifier: string }): string | null {
    return this.transaction(() => {
      if (this.phase() !== 'owner_claim') return null
      const now = this.now()
      if (!this.matchesClaim(token, now)) return null

      const id = randomUUID()
      this.db.prepare('INSERT INTO installation_owner VALUES (1, ?, ?, ?, ?)')
        .run(id, owner.username, owner.passwordVerifier, now)
      this.db.prepare("UPDATE installation_setup SET phase = 'mfa_enrollment', timezone = ? WHERE singleton = 1")
        .run(owner.timezone)
      this.db.exec('DELETE FROM setup_claim WHERE singleton = 1')
      this.db.prepare("INSERT INTO setup_events (kind, occurred_at, owner_id) VALUES ('owner_claimed', ?, ?)")
        .run(now, id)
      return this.replaceSetupSession(id, now)
    })
  }

  setupOwner() {
    const owner = this.db.prepare(`
      SELECT owner.id, owner.username, owner.password_verifier, setup.phase
      FROM installation_owner AS owner
      JOIN installation_setup AS setup ON setup.singleton = owner.singleton
    `).get()
    const phase = setupPhases.find(value => value === owner?.phase)
    if (typeof owner?.id !== 'string' || typeof owner.username !== 'string' ||
        typeof owner.password_verifier !== 'string' || !phase || phase === 'owner_claim') return null
    return { id: owner.id, username: owner.username, verifier: owner.password_verifier, phase }
  }

  resumeSetup(id: string, verifier: string, factor?: VerifyTOTP | string, upgradedVerifier?: string) {
    return this.transaction(() => {
      const owner = this.setupOwner()
      if (owner?.id !== id || owner.verifier !== verifier) return null
      const now = this.now()
      const verified = owner.phase !== 'mfa_enrollment'
      if (typeof factor === 'string') {
        if (!verified || !recoveryCodeSyntax.test(factor)) return null
        const redeemed = this.db.prepare('DELETE FROM owner_recovery_code WHERE owner_id = ? AND digest = ?')
          .run(id, tokenDigest(factor))
        if (redeemed.changes !== 1) return null
      } else if (verified && (!factor || !this.consumeTOTP(id, now, factor))) {
        return null
      }
      if (upgradedVerifier) {
        this.db.prepare('UPDATE installation_owner SET password_verifier = ? WHERE id = ?').run(upgradedVerifier, id)
      }
      const stepUpAt = verified && typeof factor === 'function' ? now : null
      return { session: this.replaceSetupSession(id, now, verified, stepUpAt), phase: owner.phase }
    })
  }

  issueRecoveryCodes(token: string, verify: VerifyTOTP) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token, true)
      if (!ownerId) return 'unauthorized'
      if (!this.consumeTOTP(ownerId, this.now(), verify)) return 'invalid_code'

      this.db.prepare('DELETE FROM owner_recovery_code WHERE owner_id = ?').run(ownerId)
      const insert = this.db.prepare('INSERT INTO owner_recovery_code (owner_id, digest) VALUES (?, ?)')
      const codes = Array.from({ length: recoveryCodeCount }, () => {
        const code = randomBytes(16).toString('hex')
        insert.run(ownerId, tokenDigest(code))
        return code
      })
      return { codes }
    })
  }

  stepUpSetup(token: string, verify: VerifyTOTP) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token, true)
      if (!ownerId) return 'unauthorized'
      const now = this.now()
      if (!this.consumeTOTP(ownerId, now, verify)) return 'invalid_code'
      return { session: this.replaceSetupSession(ownerId, now, true, now) }
    })
  }

  // Called only by the private local operator after deriving the new verifier.
  recoverOwner(id: string, priorVerifier: string, passwordVerifier: string): boolean {
    return this.transaction(() => {
      const owner = this.setupOwner()
      if (owner?.id !== id || owner.verifier !== priorVerifier) return false
      this.resetOwnerCredentials(owner, owner.username, passwordVerifier, 'local_recovery')
      return true
    })
  }

  changeOwnerCredentials(
    token: string,
    priorVerifier: string,
    username: string,
    passwordVerifier: string,
    verify: VerifyTOTP,
    request?: GuardRequest,
  ) {
    return this.transaction(() => {
      const owner = this.setupOwner()
      if (!owner || owner.verifier !== priorVerifier || owner.id !== this.setupSessionOwner(token, true) ||
          this.decideOwner(owner.id, 'owner.credentials.write').code === 'denied') {
        return 'unauthorized'
      }
      if (this.freshTOTPStep(owner.id, this.now(), verify) === null) return 'invalid_code'
      const decision = this.decideOwner(owner.id, 'owner.credentials.write', 'fresh')
      if (decision.code !== 'allowed') return 'unauthorized'
      // The credential reset deletes this authenticator and the session atomically.
      return this.journalGuardOperation({
        ownerId: owner.id, action: 'owner.credentials.write', revision: decision.policyRevision,
        key: request?.key ?? randomUUID(), result: 'changed',
        request: request ? [request.fingerprint] : [], ready: true, rejectReplay: true,
        apply: () => this.resetOwnerCredentials(owner, username, passwordVerifier, 'credentials_changed'),
      })
    })
  }

  private resetOwnerCredentials(
    owner: { id: string, phase: SetupPhase },
    username: string,
    passwordVerifier: string,
    event: 'local_recovery' | 'credentials_changed',
  ) {
    if (owner.phase !== 'mfa_enrollment') {
      this.db.prepare('INSERT INTO owner_reenrollment VALUES (1, ?)').run(owner.phase)
    }
    this.db.prepare('UPDATE installation_owner SET username = ?, password_verifier = ? WHERE id = ?')
      .run(username, passwordVerifier, owner.id)
    this.db.prepare('DELETE FROM setup_session WHERE owner_id = ?').run(owner.id)
    this.db.prepare('DELETE FROM owner_recovery_code WHERE owner_id = ?').run(owner.id)
    this.db.prepare('DELETE FROM owner_totp WHERE owner_id = ?').run(owner.id)
    this.db.exec("UPDATE installation_setup SET phase = 'mfa_enrollment' WHERE singleton = 1")
    this.db.prepare('INSERT INTO owner_credential_events (owner_id, kind, occurred_at) VALUES (?, ?, ?)')
      .run(owner.id, event, this.now())
  }

  private consumeTOTP(ownerId: string, now: number, verify: VerifyTOTP): boolean {
    const step = this.freshTOTPStep(ownerId, now, verify)
    if (step === null) return false
    this.db.prepare('UPDATE owner_totp SET last_used_step = ? WHERE owner_id = ?').run(step, ownerId)
    return true
  }

  private freshTOTPStep(ownerId: string, now: number, verify: VerifyTOTP): number | null {
    const stored = this.db.prepare('SELECT envelope, last_used_step FROM owner_totp WHERE owner_id = ?').get(ownerId)
    if (!(stored?.envelope instanceof Uint8Array) || typeof stored.last_used_step !== 'number') return null
    const step = verify(ownerId, stored.envelope, now)
    return step !== null && step > stored.last_used_step ? step : null
  }

  hasSetupSession(token: string, verified = false): boolean {
    return this.setupSessionOwner(token, verified) !== null
  }

  canReadSetupSnapshot(token: string, verified: boolean): boolean {
    const ownerId = this.setupSessionOwner(token, verified)
    return ownerId !== null && this.decideOwner(ownerId, 'setup.snapshot.read').code === 'allowed'
  }

  issueStaffInvite(token: string, reason: StaffInviteReason, idempotencyKey?: string) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token, true)
      if (!ownerId) return 'unauthorized'
      const now = this.now()
      const session = this.db.prepare('SELECT expires_at, step_up_at FROM setup_session WHERE singleton = 1').get()
      if (typeof session?.expires_at !== 'number') return 'unauthorized'
      const decision = this.decideOwner(ownerId, 'setup.staff.invite', this.recentStepUp(session.step_up_at, now), reason)
      if (decision.code !== 'allowed') return decision.code
      const invitation = randomBytes(32).toString('hex')
      const expiresAt = Math.min(now + staffInviteLifetimeMs, session.expires_at)
      const issued = `issued:${reason}`
      const result = this.journalGuardOperation({
        ownerId, action: 'setup.staff.invite', revision: decision.policyRevision,
        key: idempotencyKey ?? randomUUID(), result: issued, request: [reason],
        ready: true, rejectReplay: true,
        apply: () => this.db.prepare(`
          INSERT INTO setup_staff_access VALUES (1, ?, ?, 'invite', ?, ?)
          ON CONFLICT(singleton) DO UPDATE SET actor_id = excluded.actor_id, instance_id = excluded.instance_id,
            kind = excluded.kind, digest = excluded.digest, expires_at = excluded.expires_at
        `).run(randomUUID(), this.instanceId, tokenDigest(invitation), expiresAt),
      })
      return result === issued ? { invitation, expiresAt } : result
    })
  }

  acceptStaffInvite(invitation: string) {
    return this.transaction(() => {
      const now = this.now()
      const issued = this.db.prepare(`
        SELECT staff.digest, staff.expires_at, owner.expires_at AS owner_expires
        FROM setup_staff_access AS staff JOIN setup_session AS owner USING (singleton)
        WHERE staff.instance_id = ? AND staff.kind = 'invite' AND owner.mfa_verified = 1 AND owner.expires_at > ?
      `).get(this.instanceId, now)
      if (typeof issued?.owner_expires !== 'number' || !matchesToken(issued, invitation, now)) return null
      const session = randomBytes(32).toString('hex')
      this.db.prepare("UPDATE setup_staff_access SET kind = 'session', digest = ?, expires_at = ? WHERE singleton = 1")
        .run(tokenDigest(session), issued.owner_expires)
      return { session, expiresAt: issued.owner_expires }
    })
  }

  revokeStaffAccess(token: string, idempotencyKey?: string) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token, true)
      if (!ownerId) return 'unauthorized'
      const decision = this.decideOwner(ownerId, 'setup.staff.revoke')
      if (decision.code !== 'allowed') return 'unauthorized'
      return this.journalGuardOperation({
        ownerId, action: 'setup.staff.revoke', revision: decision.policyRevision,
        key: idempotencyKey ?? randomUUID(), result: 'revoked', request: [], ready: true,
        apply: () => this.db.exec('DELETE FROM setup_staff_access WHERE singleton = 1'),
      })
    })
  }

  readStaffSetupSnapshot(token: string, target: GuardTarget = this.localInstallation()) {
    return this.transaction(() => {
      const now = this.now()
      const staff = this.db.prepare(`
        SELECT staff.actor_id, staff.digest, staff.expires_at
        FROM setup_staff_access AS staff JOIN setup_session AS owner USING (singleton)
        WHERE staff.instance_id = ? AND staff.kind = 'session' AND owner.mfa_verified = 1 AND owner.expires_at > ?
      `).get(this.instanceId, now)
      if (typeof staff?.actor_id !== 'string' || !matchesToken(staff, token, now)) return null
      const grant = this.localInstallation()
      const decision = decideGuard({
        id: staff.actor_id, tenant: grant.tenant, node: grant.node, role: 'staff',
        grants: [{ action: 'setup.snapshot.read', target: grant }],
      }, 'setup.snapshot.read', target)
      return decision.code === 'allowed' ? { phase: this.phase(), licenseConfigured: this.hasStagedLicense() } : null
    })
  }

  readSetupAudit(token: string, after: number) {
    if (!Number.isSafeInteger(after) || after < 0) return 'invalid_cursor'
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token, true)
      if (!ownerId || this.decideOwner(ownerId, 'setup.audit.read').code !== 'allowed') return 'unauthorized'
      return this.readAuditPage(ownerId, after, Number.MAX_SAFE_INTEGER)
    })
  }

  communityActor(token: string): Actor {
    const ownerId = this.setupSessionOwner(token, true)
    const session = this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton = 1').get()
    const actor = ownerId ? { id: ownerId, owner: true, recent: this.recentStepUp(session?.step_up_at, this.now()) === 'recent', permissions: [], rank: 100 } : this.moderation.staffActor(token)
    if (!actor) throw new DomainError('unauthorized'); return actor
  }
  communityTransaction<T>(fn:()=>T) { return this.transaction(fn) }
  communityRequest(token:string, input:Record<string,unknown>,personKey?:Uint8Array) { return this.transaction(()=>{const a=this.communityActor(token);if(input.op==='pre_enroll'){if(!personKey||input.identityVerified!==true)throw new DomainError('verified_identity_required');const player=this.moderation.enrollKnown(a,personKey,input.license,input.name);return this.community.command(a,{op:'invite',player})}return this.community.command(a,input)}) }
  communityPortal(token:string,input:Record<string,unknown>) {return this.transaction(()=>{const a=this.community.portalActor(token);if(!a)throw new DomainError('unauthorized');return this.community.portal(a,input)})}
  communityAccept(invite:unknown){return this.transaction(()=>this.community.accept(invite))}
  moderationRequest(token: string, input: Record<string, unknown>, personKey?: Uint8Array) {
    if(input.op==='game_pair') return this.gameAdmin.issue(token,input.session)
    const actorForRequest = (): Actor => {
      const ownerId = this.setupSessionOwner(token, true)
      const session = this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton = 1').get()
      const actor: Actor | null = ownerId ? { id: ownerId, owner: true, recent: this.recentStepUp(session?.step_up_at, this.now()) === 'recent', permissions: [], rank: 100 } : this.moderation.staffActor(token)
      if (!actor) throw new DomainError('unauthorized')
      return actor
    }
    let backup: string | undefined
    if (input.op === 'import_commit') {
      const preview = this.transaction(() => this.moderation.importCommand(actorForRequest(), {...input, op:'import_preview'}, personKey)) as {digest?:string; conflictCount?:number}
      if (!preview.digest || input.confirm !== preview.digest || input.acknowledge !== true) throw new DomainError('import_confirmation_required')
      if (preview.conflictCount !== 0) throw new DomainError('import_conflicts')
      if (!this.db.prepare('SELECT digest FROM nv_import WHERE digest=?').get(preview.digest)) {
        if (this.databasePath === ':memory:') throw new DomainError('persistent_backup_required')
        const dir=join(dirname(resolve(this.databasePath)), 'moderation-import-backups')
        try {
          try { mkdirSync(dir, {mode:0o700}) } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e }
          const info=lstatSync(dir)
          if (!info.isDirectory() || info.isSymbolicLink() || (info.mode & 0o077)!==0 || (process.getuid && info.uid!==process.getuid())) throw new Error('unsafe backup directory')
          if (readdirSync(dir).length>=20) throw new Error('backup quota reached')
          backup=join(dir, `${preview.digest}-${randomUUID()}.sqlite`)
          this.db.prepare('VACUUM INTO ?').run(backup)
          chmodSync(backup,0o600)
        } catch { if(backup)try{unlinkSync(backup)}catch{}; throw new DomainError('import_backup_failed') }
      }
    }
    try {
      return this.transaction(() => {
        const actor=actorForRequest()
        if (input.op === 'import_preview' || input.op === 'import_commit' || input.op === 'import_revert') return this.moderation.importCommand(actor,input,personKey)
        const result=this.moderation.command(actor,input)
        if(input.op==='privacy_delete'&&result.status==='deleted'){this.community.erasePlayer(String(input.player));new AlertBridge(this.db,this.now).erasePlayer(String(input.player))}
        return result
      })
    } catch (e) { if(backup)try{unlinkSync(backup)}catch{}; throw e }
  }
  moderationAccept(invite: unknown) { return this.transaction(() => this.moderation.accept(invite)) }
  moderationObserve(input: Parameters<Moderation['observe']>[0]) { return this.transaction(() => { this.moderation.observe(input); this.community.observe(input); this.community.expire(); return {action:this.moderation.nextEffect(),notice:this.community.nextNotice()} }) }
  moderationAdmission(person: string) { return this.transaction(() => this.moderation.admission(person)) }
  moderationResult(id: unknown, accepted: boolean) { return this.transaction(() => this.moderation.result(id,accepted)) }

  canReadRuntime(token: string, action: 'runtime.status.read' | 'runtime.console.read' | 'runtime.players.read' | 'runtime.operations.read' | 'world.map.read' | 'world.characters.read' | 'world.inventory.read' | 'world.economy.read' | 'world.network.read') {
    const ownerId = this.setupSessionOwner(token, true)
    return ownerId !== null && this.decideOwner(ownerId, action).code === 'allowed'
  }

  admitUpdate(token: string, request: { action: string; fingerprint: string; operationId: string }) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token, true)
      if (!ownerId) return 'unauthorized'
      const session = this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton = 1').get()
      const decision = this.decideOwner(ownerId, 'updates.manage', this.recentStepUp(session?.step_up_at, this.now()))
      if (decision.code !== 'allowed') return decision.code
      return this.journalGuardOperation({ ownerId, action: 'updates.manage', revision: decision.policyRevision,
        key: request.operationId, result: 'admitted', request: [request.action, request.fingerprint], ready: true,
        rejectReplay: true, apply: () => {} })
    })
  }

  admitVault(token: string, request: { action: string; fingerprint: string; operationId: string }) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token, true)
      if (!ownerId) return 'unauthorized'
      const session = this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton = 1').get()
      const decision = this.decideOwner(ownerId, 'vault.manage', this.recentStepUp(session?.step_up_at, this.now()))
      if (decision.code !== 'allowed') return decision.code
      return this.journalGuardOperation({ ownerId, action: 'vault.manage', revision: decision.policyRevision,
        key: request.operationId, result: 'admitted', request: [request.action, request.fingerprint], ready: true,
        rejectReplay: true, apply: () => {} })
    })
  }

  vaultCommit(token:string) {
    const ownerId=this.setupSessionOwner(token,true)
    const session=this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton=1').get()
    return !!ownerId&&this.decideOwner(ownerId,'vault.manage',this.recentStepUp(session?.step_up_at,this.now())).code==='allowed'
  }
  admitCluster(token: string, request: { action: string; fingerprint: string; operationId: string }) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token, true)
      if (!ownerId) return 'unauthorized'
      const session = this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton = 1').get()
      if (!['create','invite','join','revoke','leave','cancel-invites','reset-identity','queue','approve-command','cancel-command','policy','mapping','console-sharing','rollout','pause-rollout','hold-rollout','resume-rollout','rotate-key','batch','retry-batch','cancel-batch','grant','revoke-grant'].includes(request.action)) return 'denied'
      const action = ['revoke','leave','cancel-invites','revoke-grant','cancel-command','pause-rollout','hold-rollout','cancel-batch'].includes(request.action) ? 'cluster.revoke' : 'cluster.manage'
      const decision = this.decideOwner(ownerId, action, this.recentStepUp(session?.step_up_at, this.now()))
      if (decision.code !== 'allowed') return decision.code
      return this.journalGuardOperation({ ownerId, action, revision: decision.policyRevision,
        key: request.operationId, result: 'admitted', request: [request.action, request.fingerprint], ready: true,
        rejectReplay: true, apply: () => {} })
    })
  }
  clusterCommit(token:string, emergency=false) {
    const ownerId=this.setupSessionOwner(token,true)
    const session=this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton=1').get()
    return !!ownerId&&this.decideOwner(ownerId,emergency?'cluster.revoke':'cluster.manage',this.recentStepUp(session?.step_up_at,this.now())).code==='allowed'
  }

  admitConnect(token: string, request: { action: string; fingerprint: string; operationId: string }) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token, true)
      if (!ownerId) return 'unauthorized'
      const session = this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton = 1').get()
      if (!['issue','revoke','hook-enable','hook-disable','catalog','catalog-fetch','catalog-install','install','enable','disable','rollback','remove','run','provider-read','peer-read'].includes(request.action)) return 'denied'
      const action = ['revoke','hook-disable','disable'].includes(request.action) ? 'connect.revoke' : 'connect.manage'
      const decision = this.decideOwner(ownerId, action, this.recentStepUp(session?.step_up_at, this.now()))
      if (decision.code !== 'allowed') return decision.code
      return this.journalGuardOperation({ ownerId, action, revision: decision.policyRevision,
        key: request.operationId, result: 'admitted', request: [request.action, request.fingerprint], ready: true,
        rejectReplay: true, apply: () => {} })
    })
  }
  connectCommit(token:string, emergency=false) {
    const ownerId=this.setupSessionOwner(token,true)
    const session=this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton=1').get()
    return !!ownerId&&this.decideOwner(ownerId,emergency?'connect.revoke':'connect.manage',this.recentStepUp(session?.step_up_at,this.now())).code==='allowed'
  }

  admitIntelligence(token: string, request: { action: string; fingerprint: string; operationId: string }) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token, true)
      if (!ownerId) return 'unauthorized'
      const session = this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton = 1').get()
      if (!['thresholds','feedback','consent-ai','revoke-ai','analyze','workflow-save','workflow-revoke','pause','resume','run-approve'].includes(request.action)) return 'denied'
      const action = ['revoke-ai','workflow-revoke','pause'].includes(request.action) ? 'intelligence.revoke' : 'intelligence.manage'
      const decision = this.decideOwner(ownerId, action, this.recentStepUp(session?.step_up_at, this.now()))
      if (decision.code !== 'allowed') return decision.code
      return this.journalGuardOperation({ ownerId, action, revision: decision.policyRevision,
        key: request.operationId, result: 'admitted', request: [request.action, request.fingerprint], ready: true,
        rejectReplay: true, apply: () => {} })
    })
  }
  intelligenceCommit(token:string, emergency=false) {
    const ownerId=this.setupSessionOwner(token,true)
    const session=this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton=1').get()
    return !!ownerId&&this.decideOwner(ownerId,emergency?'intelligence.revoke':'intelligence.manage',this.recentStepUp(session?.step_up_at,this.now())).code==='allowed'
  }

  admitStudio(token: string, request: { action: string; fingerprint: string; operationId: string }) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token, true)
      if (!ownerId) return 'unauthorized'
      const session = this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton = 1').get()
      const decision = this.decideOwner(ownerId, 'studio.write', this.recentStepUp(session?.step_up_at, this.now()))
      if (decision.code !== 'allowed') return decision.code
      return this.journalGuardOperation({ ownerId, action: 'studio.write', revision: decision.policyRevision,
        key: request.operationId, result: 'admitted', request: [request.action, request.fingerprint], ready: true,
        rejectReplay: true, apply: () => {} })
    })
  }

  studioCommit(token:string) {
    const ownerId=this.setupSessionOwner(token,true)
    const session=this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton=1').get()
    return !!ownerId&&this.decideOwner(ownerId,'studio.write',this.recentStepUp(session?.step_up_at,this.now())).code==='allowed'
  }
  studioRead(token:string) {
    const ownerId=this.setupSessionOwner(token,true)
    return !!ownerId&&this.decideOwner(ownerId,'studio.read').code==='allowed'
  }
  observabilityCommit(token:string) {
    const ownerId=this.setupSessionOwner(token,true)
    const session=this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton=1').get()
    return !!ownerId&&this.decideOwner(ownerId,'observability.manage',this.recentStepUp(session?.step_up_at,this.now())).code==='allowed'
  }
  worldCommit(token:string) {
    const ownerId=this.setupSessionOwner(token,true)
    const session=this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton=1').get()
    return !!ownerId&&this.decideOwner(ownerId,'world.duty.write',this.recentStepUp(session?.step_up_at,this.now())).code==='allowed'
  }
  alertsAdmin(token:string,input:Record<string,unknown>) {return this.transaction(()=>new AlertBridge(this.db,this.now).admin(this.communityActor(token),input))}
  alertsIntake(input:Record<string,unknown>) {return this.transaction(()=>new AlertBridge(this.db,this.now).intake(input))}
  admitRuntimeEffect(token: string, request: RuntimeRequest) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token, true)
      if (!ownerId) return 'unauthorized'
      const action = request.effect === 'incident.export' ? 'observability.export' : request.effect.startsWith('incident.') || request.effect === 'profile.capture' ? 'observability.manage' : request.effect === 'framework.duty' ? 'world.duty.write' : request.effect === 'command' ? 'runtime.console.write' : request.effect === 'player.kick' ? 'runtime.players.write' : request.effect.startsWith('resource.') ? 'runtime.resources.write' : 'runtime.lifecycle.write'
      const session = this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton = 1').get()
      const challenge = this.recentStepUp(session?.step_up_at, this.now())
      const decision = this.decideOwner(ownerId, action, challenge)
      if (decision.code !== 'allowed') return decision.code
      // The confirmed audit receipt records the admission, not the external effect.
      if(request.effect==='framework.duty'&&(typeof request.reason!=='string'||!request.reason.trim()||request.reason.length>240||/[\p{Cc}\p{Cf}]/u.test(request.reason)))return 'reason_required'
      const admitted = `admitted:${request.effect}` as const
      const result = this.journalGuardOperation({
        ownerId, action, revision: decision.policyRevision, key: request.operationId,
        result: admitted, request: [request.effect, String(request.generation), request.fingerprint],
        ready: true, rejectReplay: true, apply: () => {if(request.effect==='framework.duty')this.db.prepare('INSERT INTO nv_world_action VALUES(?,?,?,?)').run(request.operationId,ownerId,request.reason!,this.now())},
      })
      return result === admitted ? 'admitted' : result
    })
  }

  applyPrivacyRequest(token: string, request: PrivacyRequest, idempotencyKey?: string) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token, true)
      if (!ownerId) return 'unauthorized'
      const now = this.now()
      const session = this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton = 1').get()
      const action = `privacy.${request.operation}` as const
      const decision = this.decideOwner(ownerId, action, this.recentStepUp(session?.step_up_at, now))
      if (decision.code !== 'allowed') return decision.code
      const legalHold = this.db.prepare('SELECT legal_hold FROM setup_privacy_policy WHERE singleton = 1').get()?.legal_hold === 1
      if (request.operation !== 'hold' && request.operation !== 'export' && legalHold) return 'legal_hold'
      const after = request.operation === 'export' ? request.after ?? 0 : 0
      if (!Number.isSafeInteger(after) || after < 0) return 'invalid_cursor'
      const result = this.journalGuardOperation({
        ownerId, action, revision: decision.policyRevision, key: idempotencyKey ?? randomUUID(),
        result: 'recorded', request: request.operation === 'hold' ? [String(request.enabled)] : [request.domain, String(after)],
        ready: true,
        apply: () => {
          if (request.operation === 'hold') {
            this.db.prepare('UPDATE setup_privacy_policy SET legal_hold = ? WHERE singleton = 1').run(Number(request.enabled))
          } else if (request.operation !== 'export') {
            const cutoff = request.operation === 'retention' ? now - privacyRetentionMs : now
            const sql = request.domain === 'setup'
              ? 'DELETE FROM setup_events WHERE occurred_at <= ? AND (owner_id IS NULL OR owner_id = ?)'
              : 'DELETE FROM owner_credential_events WHERE occurred_at <= ? AND owner_id = ?'
            this.db.prepare(sql).run(cutoff, ownerId)
          }
        },
      })
      if (result !== 'recorded') return result
      if (request.operation !== 'export') return { status: result }

      const sql = request.domain === 'setup'
        ? 'SELECT sequence, kind, occurred_at FROM setup_events WHERE sequence > ? AND (owner_id IS NULL OR owner_id = ?) ORDER BY sequence LIMIT ?'
        : 'SELECT sequence, kind, occurred_at FROM owner_credential_events WHERE sequence > ? AND owner_id = ? ORDER BY sequence LIMIT ?'
      const activity = this.db.prepare(sql).all(after, ownerId, privacyPageSize + 1)
      const more = activity.length > privacyPageSize
      if (more) activity.pop()
      const profile = this.db.prepare(`SELECT username, created_at, timezone FROM installation_owner
        JOIN installation_setup USING (singleton) WHERE id = ?`).get(ownerId)
      return {
        status: result, domain: request.domain, legalHold, retentionDays: privacyRetentionMs / 86400000,
        profile, activities: activity, nextAfter: more ? activity.at(-1)?.sequence : null,
      }
    })
  }

  verifySetupAudit(token: string) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token, true)
      if (!ownerId || this.decideOwner(ownerId, 'setup.audit.read').code !== 'allowed') return 'unauthorized'
      if (!this.auditKey) return 'anchor_unavailable'
      const anchor = checkGuardAnchor(this.db, this.instanceId, this.auditKey)
      if (!anchor) return 'anchor_unavailable'
      verifyGuardReceipts(this.db, this.instanceId, anchor)
      return { instanceId: this.instanceId, format: guardHeadFormat, ...anchor }
    })
  }

  exportSetupAudit(token: string, after: number, checkpoint?: GuardCheckpoint) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token, true)
      if (!ownerId || this.decideOwner(ownerId, 'setup.audit.read').code !== 'allowed') return 'unauthorized'
      if (!Number.isSafeInteger(after) || after < 0 || (!checkpoint && after !== 0)) return 'invalid_cursor'
      if (!this.auditKey) return 'anchor_unavailable'
      const anchor = checkGuardAnchor(this.db, this.instanceId, this.auditKey)
      if (!anchor) return 'anchor_unavailable'
      verifyGuardReceipts(this.db, this.instanceId, anchor)
      if (checkpoint && !matchesGuardCheckpoint(this.db, this.instanceId, this.auditKey, checkpoint, anchor)) {
        return 'checkpoint_mismatch'
      }
      const head = checkpoint ?? { instanceId: this.instanceId, format: guardHeadFormat, ...anchor }
      if (after > head.sequence) return 'invalid_cursor'
      return {
        format: 'nodeveyr:guard-export:v1',
        head: { instanceId: head.instanceId, format: head.format, sequence: head.sequence,
          digest: head.digest, authenticator: head.authenticator },
        after,
        ...this.readAuditPage(ownerId, after, head.sequence),
      }
    })
  }

  private readAuditPage(ownerId: string, after: number, through: number) {
    const limit = 5
    const events = this.db.prepare(`
      SELECT audit.sequence AS sequence, audit.operation_id AS operationId,
        audit.occurred_at AS occurredAt, audit.outcome,
        operation.action, operation.result, operation.policy_revision AS policyRevision
      FROM guard_audit AS audit
      JOIN guard_operations AS operation ON operation.id = audit.operation_id
      WHERE operation.actor_id = ? AND operation.tenant = ? AND operation.node = ?
        AND audit.sequence > ? AND audit.sequence <= ?
      ORDER BY audit.sequence
      LIMIT ?
    `).all(ownerId, this.instanceId, this.instanceId, after, through, limit + 1)
    const page = events.slice(0, limit)
    return { events: page, nextAfter: events.length > limit ? (page.at(-1)?.sequence ?? null) : null }
  }

  revokeSetupSession(token: string): void {
    this.transaction(() => {
      const session = this.db.prepare('SELECT digest, expires_at FROM setup_session WHERE singleton = 1').get()
      if (matchesToken(session, token, this.now())) {
        this.db.exec('DELETE FROM setup_session WHERE singleton = 1')
      }
    })
  }

  private setupSessionOwner(token: string, verified = false): string | null {
    const session = this.db.prepare(`
      SELECT owner.id, session.digest, session.expires_at
      FROM setup_session AS session
      JOIN installation_owner AS owner ON owner.id = session.owner_id
      JOIN installation_setup AS setup ON setup.singleton = owner.singleton
      WHERE session.singleton = 1 AND session.mfa_verified = ?
        AND (setup.phase = 'mfa_enrollment') = (session.mfa_verified = 0)
        AND setup.phase <> 'owner_claim'
    `).get(Number(verified))
    return typeof session?.id === 'string' && matchesToken(session, token, this.now()) ? session.id : null
  }

  enrollmentSecret(token: string, create: (ownerId: string) => Buffer) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token)
      if (!ownerId) return null
      const stored = this.db.prepare('SELECT envelope FROM owner_totp WHERE owner_id = ?').get(ownerId)
      if (stored?.envelope instanceof Uint8Array) return { ownerId, envelope: stored.envelope }
      const envelope = create(ownerId)
      this.db.prepare('INSERT INTO owner_totp (owner_id, envelope) VALUES (?, ?)').run(ownerId, envelope)
      return { ownerId, envelope }
    })
  }

  confirmEnrollment(token: string, verify: VerifyTOTP) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token)
      if (!ownerId) return 'unauthorized'
      const stored = this.db.prepare('SELECT envelope FROM owner_totp WHERE owner_id = ? AND last_used_step IS NULL').get(ownerId)
      if (!(stored?.envelope instanceof Uint8Array)) return 'enrollment_required'
      const now = this.now()
      const step = verify(ownerId, stored.envelope, now)
      if (step === null) return 'invalid_code'
      this.db.prepare('UPDATE owner_totp SET last_used_step = ? WHERE owner_id = ?').run(step, ownerId)
      const phase = this.db.prepare('SELECT resume_phase FROM owner_reenrollment WHERE singleton = 1').get()?.resume_phase ??
        'secret_staging'
      this.db.prepare('UPDATE installation_setup SET phase = ? WHERE singleton = 1').run(phase)
      this.db.exec('DELETE FROM owner_reenrollment WHERE singleton = 1')
      return { session: this.replaceSetupSession(ownerId, now, true, now), phase }
    })
  }

  hasStagedLicense(): boolean {
    return Boolean(this.db.prepare('SELECT 1 FROM staged_game_license WHERE singleton = 1').get())
  }

  readStagedLicense() {
    const row = this.db.prepare('SELECT owner_id, envelope FROM staged_game_license WHERE singleton = 1').get()
    return typeof row?.owner_id === 'string' && row.envelope instanceof Uint8Array
      ? { ownerId: row.owner_id, envelope: row.envelope } : null
  }

  advanceGameSetup(token: string, action: 'stage' | 'defer', license?: StagedLicense, idempotencyKey?: string) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token, true)
      if (!ownerId) return 'unauthorized'
      const phase = this.phase()
      if (action === 'stage') {
        if (!license || (idempotencyKey === undefined && phase !== 'secret_staging')) return 'wrong_phase'
        const { step_up_at: verifiedAt } = this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton = 1').get() ?? {}
        const decision = this.decideOwner(ownerId, 'setup.license.write', this.recentStepUp(verifiedAt, this.now()))
        if (decision.code !== 'allowed') return decision.code === 'step_up_required' ? decision.code : 'unauthorized'
        return this.journalGuardOperation({
          ownerId, action: 'setup.license.write', revision: decision.policyRevision,
          key: idempotencyKey ?? randomUUID(), result: 'allocation_readiness',
          request: ['game-license', 'fxserver', license.fingerprint],
          ready: phase === 'secret_staging',
          apply: () => {
            this.db.prepare('INSERT INTO staged_game_license VALUES (1, ?, ?)').run(ownerId, license.seal(ownerId))
            this.db.exec("UPDATE installation_setup SET phase = 'allocation_readiness' WHERE singleton = 1")
          },
        })
      }
      const decision = this.decideOwner(ownerId, 'setup.defer')
      if (decision.code !== 'allowed') return 'unauthorized'
      if (phase === 'game_deferred' && idempotencyKey === undefined) return phase
      return this.journalGuardOperation({
        ownerId, action: 'setup.defer', revision: decision.policyRevision,
        key: idempotencyKey ?? randomUUID(), result: 'game_deferred', request: [], ready: true,
        apply: () => this.db.exec("UPDATE installation_setup SET phase = 'game_deferred' WHERE singleton = 1 AND phase <> 'game_deferred'"),
      })
    })
  }

  private journalGuardOperation<Result extends string>(operation: {
    ownerId: string
    action: GuardAction
    revision: number
    key: string
    result: Result
    request: string[]
    ready: boolean
    rejectReplay?: boolean
    apply: () => void
  }) {
    const { ownerId, action, revision, key, result, request, ready, apply } = operation
    const anchor = checkGuardAnchor(this.db, this.instanceId, this.auditKey)
    if (this.auditKey && !anchor) throw new Error('Missing audit authenticator')
    const target = this.instanceId
    const keyDigest = tokenDigest(key).toString('hex')
    const requestDigest = createHash('sha256').update(JSON.stringify([ownerId, target, target, action, ...request])).digest('hex')
    const existing = this.db.prepare(`SELECT request_digest, result FROM guard_operations
      WHERE actor_id = ? AND tenant = ? AND node = ? AND key_digest = ?`).get(ownerId, target, target, keyDigest)
    if (existing) {
      return !operation.rejectReplay && existing.request_digest === requestDigest && existing.result === result
        ? result : 'operation_conflict'
    }
    if (!ready) return 'wrong_phase'
    const id = randomUUID()
    this.db.prepare('INSERT INTO guard_operations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(id, ownerId, target, target, action, requestDigest, keyDigest, result, revision)
    const now = this.now()
    const eventScope = [id, ownerId, target, target, action, requestDigest, result, revision]
    this.appendGuardAudit(id, 'ACCEPTED', now, eventScope)
    apply()
    this.appendGuardAudit(id, 'CONFIRMED', now, eventScope)
    if (this.auditKey) sealGuardAnchor(this.db, this.instanceId, this.auditKey, readGuardHead(this.db))
    return result
  }

  private appendGuardAudit(id: string, outcome: 'ACCEPTED' | 'CONFIRMED', now: number, eventScope: (string | number)[]) {
    const previous = readGuardHead(this.db)
    const sequence = previous.sequence + 1
    const previousDigest = previous.digest
    const digest = auditReceiptDigest(sequence, previousDigest, now, outcome, eventScope)
    this.db.prepare('INSERT INTO guard_audit VALUES (?, ?, ?, ?, ?, ?)').run(sequence, id, now, outcome, previousDigest, digest)
  }

  private decideOwner(ownerId: string, action: GuardAction, challenge?: GuardChallenge, reason?: StaffInviteReason) {
    const scope = { tenant: this.instanceId, node: this.instanceId }
    return decideGuard({ ...scope, id: ownerId, role: 'owner' }, action, action === 'setup.license.write'
      ? { ...scope, resource: 'game-license', id: 'fxserver' }
      : this.localInstallation(), challenge, reason)
  }

  private localInstallation(): GuardTarget {
    return { tenant: this.instanceId, node: this.instanceId, resource: 'installation', id: this.instanceId }
  }

  private recentStepUp(verifiedAt: unknown, now: number): GuardChallenge {
    return typeof verifiedAt === 'number' && verifiedAt <= now && now - verifiedAt < stepUpLifetimeMs ? 'recent' : 'none'
  }

  hasActiveClaim(token: string): boolean {
    return this.matchesClaim(token, this.now())
  }

  private replaceSetupSession(ownerId: string, now: number, verified = false, stepUpAt: number | null = null): string {
    const session = randomBytes(32).toString('hex')
    this.db.exec('DELETE FROM setup_staff_access WHERE singleton = 1')
    this.db.prepare(`INSERT INTO setup_session (singleton, owner_id, digest, expires_at, mfa_verified, step_up_at)
      VALUES (1, ?, ?, ?, ?, ?)
      ON CONFLICT(singleton) DO UPDATE SET owner_id = excluded.owner_id,
        digest = excluded.digest, expires_at = excluded.expires_at, mfa_verified = excluded.mfa_verified,
        step_up_at = excluded.step_up_at`)
      .run(ownerId, tokenDigest(session), now + sessionLifetimeMs, Number(verified), stepUpAt)
    return session
  }

  private matchesClaim(token: string, now: number): boolean {
    const claim = this.db.prepare('SELECT digest, expires_at FROM setup_claim WHERE singleton = 1').get()
    return matchesToken(claim, token, now)
  }

  private transaction<T>(operation: () => T): T {
    this.db.exec('BEGIN IMMEDIATE')
    try {
      const result = operation()
      this.db.exec('COMMIT')
      return result
    } catch (error) {
      if (this.db.isTransaction) this.db.exec('ROLLBACK')
      throw error
    }
  }
}

function matchesToken(row: { digest?: unknown, expires_at?: unknown } | undefined, token: string, now: number): boolean {
  return token.length === 64 && tokenSyntax.test(token) &&
    row?.digest instanceof Uint8Array && row.digest.length === 32 &&
    typeof row.expires_at === 'number' && row.expires_at > now &&
    timingSafeEqual(row.digest, tokenDigest(token))
}

function tokenDigest(token: string): Buffer {
  return createHash('sha256').update(token, 'ascii').digest()
}
