import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { decideGuard, type GuardAction, type GuardChallenge } from './guard.ts'

const claimLifetimeMs = 15 * 60 * 1000
const sessionLifetimeMs = 15 * 60 * 1000
const stepUpLifetimeMs = 5 * 60 * 1000
const tokenSyntax = /^[0-9a-f]{64}$/
const recoveryCodeCount = 8
export const recoveryCodePattern = '^[0-9a-f]{32}$'
const recoveryCodeSyntax = new RegExp(recoveryCodePattern)
type VerifyTOTP = (ownerId: string, envelope: Uint8Array, now: number) => number | null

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
}]

export class SetupStore {
  private readonly db: DatabaseSync
  private readonly now: () => number
  private readonly instanceId: string

  constructor(databasePath: string, now: () => number = Date.now, instanceId = 'local') {
    this.now = now
    this.instanceId = instanceId
    this.db = new DatabaseSync(databasePath, { timeout: 500 })
    try {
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

  changeOwnerCredentials(token: string, priorVerifier: string, username: string, passwordVerifier: string, verify: VerifyTOTP) {
    return this.transaction(() => {
      const owner = this.setupOwner()
      if (!owner || owner.verifier !== priorVerifier || owner.id !== this.setupSessionOwner(token, true) ||
          this.decideOwner(owner.id, 'owner.credentials.write').code === 'denied') {
        return 'unauthorized'
      }
      if (!this.consumeTOTP(owner.id, this.now(), verify)) return 'invalid_code'
      if (this.decideOwner(owner.id, 'owner.credentials.write', 'fresh').code !== 'allowed') return 'unauthorized'
      this.resetOwnerCredentials(owner, username, passwordVerifier, 'credentials_changed')
      return 'changed'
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
    const stored = this.db.prepare('SELECT envelope, last_used_step FROM owner_totp WHERE owner_id = ?').get(ownerId)
    if (!(stored?.envelope instanceof Uint8Array) || typeof stored.last_used_step !== 'number') return false
    const step = verify(ownerId, stored.envelope, now)
    if (step === null || step <= stored.last_used_step) return false
    this.db.prepare('UPDATE owner_totp SET last_used_step = ? WHERE owner_id = ?').run(step, ownerId)
    return true
  }

  hasSetupSession(token: string, verified = false): boolean {
    return this.setupSessionOwner(token, verified) !== null
  }

  canReadSetupSnapshot(token: string, verified: boolean): boolean {
    const ownerId = this.setupSessionOwner(token, verified)
    return ownerId !== null && this.decideOwner(ownerId, 'setup.snapshot.read').code === 'allowed'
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

  advanceGameSetup(token: string, action: 'stage' | 'defer', seal?: (ownerId: string) => Buffer, idempotencyKey?: string) {
    return this.transaction(() => {
      const ownerId = this.setupSessionOwner(token, true)
      if (!ownerId) return 'unauthorized'
      const phase = this.phase()
      if (action === 'stage') {
        if (phase !== 'secret_staging' || !seal) return 'wrong_phase'
        const { step_up_at: verifiedAt } = this.db.prepare('SELECT step_up_at FROM setup_session WHERE singleton = 1').get() ?? {}
        const now = this.now()
        const recent = typeof verifiedAt === 'number' && verifiedAt <= now && now - verifiedAt < stepUpLifetimeMs
        const decision = this.decideOwner(ownerId, 'setup.license.write', recent ? 'recent' : 'none')
        if (decision.code !== 'allowed') return decision.code === 'denied' ? 'unauthorized' : decision.code
        this.db.prepare('INSERT INTO staged_game_license VALUES (1, ?, ?)').run(ownerId, seal(ownerId))
        this.db.exec("UPDATE installation_setup SET phase = 'allocation_readiness' WHERE singleton = 1")
        return 'allocation_readiness'
      }
      const decision = this.decideOwner(ownerId, 'setup.defer')
      if (decision.code !== 'allowed') return 'unauthorized'
      if (phase === 'game_deferred' && idempotencyKey === undefined) return phase
      return this.journalGameDeferral(ownerId, decision.policyRevision, idempotencyKey ?? randomUUID())
    })
  }

  private journalGameDeferral(ownerId: string, revision: number, key: string) {
    const target = this.instanceId
    const action = 'setup.defer'
    const result = 'game_deferred'
    const keyDigest = tokenDigest(key).toString('hex')
    const requestDigest = createHash('sha256').update(JSON.stringify([ownerId, target, target, action])).digest('hex')
    const existing = this.db.prepare(`SELECT request_digest, result FROM guard_operations
      WHERE actor_id = ? AND tenant = ? AND node = ? AND key_digest = ?`).get(ownerId, target, target, keyDigest)
    if (existing) return existing.request_digest === requestDigest && existing.result === result ? result : 'operation_conflict'
    const id = randomUUID()
    this.db.prepare('INSERT INTO guard_operations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(id, ownerId, target, target, action, requestDigest, keyDigest, result, revision)
    const now = this.now()
    const eventScope = [id, ownerId, target, target, action, requestDigest, result, revision]
    this.appendGuardAudit(id, 'ACCEPTED', now, eventScope)
    this.db.exec("UPDATE installation_setup SET phase = 'game_deferred' WHERE singleton = 1 AND phase <> 'game_deferred'")
    this.appendGuardAudit(id, 'CONFIRMED', now, eventScope)
    return result
  }

  private appendGuardAudit(id: string, outcome: 'ACCEPTED' | 'CONFIRMED', now: number, eventScope: (string | number)[]) {
    const previous = this.db.prepare('SELECT sequence, digest FROM guard_audit ORDER BY sequence DESC LIMIT 1').get()
    const sequence = Number(previous?.sequence ?? 0) + 1
    const previousDigest = typeof previous?.digest === 'string' ? previous.digest : '0'.repeat(64)
    const digest = createHash('sha256').update(JSON.stringify([sequence, previousDigest, now, outcome, eventScope])).digest('hex')
    this.db.prepare('INSERT INTO guard_audit VALUES (?, ?, ?, ?, ?, ?)').run(sequence, id, now, outcome, previousDigest, digest)
  }

  private decideOwner(ownerId: string, action: GuardAction, challenge?: GuardChallenge) {
    const scope = { tenant: this.instanceId, node: this.instanceId }
    return decideGuard({ ...scope, id: ownerId, role: 'owner' }, action, action === 'setup.license.write'
      ? { ...scope, resource: 'game-license', id: 'fxserver' }
      : { ...scope, resource: 'installation', id: this.instanceId }, challenge)
  }

  hasActiveClaim(token: string): boolean {
    return this.matchesClaim(token, this.now())
  }

  private replaceSetupSession(ownerId: string, now: number, verified = false, stepUpAt: number | null = null): string {
    const session = randomBytes(32).toString('hex')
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
