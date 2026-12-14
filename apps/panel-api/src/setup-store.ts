import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'

const claimLifetimeMs = 15 * 60 * 1000
const claimSyntax = /^[0-9a-f]{64}$/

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
}]

export class SetupStore {
  private readonly db: DatabaseSync
  private readonly now: () => number

  constructor(databasePath: string, now: () => number = Date.now) {
    this.now = now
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
        .run(claimDigest(token), expiresAt)
      this.db.prepare('INSERT INTO setup_events (kind, occurred_at) VALUES (?, ?)')
        .run(existing ? 'claim_reissued' : 'claim_issued', now)
      return { token, expiresAt }
    })
  }

  // The trusted application service supplies a validated username, timezone and derived password verifier.
  claimOwner(token: string, owner: { username: string, timezone: string, passwordVerifier: string }): boolean {
    return this.transaction(() => {
      if (this.phase() !== 'owner_claim') return false
      const now = this.now()
      if (!this.matchesClaim(token, now)) return false

      const id = randomUUID()
      this.db.prepare('INSERT INTO installation_owner VALUES (1, ?, ?, ?, ?)')
        .run(id, owner.username, owner.passwordVerifier, now)
      this.db.prepare("UPDATE installation_setup SET phase = 'mfa_enrollment', timezone = ? WHERE singleton = 1")
        .run(owner.timezone)
      this.db.exec('DELETE FROM setup_claim WHERE singleton = 1')
      this.db.prepare("INSERT INTO setup_events (kind, occurred_at, owner_id) VALUES ('owner_claimed', ?, ?)")
        .run(now, id)
      return true
    })
  }

  hasActiveClaim(token: string): boolean {
    return this.matchesClaim(token, this.now())
  }

  private matchesClaim(token: string, now: number): boolean {
    if (token.length !== 64 || !claimSyntax.test(token)) return false
    const claim = this.db.prepare('SELECT digest, expires_at FROM setup_claim WHERE singleton = 1').get()
    return claim?.digest instanceof Uint8Array && claim.digest.length === 32 &&
      typeof claim.expires_at === 'number' && claim.expires_at > now &&
      timingSafeEqual(claim.digest, claimDigest(token))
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

function claimDigest(token: string): Buffer {
  return createHash('sha256').update(token, 'ascii').digest()
}
