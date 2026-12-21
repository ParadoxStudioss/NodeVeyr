import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { argon2Sync, createHash, createSecretKey, randomBytes } from 'node:crypto'
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { OwnerClaim } from '../apps/panel-api/src/owner-claim.ts'
import { openCredential, sealCredential } from '../apps/panel-api/src/credential-envelope.ts'
import { SetupStore } from '../apps/panel-api/src/setup-store.ts'

const owner = {
  username: 'fixture-owner',
  timezone: 'Europe/Budapest',
  passwordVerifier: 'fixture-verifier',
}

function fixtureDatabase(t) {
  const directory = mkdtempSync(join(tmpdir(), 'nodeveyr-setup-'))
  t.after(() => rmSync(directory, { recursive: true, force: true }))
  return join(directory, 'app.sqlite')
}

test('a fresh app database matches the packaged Core schema baseline', t => {
  const updater = readFileSync(new URL('../internal/updater/store_linux.go', import.meta.url), 'utf8')
  const baseline = updater.match(/^const BaseSchema = (\d+)$/m)
  assert.ok(baseline, 'Core must declare the base release schema')
  const path = fixtureDatabase(t)
  const store = new SetupStore(path)
  store.close()
  const inspection = new DatabaseSync(path, { readOnly: true })
  try {
    const { count } = inspection.prepare('SELECT count(*) AS count FROM app_migrations').get()
    assert.equal(count, Number(baseline[1]))
  } finally {
    inspection.close()
  }
})

test('owner claim validates inputs and persists a salted Argon2id verifier', async t => {
  const path = fixtureDatabase(t)
  const store = new SetupStore(path)
  const inspection = new DatabaseSync(path, { readOnly: true })
  try {
    const service = new OwnerClaim(store)
    const { token } = store.issueClaim()
    const password = 'Synthetic setup fixture password'
    const input = { token, username: 'Fixture-Owner', timezone: 'Europe/Budapest', password }
    assert.equal(await service.submit({ ...input, timezone: '+01:00' }), 'invalid_input')
    assert.equal(await service.submit({ ...input, password: 'short' }), 'invalid_input')
    assert.equal(await service.submit({ ...input, token: 'invalid' }), 'invalid_claim')
    const submission = service.submit(input)
    assert.equal(await service.submit(input), 'busy')
    const result = await submission
    assert.match(result.session, /^[a-f0-9]{64}$/)
    assert.equal(store.hasSetupSession(result.session), true)
    const row = inspection.prepare('SELECT username, password_verifier FROM installation_owner').get()
    assert.equal(row.username, 'fixture-owner')
    const [, algorithm, version, cost, salt, hash] = row.password_verifier.split('$')
    assert.equal(algorithm, 'argon2id')
    assert.equal(version, 'v=19')
    assert.equal(cost, 'm=19456,t=3,p=1')
    const nonce = Buffer.from(salt, 'base64')
    assert.equal(nonce.length, 16)
    const recomputed = argon2Sync('argon2id', {
      nonce, message: Buffer.from(password), memory: 19456, passes: 3, parallelism: 1, tagLength: 32,
    })
    assert.deepEqual(Buffer.from(hash, 'base64'), recomputed)
  } finally {
    inspection.close()
    store.close()
  }
})

test('claim expiry, reissue and resume persist without retaining a raw claim', t => {
  const path = fixtureDatabase(t)
  let now = 1760000000000
  let store = new SetupStore(path, () => now)
  try {
    const first = store.issueClaim()
    now = first.expiresAt
    assert.equal(store.claimOwner(first.token, owner), null)
    const superseded = store.issueClaim()
    const active = store.issueClaim()
    assert.equal(store.claimOwner(superseded.token, owner), null)
    assert.equal(store.claimOwner('0'.repeat(64), owner), null)
    assert.equal(store.claimOwner(active.token + 'x', owner), null)

    const inspection = new DatabaseSync(path, { readOnly: true })
    try {
      const { digest } = inspection.prepare('SELECT digest FROM setup_claim').get()
      assert.equal(digest.length, 32)
      assert.notEqual(Buffer.from(digest).toString('hex'), active.token)
    } finally {
      inspection.close()
    }

    store.close()
    store = new SetupStore(path, () => now)
    assert.equal(store.phase(), 'owner_claim')
    const session = store.claimOwner(active.token, owner)
    assert.match(session, /^[a-f0-9]{64}$/)
    store.close()
    store = new SetupStore(path, () => now)
    assert.equal(store.phase(), 'mfa_enrollment')
    assert.equal(store.claimOwner(active.token, owner), null)
    assert.equal(store.issueClaim(), null)
    assert.equal(store.hasSetupSession(active.token), false)
    assert.equal(store.hasSetupSession(session + 'x'), false)
    assert.equal(store.hasSetupSession(session), true)
    now += 15 * 60 * 1000
    assert.equal(store.hasSetupSession(session), false)
  } finally {
    store.close()
  }
})

test('a pre-session owner can resume after the schema upgrade', async t => {
  const path = fixtureDatabase(t)
  let store = new SetupStore(path)
  const { token } = store.issueClaim()
  const username = 'fixture-owner'
  const password = 'Synthetic migration fixture password'
  const nonce = randomBytes(16)
  const tag = argon2Sync('argon2id', {
    nonce, message: Buffer.from(password), memory: 19456, passes: 2, parallelism: 1, tagLength: 32,
  })
  const passwordVerifier = '$argon2id$v=19$m=19456,t=2,p=1$' + [nonce, tag]
    .map(bytes => bytes.toString('base64').replace(/=+$/, '')).join('$')
  const original = store.claimOwner(token, { ...owner, passwordVerifier })
  store.close()
  const legacy = new DatabaseSync(path)
  for (const row of legacy.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND (name LIKE 'nv_%' OR name LIKE 'cv_%')").all()) legacy.exec('DROP TABLE '+row.name)
  legacy.exec(`
    DROP TABLE setup_privacy_policy; DROP TABLE setup_staff_access; DROP TABLE guard_audit_anchor; DROP TABLE guard_audit;
    DROP TABLE guard_operations;
    DROP TABLE owner_reenrollment;
    DROP TABLE owner_credential_events;
    DROP TABLE owner_recovery_code;
    DROP TABLE staged_game_license;
    DROP TABLE owner_totp;
    DROP TABLE setup_session;
    DELETE FROM app_migrations WHERE version > 1
  `)
  legacy.close()
  store = new SetupStore(path)
  try {
    assert.equal(store.hasSetupSession(original), false)
    assert.equal(await new OwnerClaim(store).resume({ username, password: password + '!' }), 'invalid_credentials')
    assert.equal(store.setupOwner().verifier, passwordVerifier)
    const resumed = await new OwnerClaim(store).resume({ username, password })
    assert.match(resumed.session, /^[a-f0-9]{64}$/)
    assert.match(store.setupOwner().verifier, /m=19456,t=3,p=1/)
    assert.equal(store.hasSetupSession(resumed.session), true)
    assert.equal(store.issueClaim(), null)
  } finally {
    store.close()
  }
})

test('a migration 3 enrollment can resume and stage a license without retaining plaintext', t => {
  const path = fixtureDatabase(t)
  let store = new SetupStore(path)
  const { token } = store.issueClaim()
  const oldSession = store.claimOwner(token, owner)
  store.enrollmentSecret(oldSession, () => Buffer.from('synthetic enrolled seed'))
  store.confirmEnrollment(oldSession, () => 10)
  store.close()

  const legacy = new DatabaseSync(path)
  for (const row of legacy.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND (name LIKE 'nv_%' OR name LIKE 'cv_%')").all()) legacy.exec('DROP TABLE '+row.name)
  legacy.exec(`
    DROP TABLE setup_privacy_policy; DROP TABLE setup_staff_access; DROP TABLE guard_audit_anchor; DROP TABLE guard_audit;
    DROP TABLE guard_operations;
    DROP TABLE owner_reenrollment;
    DROP TABLE owner_credential_events;
    DROP TABLE owner_recovery_code;
    DROP TABLE staged_game_license;
    ALTER TABLE setup_session DROP COLUMN step_up_at;
    ALTER TABLE setup_session DROP COLUMN mfa_verified;
    DELETE FROM app_migrations WHERE version > 3
  `)
  legacy.close()
  store = new SetupStore(path)
  const inspection = new DatabaseSync(path, { readOnly: true })
  try {
    const { id } = store.setupOwner()
    assert.equal(store.hasSetupSession(oldSession, true), false)
    assert.equal(store.resumeSetup(id, owner.passwordVerifier), null)
    assert.equal(store.resumeSetup(id, owner.passwordVerifier, () => 10, 'upgraded'), null)
    assert.equal(store.setupOwner().verifier, owner.passwordVerifier)
    const resumed = store.resumeSetup(id, owner.passwordVerifier, () => 11, 'upgraded')
    assert.equal(store.setupOwner().verifier, 'upgraded')
    const license = Buffer.from('fixture encrypted license')
    const key = createSecretKey(randomBytes(32))
    const context = 'nodeveyr:game-license:' + id
    const seal = () => sealCredential(key, context, license)
    assert.equal(store.advanceGameSetup(oldSession, 'stage', { fingerprint: 'fixture', seal }), 'unauthorized')
    assert.equal(store.advanceGameSetup(resumed.session, 'stage', { fingerprint: 'fixture', seal }), 'allocation_readiness')
    assert.equal(store.advanceGameSetup(resumed.session, 'stage', { fingerprint: 'fixture', seal }), 'wrong_phase')
    const { envelope } = inspection.prepare('SELECT envelope FROM staged_game_license').get()
    assert.equal(Buffer.from(envelope).includes(license), false)
    assert.deepEqual(openCredential(key, context, envelope), license)
    assert.throws(() => openCredential(key, 'unrelated credential', envelope))
  } finally {
    inspection.close()
    store.close()
  }
})

test('two processes claiming with the same valid capability commit exactly one owner', async t => {
  const path = fixtureDatabase(t)
  const store = new SetupStore(path)
  const { token } = store.issueClaim()
  store.close()
  const script = `
    import { readFileSync } from 'node:fs'
    import { SetupStore } from ${JSON.stringify(new URL('../apps/panel-api/src/setup-store.ts', import.meta.url).href)}
    const { token, owner } = JSON.parse(readFileSync(0, 'utf8'))
    const store = new SetupStore(process.argv[1])
    try { process.stdout.write(String(Boolean(store.claimOwner(token, owner)))) }
    finally { store.close() }
  `
  const results = await Promise.all([owner, { ...owner, username: 'fixture-other' }].map(candidate =>
    new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ['--experimental-transform-types', '--input-type=module', '-e', script, path], {
        stdio: ['pipe', 'pipe', 'inherit'],
      })
      let output = ''
      child.stdout.setEncoding('utf8').on('data', chunk => { output += chunk })
      child.once('error', reject)
      child.stdin.once('error', reject)
      child.once('close', code => {
        if (code === 0) resolve(output)
        else reject(new Error(`Claim worker exited with code ${code}`))
      })
      child.stdin.end(JSON.stringify({ token, owner: candidate }))
    }),
  ))
  assert.deepEqual(results.sort(), ['false', 'true'])
  const inspection = new DatabaseSync(path, { readOnly: true })
  try {
    assert.equal(inspection.prepare('SELECT count(*) AS total FROM installation_owner').get().total, 1)
    assert.equal(inspection.prepare('SELECT count(*) AS total FROM setup_claim').get().total, 0)
    assert.equal(inspection.prepare('SELECT count(*) AS total FROM setup_session').get().total, 1)
    const events = inspection.prepare('SELECT kind FROM setup_events ORDER BY sequence').all()
    assert.deepEqual(events.map(event => event.kind), ['claim_issued', 'owner_claimed'])
  } finally {
    inspection.close()
  }
})

test('failure writing an owner audit event rolls back the claim', t => {
  const path = fixtureDatabase(t)
  const store = new SetupStore(path)
  const injection = new DatabaseSync(path)
  try {
    const { token } = store.issueClaim()
    injection.exec(`CREATE TRIGGER fixture_abort BEFORE INSERT ON setup_events
      BEGIN SELECT RAISE(ABORT, 'fixture failure'); END`)
    assert.throws(() => store.claimOwner(token, owner), /fixture failure/)
    assert.equal(store.phase(), 'owner_claim')
    assert.equal(injection.prepare('SELECT count(*) AS total FROM installation_owner').get().total, 0)
    assert.equal(injection.prepare('SELECT count(*) AS total FROM setup_session').get().total, 0)
    injection.exec('DROP TRIGGER fixture_abort')
    assert.match(store.claimOwner(token, owner), /^[a-f0-9]{64}$/)
  } finally {
    injection.close()
    store.close()
  }
})

test('recovery code rotation and redemption are transactional on a migrated database', async t => {
  const path = fixtureDatabase(t)
  let store = new SetupStore(path)
  const { token } = store.issueClaim()
  const setup = store.claimOwner(token, owner)
  assert.equal(store.issueRecoveryCodes(setup, () => 10), 'unauthorized')
  store.enrollmentSecret(setup, () => Buffer.from('synthetic enrolled seed'))
  const { session } = store.confirmEnrollment(setup, () => 10)
  store.close()

  const inspection = new DatabaseSync(path)
  try {
    for (const row of inspection.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND (name LIKE 'nv_%' OR name LIKE 'cv_%')").all()) inspection.exec('DROP TABLE '+row.name)
    inspection.exec(`DROP TABLE setup_privacy_policy; DROP TABLE setup_staff_access; DROP TABLE guard_audit_anchor; DROP TABLE guard_audit;
      DROP TABLE guard_operations;
      DROP TABLE owner_reenrollment;
      DROP TABLE owner_credential_events;
      DROP TABLE owner_recovery_code;
      ALTER TABLE setup_session DROP COLUMN step_up_at;
      DELETE FROM app_migrations WHERE version >= 5;`)
    store = new SetupStore(path)
    const { id } = store.setupOwner()
    assert.equal(store.issueRecoveryCodes(session, () => 10), 'invalid_code')
    const first = store.issueRecoveryCodes(session, () => 11)
    assert.equal(first.codes.length, 8)
    const { codes } = store.issueRecoveryCodes(session, () => 12)
    const [code, rollbackCode] = codes
    assert.equal(store.resumeSetup(id, owner.passwordVerifier, first.codes[0]), null)
    assert.equal(store.resumeSetup(id, 'stale-verifier', code), null)
    const stored = inspection.prepare('SELECT digest FROM owner_recovery_code').all()
    assert.equal(stored.length, 8)
    const digest = createHash('sha256').update(code, 'ascii').digest()
    assert.ok(stored.some(row => Buffer.from(row.digest).equals(digest)))
    assert.ok(stored.every(row => !Buffer.from(row.digest).equals(Buffer.from(code, 'ascii'))))

    inspection.exec(`CREATE TRIGGER fixture_abort BEFORE UPDATE ON setup_session
      BEGIN SELECT RAISE(ABORT, 'fixture failure'); END`)
    assert.throws(() => store.resumeSetup(id, owner.passwordVerifier, rollbackCode), /fixture failure/)
    inspection.exec('DROP TRIGGER fixture_abort')
    assert.ok(store.resumeSetup(id, owner.passwordVerifier, rollbackCode))
    assert.equal(store.resumeSetup(id, owner.passwordVerifier, rollbackCode), null)
    assert.equal(store.issueRecoveryCodes(session, () => 13), 'unauthorized')

    const script = `
      import { readFileSync } from 'node:fs'
      import { SetupStore } from ${JSON.stringify(new URL('../apps/panel-api/src/setup-store.ts', import.meta.url).href)}
      const { id, verifier, code } = JSON.parse(readFileSync(0, 'utf8'))
      const store = new SetupStore(process.argv[1])
      try { process.stdout.write(String(Boolean(store.resumeSetup(id, verifier, code)))) }
      finally { store.close() }
    `
    function redeem() {
      return new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ['--experimental-transform-types', '--input-type=module', '-e', script, path], {
          stdio: ['pipe', 'pipe', 'inherit'],
        })
        let output = ''
        child.stdout.setEncoding('utf8').on('data', chunk => { output += chunk })
        child.once('error', reject)
        child.stdin.once('error', reject)
        child.once('close', status => {
          if (status === 0) resolve(output)
          else reject(new Error(`Recovery worker exited with code ${status}`))
        })
        child.stdin.end(JSON.stringify({ id, code, verifier: owner.passwordVerifier }))
      })
    }
    assert.deepEqual((await Promise.all([redeem(), redeem()])).sort(), ['false', 'true'])
    assert.equal(store.resumeSetup(id, owner.passwordVerifier, code), null)
  } finally {
    inspection.close()
    store.close()
  }
})

test('license staging requires recent authenticator verification and rotates the elevated session', () => {
  let now = 1_000_000
  const store = new SetupStore(':memory:', () => now)
  try {
    const claim = store.issueClaim()
    const setup = store.claimOwner(claim.token, owner)
    store.enrollmentSecret(setup, () => Buffer.from('synthetic enrolled seed'))
    const enrolled = store.confirmEnrollment(setup, () => 10)
    const { id } = store.setupOwner()
    const { codes } = store.issueRecoveryCodes(enrolled.session, () => 11)
    const recovered = store.resumeSetup(id, owner.passwordVerifier, codes[0])
    const seal = () => Buffer.from('synthetic sealed license')
    assert.equal(store.advanceGameSetup(recovered.session, 'stage', { fingerprint: 'fixture', seal }), 'step_up_required')
    assert.equal(store.stepUpSetup(recovered.session, () => 11), 'invalid_code')
    const elevated = store.stepUpSetup(recovered.session, () => 12)
    assert.equal(store.advanceGameSetup(recovered.session, 'stage', { fingerprint: 'fixture', seal }), 'unauthorized')
    now += 5 * 60 * 1000
    assert.equal(store.advanceGameSetup(elevated.session, 'stage', { fingerprint: 'fixture', seal }), 'step_up_required')
    assert.equal(store.hasStagedLicense(), false)
    const fresh = store.stepUpSetup(elevated.session, () => 13)
    assert.equal(store.advanceGameSetup(fresh.session, 'stage', { fingerprint: 'fixture', seal }), 'allocation_readiness')
  } finally {
    store.close()
  }
})

test('owner resume bounds failure pressure even when submitted usernames vary', async () => {
  let now = 100_000
  const store = new SetupStore(':memory:')
  try {
    const auth = new OwnerClaim(store, () => now)
    const credentials = { username: 'fixture-owner', password: 'A disposable owner passphrase' }
    const { token } = store.issueClaim()
    assert.ok((await auth.submit({ ...credentials, token, timezone: owner.timezone })).session)
    for (let attempt = 0; attempt < 5; attempt++) {
      assert.equal(await auth.resume({ ...credentials, username: 'fixture-' + attempt }), 'invalid_credentials')
      now += 1_000
    }
    assert.equal(await auth.resume(credentials), 'busy')
    now += 25_000
    assert.ok((await auth.resume(credentials)).session)
    now += 1_000
    assert.equal(await auth.resume({ ...credentials, password: credentials.password + '!' }), 'invalid_credentials')
    now += 1_000
    assert.ok((await auth.resume(credentials)).session)
  } finally {
    store.close()
  }
})

test('local recovery migrates the owner and revokes old credentials atomically', async t => {
  const path = fixtureDatabase(t)
  let store = new SetupStore(path)
  const inspection = new DatabaseSync(path)
  try {
    assert.equal(await new OwnerClaim(store).recoverLocally(), 'owner_required')
    const claimed = store.claimOwner(store.issueClaim().token, owner)
    store.enrollmentSecret(claimed, () => Buffer.from('synthetic prior authenticator'))
    const { session } = store.confirmEnrollment(claimed, () => 10)
    const { codes } = store.issueRecoveryCodes(session, () => 11)
    const license = Buffer.from('synthetic sealed license')
    assert.equal(store.advanceGameSetup(session, 'stage', { fingerprint: 'fixture', seal: () => license }), 'allocation_readiness')
    const { id } = store.setupOwner()
    store.close()
    for (const row of inspection.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND (name LIKE 'nv_%' OR name LIKE 'cv_%')").all()) inspection.exec('DROP TABLE '+row.name)
    inspection.exec(`
      DROP TABLE setup_privacy_policy; DROP TABLE setup_staff_access; DROP TABLE guard_audit_anchor; DROP TABLE guard_audit;
      DROP TABLE guard_operations;
      DROP TABLE owner_reenrollment;
      DROP TABLE owner_credential_events;
      DELETE FROM app_migrations WHERE version >= 7
    `)
    store = new SetupStore(path)
    inspection.exec(`
      CREATE TRIGGER fixture_abort BEFORE INSERT ON owner_credential_events
      BEGIN SELECT RAISE(ABORT, 'fixture recovery failure'); END
    `)
    assert.throws(() => store.recoverOwner(id, owner.passwordVerifier, 'new-verifier'), /fixture recovery failure/)
    assert.equal(store.phase(), 'allocation_readiness')
    assert.equal(store.hasSetupSession(session, true), true)
    assert.equal(store.setupOwner().verifier, owner.passwordVerifier)
    inspection.exec('DROP TRIGGER fixture_abort')

    const recovery = new OwnerClaim(store)
    const pending = recovery.recoverLocally()
    assert.equal(await recovery.recoverLocally(), 'busy')
    const credentials = await pending
    assert.equal(credentials.username, owner.username)
    assert.equal(store.recoverOwner(id, owner.passwordVerifier, 'stale-verifier'), false)
    assert.equal(store.hasSetupSession(session, true), false)
    assert.equal(store.resumeSetup(id, owner.passwordVerifier), null)
    assert.equal(inspection.prepare('SELECT count(*) AS total FROM owner_recovery_code').get().total, 0)
    assert.equal(inspection.prepare('SELECT count(*) AS total FROM owner_totp').get().total, 0)
    assert.equal(inspection.prepare('SELECT kind FROM owner_credential_events').get().kind, 'local_recovery')

    store.close()
    store = new SetupStore(path)
    const resumed = await new OwnerClaim(store).resume(credentials)
    assert.equal(resumed.phase, 'mfa_enrollment')
    assert.equal(store.advanceGameSetup(resumed.session, 'defer'), 'unauthorized')
    store.enrollmentSecret(resumed.session, () => Buffer.from('synthetic new authenticator'))
    const reenrolled = store.confirmEnrollment(resumed.session, () => 14)
    assert.equal(reenrolled.phase, 'allocation_readiness')
    assert.equal(store.resumeSetup(id, store.setupOwner().verifier, codes[0]), null)
    assert.equal(store.hasSetupSession(reenrolled.session, true), true)
    assert.deepEqual(Buffer.from(inspection.prepare('SELECT envelope FROM staged_game_license').get().envelope), license)
  } finally {
    inspection.close()
    store.close()
  }
})

test('game deferral commits a single operation and chained receipts with the setup mutation', t => {
  const path = fixtureDatabase(t)
  let store = new SetupStore(path)
  const inspection = new DatabaseSync(path)
  try {
    const claimed = store.claimOwner(store.issueClaim().token, owner)
    store.enrollmentSecret(claimed, () => Buffer.from('synthetic enrolled seed'))
    const { session } = store.confirmEnrollment(claimed, () => 10)
    const key = 'deferral-fixture-key'
    assert.equal(store.advanceGameSetup(claimed, 'defer', undefined, key), 'unauthorized')
    inspection.exec(`CREATE TRIGGER fixture_abort BEFORE INSERT ON guard_audit
      WHEN NEW.outcome = 'CONFIRMED' BEGIN SELECT RAISE(ABORT, 'fixture confirmation failure'); END`)
    assert.throws(() => store.advanceGameSetup(session, 'defer', undefined, key), /fixture confirmation failure/)
    assert.equal(store.phase(), 'secret_staging')
    assert.equal(inspection.prepare('SELECT count(*) AS total FROM guard_operations').get().total, 0)
    assert.equal(inspection.prepare('SELECT count(*) AS total FROM guard_audit').get().total, 0)
    inspection.exec('DROP TRIGGER fixture_abort')
    assert.equal(store.advanceGameSetup(session, 'defer', undefined, key), 'game_deferred')
    store.close()
    store = new SetupStore(path)
    assert.equal(store.advanceGameSetup(session, 'defer', undefined, key), 'game_deferred')
    const operations = inspection.prepare('SELECT * FROM guard_operations').all()
    assert.equal(operations.length, 1)
    const { id, actor_id, tenant, node, action, request_digest, key_digest, result, policy_revision } = operations[0]
    assert.equal(action, 'setup.defer')
    assert.equal(policy_revision, 1)
    assert.equal(key_digest, createHash('sha256').update(key).digest('hex'))
    const rows = inspection.prepare('SELECT * FROM guard_audit ORDER BY sequence').all()
    assert.deepEqual(rows.map(row => row.outcome), ['ACCEPTED', 'CONFIRMED'])
    let head = '0'.repeat(64)
    for (const row of rows) {
      assert.equal(row.operation_id, id)
      assert.equal(row.previous_digest, head)
      const eventScope = [id, actor_id, tenant, node, action, request_digest, result, policy_revision]
      head = createHash('sha256').update(JSON.stringify([row.sequence, head, row.occurred_at, row.outcome, eventScope])).digest('hex')
      assert.equal(row.digest, head)
    }
  } finally {
    inspection.close()
    store.close()
  }
})

test('license staging journals once, rolls back with its receipt, and binds retries to the request', t => {
  const path = fixtureDatabase(t)
  let store = new SetupStore(path)
  const inspection = new DatabaseSync(path)
  try {
    const claimed = store.claimOwner(store.issueClaim().token, owner)
    store.enrollmentSecret(claimed, () => Buffer.from('synthetic enrolled seed'))
    const { session } = store.confirmEnrollment(claimed, () => 10)
    const key = 'license-fixture-key'
    const envelope = Buffer.from('synthetic sealed payload')
    const license = { fingerprint: 'synthetic-fingerprint', seal: () => envelope }
    inspection.exec(`CREATE TRIGGER fixture_abort BEFORE INSERT ON guard_audit
      WHEN NEW.outcome = 'CONFIRMED' BEGIN SELECT RAISE(ABORT, 'fixture confirmation failure'); END`)
    assert.throws(() => store.advanceGameSetup(session, 'stage', license, key), /fixture confirmation failure/)
    assert.equal(store.phase(), 'secret_staging')
    assert.equal(store.hasStagedLicense(), false)
    assert.equal(inspection.prepare('SELECT count(*) AS total FROM guard_operations').get().total, 0)
    assert.equal(inspection.prepare('SELECT count(*) AS total FROM guard_audit').get().total, 0)
    inspection.exec('DROP TRIGGER fixture_abort')

    assert.equal(store.advanceGameSetup(session, 'stage', license, key), 'allocation_readiness')
    store.close()
    store = new SetupStore(path)
    const replay = { ...license, seal: () => assert.fail('License staging replay must not reseal') }
    assert.equal(store.advanceGameSetup(session, 'stage', replay, key), 'allocation_readiness')
    assert.equal(store.advanceGameSetup(session, 'stage', { ...replay, fingerprint: 'other' }, key), 'operation_conflict')
    assert.equal(store.advanceGameSetup(session, 'defer', undefined, key), 'operation_conflict')
    assert.equal(store.phase(), 'allocation_readiness')
    assert.deepEqual(Buffer.from(inspection.prepare('SELECT envelope FROM staged_game_license').get().envelope), envelope)
    const operations = inspection.prepare('SELECT action, request_digest FROM guard_operations').all()
    assert.equal(operations.length, 1)
    assert.equal(operations[0].action, 'setup.license.write')
    assert.match(operations[0].request_digest, /^[0-9a-f]{64}$/)
    assert.deepEqual(inspection.prepare('SELECT outcome FROM guard_audit ORDER BY sequence').all()
      .map(row => row.outcome), ['ACCEPTED', 'CONFIRMED'])
  } finally {
    inspection.close()
    store.close()
  }
})

test('setup audit pages are ordered, redacted, and scoped to a verified owner session', t => {
  const path = fixtureDatabase(t)
  const store = new SetupStore(path, Date.now, 'node-a')
  const otherScope = new SetupStore(path, Date.now, 'node-b')
  try {
    const pending = store.claimOwner(store.issueClaim().token, owner)
    assert.equal(store.readSetupAudit(pending, 0), 'unauthorized')
    store.enrollmentSecret(pending, () => Buffer.from('synthetic enrolled seed'))
    const { session } = store.confirmEnrollment(pending, () => 10)
    const license = { fingerprint: 'synthetic', seal: () => Buffer.from('sealed fixture') }
    assert.equal(store.advanceGameSetup(session, 'stage', license, 'stage-key'), 'allocation_readiness')
    assert.equal(otherScope.advanceGameSetup(session, 'defer', undefined, 'other-node-key'), 'game_deferred')
    for (const key of ['defer-key-one', 'defer-key-two']) {
      assert.equal(store.advanceGameSetup(session, 'defer', undefined, key), 'game_deferred')
    }
    const first = store.readSetupAudit(session, 0)
    assert.equal(first.nextAfter, 7)
    assert.deepEqual(first.events.map(event => event.sequence), [1, 2, 5, 6, 7])
    assert.deepEqual(Object.keys(first.events[0]), [
      'sequence', 'operationId', 'occurredAt', 'outcome', 'action', 'result', 'policyRevision',
    ])
    const second = store.readSetupAudit(session, first.nextAfter)
    assert.equal(second.nextAfter, null)
    assert.deepEqual(second.events.map(event => event.sequence), [8])
    assert.deepEqual(otherScope.readSetupAudit(session, 0).events.map(event => event.sequence), [3, 4])
    assert.equal(store.readSetupAudit(session, -1), 'invalid_cursor')
    store.revokeSetupSession(session)
    assert.equal(store.readSetupAudit(session, 0), 'unauthorized')
  } finally {
    otherScope.close()
    store.close()
  }
})

test('the protected audit head covers legacy receipts, tampering, tail loss and key loss', t => {
  const path = fixtureDatabase(t)
  const key = createSecretKey(Buffer.alloc(32, 7))
  const otherKey = createSecretKey(Buffer.alloc(32, 9))
  let store = new SetupStore(path)
  const inspection = new DatabaseSync(path)
  try {
    const claimed = store.claimOwner(store.issueClaim().token, owner)
    store.enrollmentSecret(claimed, () => Buffer.from('synthetic enrolled seed'))
    const { session } = store.confirmEnrollment(claimed, () => 10)
    const license = { fingerprint: 'synthetic', seal: () => Buffer.from('sealed fixture') }
    assert.equal(store.advanceGameSetup(session, 'stage', license, 'stage-key'), 'allocation_readiness')
    assert.equal(store.verifySetupAudit(session), 'anchor_unavailable')
    store.close()
    for (const row of inspection.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND (name LIKE 'nv_%' OR name LIKE 'cv_%')").all()) inspection.exec('DROP TABLE '+row.name)
    inspection.exec('DROP TABLE setup_privacy_policy; DROP TABLE setup_staff_access; DROP TABLE guard_audit_anchor; DELETE FROM app_migrations WHERE version >= 10')
    store = new SetupStore(path, Date.now, 'local', key)
    assert.equal(store.verifySetupAudit(claimed), 'unauthorized')
    const legacy = store.verifySetupAudit(session)
    assert.equal(legacy.sequence, 2)
    assert.match(legacy.authenticator, /^[0-9a-f]{64}$/)

    assert.equal(store.advanceGameSetup(session, 'defer', undefined, 'defer-key'), 'game_deferred')
    const current = store.verifySetupAudit(session)
    assert.equal(current.sequence, 4)
    assert.notEqual(current.authenticator, legacy.authenticator)
    store.close()
    assert.throws(() => new SetupStore(path, Date.now, 'local', otherKey), /Invalid audit anchor/)
    store = new SetupStore(path)
    assert.throws(() => store.advanceGameSetup(session, 'defer', undefined, 'new-key'), /Invalid audit anchor/)
    assert.equal(store.verifySetupAudit(session), 'anchor_unavailable')
    store.close()
    store = new SetupStore(path, Date.now, 'local', key)

    inspection.exec('BEGIN; UPDATE guard_audit SET occurred_at = occurred_at + 1 WHERE sequence = 1;')
    inspection.exec('COMMIT')
    assert.throws(() => store.verifySetupAudit(session), /Invalid audit receipt/)
    inspection.exec('UPDATE guard_audit SET occurred_at = occurred_at - 1 WHERE sequence = 1')
    assert.deepEqual(store.verifySetupAudit(session), current)
    inspection.exec('DELETE FROM guard_audit WHERE sequence >= 3')
    assert.throws(() => store.verifySetupAudit(session), /Invalid audit anchor/)
    assert.throws(() => store.advanceGameSetup(session, 'defer', undefined, 'new-key'), /Invalid audit anchor/)
  } finally {
    inspection.close()
    store.close()
  }
})

test('audit export pins redacted pages and detects a restored database using a retained checkpoint', t => {
  const path = fixtureDatabase(t)
  const earlierPath = path + '.earlier'
  const key = createSecretKey(Buffer.alloc(32, 7))
  const store = new SetupStore(path, Date.now, 'node-a', key)
  t.after(() => store.close())
  const claimed = store.claimOwner(store.issueClaim().token, owner)
  store.enrollmentSecret(claimed, () => Buffer.from('synthetic enrolled seed'))
  const { session } = store.confirmEnrollment(claimed, () => 10)
  assert.equal(store.exportSetupAudit(claimed, 0), 'unauthorized')
  assert.equal(store.exportSetupAudit(session, 5), 'invalid_cursor')
  const license = { fingerprint: 'synthetic', seal: () => Buffer.from('sealed fixture') }
  assert.equal(store.advanceGameSetup(session, 'stage', license, 'stage-key'), 'allocation_readiness')
  const inspection = new DatabaseSync(path)
  try {
    inspection.prepare('VACUUM INTO ?').run(earlierPath)
  } finally {
    inspection.close()
  }
  for (const id of ['defer-key-one', 'defer-key-two']) {
    assert.equal(store.advanceGameSetup(session, 'defer', undefined, id), 'game_deferred')
  }
  const first = store.exportSetupAudit(session, 0)
  assert.equal(first.format, 'nodeveyr:guard-export:v1')
  assert.equal(first.head.sequence, 6)
  assert.equal(first.nextAfter, 5)
  assert.deepEqual(first.events, store.readSetupAudit(session, 0).events)
  assert.equal(store.advanceGameSetup(session, 'defer', undefined, 'defer-key-three'), 'game_deferred')
  const last = store.exportSetupAudit(session, first.nextAfter, first.head)
  assert.deepEqual(last.events.map(event => event.sequence), [6])
  assert.equal(last.nextAfter, null)
  assert.deepEqual(last.head, first.head)
  assert.deepEqual(store.exportSetupAudit(session, 0, first.head), first)
  assert.equal(store.exportSetupAudit(session, 0, { ...first.head, instanceId: 'node-b' }), 'checkpoint_mismatch')
  assert.equal(store.exportSetupAudit(session, 0, { ...first.head, authenticator: '0'.repeat(64) }), 'checkpoint_mismatch')
  const earlier = new SetupStore(earlierPath, Date.now, 'node-a', key)
  try {
    assert.equal(earlier.exportSetupAudit(session, 0).head.sequence, 2)
    assert.equal(earlier.exportSetupAudit(session, 0, first.head), 'checkpoint_mismatch')
  } finally {
    earlier.close()
  }
  store.revokeSetupSession(session)
  assert.equal(store.exportSetupAudit(session, 0, first.head), 'unauthorized')
})

test('staff invitation grants only the local installation snapshot and can be revoked', t => {
  const path = fixtureDatabase(t)
  let now = 100_000
  const store = new SetupStore(path, () => now, 'node-a', createSecretKey(Buffer.alloc(32, 7)))
  try {
    const claimed = store.claimOwner(store.issueClaim().token, owner)
    store.enrollmentSecret(claimed, () => Buffer.from('synthetic enrolled seed'))
    let { session } = store.confirmEnrollment(claimed, () => 10)
    assert.equal(store.issueStaffInvite(claimed, 'setup_support'), 'unauthorized')
    now += 5 * 60 * 1000
    assert.equal(store.issueStaffInvite(session, 'setup_support'), 'step_up_required')
    session = store.stepUpSetup(session, () => 11).session
    assert.equal(store.issueStaffInvite(session), 'reason_required')
    const expired = store.issueStaffInvite(session, 'setup_support', 'invite-one')
    assert.equal(store.issueStaffInvite(session, 'configuration_review', 'invite-one'), 'operation_conflict')
    now = expired.expiresAt
    assert.equal(store.acceptStaffInvite(expired.invitation), null)
    session = store.stepUpSetup(session, () => 12).session
    const { invitation } = store.issueStaffInvite(session, 'configuration_review', 'invite-two')
    assert.equal(store.readStaffSetupSnapshot(invitation), null)
    const staff = store.acceptStaffInvite(invitation)
    assert.equal(store.acceptStaffInvite(invitation), null)
    assert.deepEqual(store.readStaffSetupSnapshot(staff.session), { phase: 'secret_staging', licenseConfigured: false })
    for (const target of [
      { tenant: 'elsewhere', node: 'node-a', resource: 'installation', id: 'node-a' },
      { tenant: 'node-a', node: 'elsewhere', resource: 'installation', id: 'elsewhere' },
      { tenant: 'node-a', node: 'node-a', resource: 'game-license', id: 'fxserver' },
    ]) {
      assert.equal(store.readStaffSetupSnapshot(staff.session, target), null)
    }
    assert.equal(store.advanceGameSetup(staff.session, 'defer'), 'unauthorized')
    assert.equal(store.exportSetupAudit(staff.session, 0), 'unauthorized')
    assert.equal(store.revokeStaffAccess(staff.session), 'unauthorized')
    assert.equal(store.phase(), 'secret_staging')
    assert.equal(store.revokeStaffAccess(session, 'revoke-one'), 'revoked')
    assert.equal(store.readStaffSetupSnapshot(staff.session), null)
    const next = store.acceptStaffInvite(store.issueStaffInvite(session, 'setup_support', 'invite-three').invitation)
    assert.equal(store.revokeStaffAccess(session, 'revoke-one'), 'revoked')
    assert.ok(store.readStaffSetupSnapshot(next.session))
    store.revokeSetupSession(session)
    assert.equal(store.readStaffSetupSnapshot(next.session), null)
  } finally {
    store.close()
  }
})

test('a later migration conflict rolls back the full upgrade and keeps the existing owner', t => {
  const path = fixtureDatabase(t)
  let store = new SetupStore(path)
  store.claimOwner(store.issueClaim().token, owner)
  store.close()
  const inspection = new DatabaseSync(path)
  try {
    for (const row of inspection.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND (name LIKE 'nv_%' OR name LIKE 'cv_%')").all()) inspection.exec('DROP TABLE '+row.name)
    inspection.exec(`
      DROP TABLE setup_privacy_policy; DROP TABLE setup_staff_access; DROP TABLE guard_audit_anchor;
      DELETE FROM app_migrations WHERE version >= 10;
      CREATE TABLE setup_staff_access (conflict TEXT);
    `)
    assert.throws(() => new SetupStore(path), /already exists/)
    assert.equal(inspection.prepare('SELECT max(version) AS version FROM app_migrations').get().version, 9)
    assert.equal(inspection.prepare("SELECT name FROM sqlite_schema WHERE name = 'guard_audit_anchor'").get(), undefined)
    assert.equal(inspection.prepare('SELECT username FROM installation_owner').get().username, owner.username)
    inspection.exec('DROP TABLE setup_staff_access')
    store = new SetupStore(path)
    try {
      assert.equal(store.phase(), 'mfa_enrollment')
      assert.equal(inspection.prepare('SELECT max(version) AS version FROM app_migrations').get().version, 15)
    } finally {
      store.close()
    }
  } finally {
    inspection.close()
  }
})

test('runtime admission binds a recent owner session, generation and one-time receipt', t => {
  const path = fixtureDatabase(t)
  let now = 4_000_000_000
  const store = new SetupStore(path, () => now, 'node-a', createSecretKey(Buffer.alloc(32, 7)))
  try {
    const claimed = store.claimOwner(store.issueClaim().token, owner)
    store.enrollmentSecret(claimed, () => Buffer.from('synthetic enrolled seed'))
    const { session } = store.confirmEnrollment(claimed, () => 10)
    const request = { effect: 'restart', generation: 1, fingerprint: '0'.repeat(64), operationId: '80000000-0000-4000-8000-000000000001' }
    const staff = store.acceptStaffInvite(store.issueStaffInvite(session, 'setup_support').invitation)
    assert.equal(store.admitRuntimeEffect(staff.session, request), 'unauthorized')
    now += 5 * 60 * 1000
    assert.equal(store.admitRuntimeEffect(session, request), 'step_up_required')
    const verified = store.stepUpSetup(session, () => 11).session
    assert.equal(store.admitRuntimeEffect(verified, request), 'admitted')
    const after = store.verifySetupAudit(verified)
    assert.equal(store.admitRuntimeEffect(verified, request), 'operation_conflict')
    assert.equal(store.admitRuntimeEffect(verified, { ...request, generation: 2 }), 'operation_conflict')
    assert.deepEqual(store.verifySetupAudit(verified), after)
  } finally { store.close() }
})

test('privacy export, hold and deletion leave the audit chain and installation authority intact', t => {
  const path = fixtureDatabase(t)
  let now = 4_000_000_000
  const key = createSecretKey(Buffer.alloc(32, 7))
  const store = new SetupStore(path, () => now, 'node-a', key, 'wal')
  const inspection = new DatabaseSync(path)
  try {
    assert.equal(inspection.prepare('PRAGMA journal_mode').get().journal_mode, 'wal')
    const claimed = store.claimOwner(store.issueClaim().token, owner)
    store.enrollmentSecret(claimed, () => Buffer.from('synthetic enrolled seed'))
    let { session } = store.confirmEnrollment(claimed, () => 10)
    const exported = { operation: 'export', domain: 'setup' }
    const deletion = { operation: 'delete', domain: 'setup' }
    const retention = { operation: 'retention', domain: 'setup' }
    assert.equal(store.applyPrivacyRequest(claimed, exported), 'unauthorized')
    now += 5 * 60 * 1000
    assert.equal(store.applyPrivacyRequest(session, exported), 'step_up_required')
    session = store.stepUpSetup(session, () => 11).session
    const staff = store.acceptStaffInvite(store.issueStaffInvite(session, 'setup_support').invitation)
    assert.equal(store.applyPrivacyRequest(staff.session, exported), 'unauthorized')
    inspection.prepare('UPDATE setup_events SET occurred_at = 0 WHERE kind = ?').run('claim_issued')

    const page = store.applyPrivacyRequest(session, exported, 'privacy-export-before')
    assert.equal(page.profile.username, owner.username)
    assert.deepEqual(Object.keys(page.profile), ['username', 'created_at', 'timezone'])
    assert.deepEqual(page.activities.map(event => event.kind), ['claim_issued', 'owner_claimed'])
    assert.ok(!JSON.stringify(page).includes(owner.passwordVerifier))
    const signed = store.verifySetupAudit(session)
    assert.equal(store.applyPrivacyRequest(session, exported, 'privacy-export-before').status, 'recorded')
    assert.deepEqual(store.verifySetupAudit(session), signed)

    assert.equal(store.applyPrivacyRequest(session, { operation: 'hold', enabled: true }, 'privacy-hold').status, 'recorded')
    assert.equal(store.applyPrivacyRequest(session, deletion), 'legal_hold')
    assert.equal(store.applyPrivacyRequest(session, retention), 'legal_hold')
    assert.equal(store.applyPrivacyRequest(session, exported).legalHold, true)
    assert.equal(store.applyPrivacyRequest(session, { operation: 'hold', enabled: false }, 'privacy-hold'), 'operation_conflict')
    assert.equal(store.applyPrivacyRequest(session, { operation: 'hold', enabled: false }, 'privacy-unhold').status, 'recorded')
    assert.equal(store.applyPrivacyRequest(session, retention, 'privacy-retain').status, 'recorded')
    assert.deepEqual(store.applyPrivacyRequest(session, exported).activities.map(event => event.kind), ['owner_claimed'])
    assert.equal(store.applyPrivacyRequest(session, deletion, 'privacy-delete').status, 'recorded')
    assert.deepEqual(store.applyPrivacyRequest(session, exported).activities, [])
    assert.equal(store.setupOwner().username, owner.username)
    assert.equal(store.phase(), 'secret_staging')
    assert.ok(store.verifySetupAudit(session).sequence > signed.sequence)
  } finally {
    inspection.close()
    store.close()
  }
})

test('a corrupt copy fails closed and the matched backup restores the audit head', t => {
  const path = fixtureDatabase(t)
  const backupPath = path + '.backup'
  const credentialKey = createSecretKey(Buffer.alloc(32, 7))
  const store = new SetupStore(path, Date.now, 'node-a', credentialKey)
  let session
  let expected
  try {
    const claimed = store.claimOwner(store.issueClaim().token, owner)
    store.enrollmentSecret(claimed, () => Buffer.from('synthetic enrolled seed'))
    session = store.confirmEnrollment(claimed, () => 10).session
    store.advanceGameSetup(session, 'defer', undefined, 'restore-fixture')
    expected = store.verifySetupAudit(session)
  } finally {
    store.close()
  }
  copyFileSync(path, backupPath)
  writeFileSync(path, 'synthetic corrupt database file')
  assert.throws(() => new SetupStore(path, Date.now, 'node-a', credentialKey), /not a database/)
  copyFileSync(backupPath, path)
  const restored = new SetupStore(path, Date.now, 'node-a', credentialKey)
  try {
    assert.equal(restored.phase(), 'game_deferred')
    assert.deepEqual(restored.verifySetupAudit(session), expected)
  } finally {
    restored.close()
  }
})

test('owner credential change requires the active session and a fresh authenticator', async t => {
  const path = fixtureDatabase(t)
  let now = 100_000
  const store = new SetupStore(path, () => now)
  const inspection = new DatabaseSync(path)
  try {
    const auth = new OwnerClaim(store, () => now)
    const original = { username: owner.username, password: 'Original synthetic owner password' }
    const { session } = await auth.submit({ ...original, token: store.issueClaim().token, timezone: owner.timezone })
    store.enrollmentSecret(session, () => Buffer.from('synthetic enrolled seed'))
    const enrolled = store.confirmEnrollment(session, () => 10)
    const { id } = store.setupOwner()
    const { codes } = store.issueRecoveryCodes(enrolled.session, () => 11)
    const recovered = await auth.resume(original, codes[0])
    const replacement = { username: 'different-owner', password: 'Another synthetic owner password' }
    assert.equal(await auth.changeCredentials(enrolled.session, replacement, () => 12), 'unauthorized')
    assert.equal(await auth.changeCredentials(recovered.session, original, () => 12), 'password_reused')
    now += 1000
    assert.equal(await auth.changeCredentials(recovered.session, replacement, () => 11), 'invalid_code')
    assert.equal(store.hasSetupSession(recovered.session, true), true)
    now += 1000
    const request = { key: 'credential-fixture-key', fingerprint: 'synthetic-request' }
    inspection.exec(`CREATE TRIGGER fixture_abort BEFORE INSERT ON guard_audit
      WHEN NEW.outcome = 'CONFIRMED' BEGIN SELECT RAISE(ABORT, 'fixture confirmation failure'); END`)
    await assert.rejects(auth.changeCredentials(recovered.session, replacement, () => 12, request), /fixture confirmation failure/)
    assert.equal(store.hasSetupSession(recovered.session, true), true)
    assert.equal(store.setupOwner().username, original.username)
    assert.equal(inspection.prepare('SELECT count(*) AS total FROM guard_operations').get().total, 0)
    inspection.exec('DROP TRIGGER fixture_abort')
    now += 1000
    assert.equal(await auth.changeCredentials(recovered.session, replacement, () => 12, request), 'changed')
    assert.equal(await auth.changeCredentials(recovered.session, replacement, () => 13, request), 'unauthorized')
    assert.equal(inspection.prepare('SELECT action FROM guard_operations').get().action, 'owner.credentials.write')
    assert.deepEqual(inspection.prepare('SELECT outcome FROM guard_audit ORDER BY sequence').all()
      .map(row => row.outcome), ['ACCEPTED', 'CONFIRMED'])
    assert.equal(store.setupOwner().id, id)
    assert.equal(store.setupOwner().username, replacement.username)
    assert.equal(inspection.prepare('SELECT kind FROM owner_credential_events').get().kind, 'credentials_changed')
    assert.equal(await auth.resume(original, () => 13), 'invalid_credentials')
    now += 1000
    const resumed = await auth.resume(replacement)
    assert.equal(resumed.phase, 'mfa_enrollment')
    assert.equal(store.hasSetupSession(resumed.session, true), false)
    store.enrollmentSecret(resumed.session, () => Buffer.from('synthetic new authenticator'))
    const reenrolled = store.confirmEnrollment(resumed.session, () => 14)
    now += 1000
    assert.equal(await auth.changeCredentials(reenrolled.session, original, () => 15, request), 'operation_conflict')
    assert.equal(store.hasSetupSession(reenrolled.session, true), true)
    assert.equal(store.setupOwner().username, replacement.username)
  } finally {
    inspection.close()
    store.close()
  }
})
