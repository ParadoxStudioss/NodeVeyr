import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { argon2Sync } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { OwnerClaim } from '../apps/panel-api/src/owner-claim.ts'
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
    assert.equal(await submission, 'claimed')
    const row = inspection.prepare('SELECT username, password_verifier FROM installation_owner').get()
    assert.equal(row.username, 'fixture-owner')
    const [, algorithm, version, cost, salt, hash] = row.password_verifier.split('$')
    assert.equal(algorithm, 'argon2id')
    assert.equal(version, 'v=19')
    assert.equal(cost, 'm=19456,t=2,p=1')
    const nonce = Buffer.from(salt, 'base64')
    assert.equal(nonce.length, 16)
    const recomputed = argon2Sync('argon2id', {
      nonce, message: Buffer.from(password), memory: 19456, passes: 2, parallelism: 1, tagLength: 32,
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
    assert.equal(store.claimOwner(first.token, owner), false)
    const superseded = store.issueClaim()
    const active = store.issueClaim()
    assert.equal(store.claimOwner(superseded.token, owner), false)
    assert.equal(store.claimOwner('0'.repeat(64), owner), false)
    assert.equal(store.claimOwner(active.token + 'x', owner), false)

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
    assert.equal(store.claimOwner(active.token, owner), true)
    store.close()
    store = new SetupStore(path, () => now)
    assert.equal(store.phase(), 'mfa_enrollment')
    assert.equal(store.claimOwner(active.token, owner), false)
    assert.equal(store.issueClaim(), null)
  } finally {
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
    try { process.stdout.write(String(store.claimOwner(token, owner))) }
    finally { store.close() }
  `
  const results = await Promise.all([owner, { ...owner, username: 'fixture-other' }].map(candidate =>
    new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ['--input-type=module', '-e', script, path], {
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
    injection.exec('DROP TRIGGER fixture_abort')
    assert.equal(store.claimOwner(token, owner), true)
  } finally {
    injection.close()
    store.close()
  }
})
