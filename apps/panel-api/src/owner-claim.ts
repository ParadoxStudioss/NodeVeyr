import { argon2, randomBytes, timingSafeEqual } from 'node:crypto'
import type { SetupStore } from './setup-store.ts'

const passwordCost = { memory: 19456, passes: 3, parallelism: 1, tagLength: 32 }
const verifierFormat = /^\$argon2id\$v=19\$m=19456,t=([23]),p=1\$([A-Za-z0-9+/]{22})\$([A-Za-z0-9+/]{43})$/
const resumeFailureWindowMs = 30_000
const maxResumeFailures = 5

export class OwnerClaim {
  private readonly store: SetupStore
  private readonly now: () => number
  private claiming = false
  private recovering = false
  private changing = false
  private nextChangeAt = 0
  private resuming = false
  private nextResumeAt = 0
  private failureWindowEndsAt = 0
  private resumeFailures = 0

  constructor(store: SetupStore, now: () => number = () => performance.now()) {
    this.store = store
    this.now = now
  }

  async submit(input: { token: string, username: string, timezone: string, password: string }) {
    const { token, timezone, username, password } = input
    if (username.length < 3 || username.length > 32 || /[^a-zA-Z0-9._-]/.test(username) ||
        !validTimeZone(timezone) || password.length > 256 || [...password].length < 15) {
      return 'invalid_input'
    }

    const message = Buffer.from(password, 'utf8')
    try {
      if (message.length > 256 || message.toString('utf8') !== password) return 'invalid_input'
      if (!this.store.hasActiveClaim(token)) return 'invalid_claim'
      if (this.claiming) return 'busy'

      this.claiming = true
      try {
        const passwordVerifier = await hashPassword(message)
        // Recheck the capability in the write transaction after hashing, since it can expire or be replaced.
        const session = this.store.claimOwner(token, { timezone, username: username.toLowerCase(), passwordVerifier })
        return session ? { session } : 'invalid_claim'
      } finally {
        this.claiming = false
      }
    } finally {
      message.fill(0)
    }
  }

  async resume(input: { username: string, password: string }, verify?: Parameters<SetupStore['resumeSetup']>[2]) {
    const now = this.now()
    if (this.resuming || now < this.nextResumeAt) return 'busy'
    // Every submitted username targets the same installation owner. Share the
    // budget across them so alternating usernames cannot bypass the limit.
    if (now >= this.failureWindowEndsAt) this.resumeFailures = 0
    if (this.resumeFailures >= maxResumeFailures) return 'busy'
    this.resuming = true
    this.nextResumeAt = now + 1000
    const message = Buffer.from(input.password, 'utf8')
    try {
      if (message.length > 256 || message.toString('utf8') !== input.password) return this.rejectResume()
      const owner = this.store.setupOwner()
      if (!owner) return 'invalid_credentials'
      const verifiedPasses = await verifyPassword(message, owner.verifier)
      if (!verifiedPasses || owner.username !== input.username.toLowerCase()) return this.rejectResume()
      const upgraded = verifiedPasses < passwordCost.passes ? await hashPassword(message) : undefined
      const resumed = this.store.resumeSetup(owner.id, owner.verifier, verify, upgraded)
      if (!resumed) return this.rejectResume()
      this.resumeFailures = 0
      return resumed
    } finally {
      message.fill(0)
      this.resuming = false
    }
  }

  async recoverLocally() {
    if (this.recovering) return 'busy'
    const owner = this.store.setupOwner()
    if (!owner) return 'owner_required'
    this.recovering = true
    const password = randomBytes(24).toString('base64url')
    const message = Buffer.from(password, 'ascii')
    try {
      const verifier = await hashPassword(message)
      if (!this.store.recoverOwner(owner.id, owner.verifier, verifier)) return 'owner_changed'
      this.nextResumeAt = 0
      this.resumeFailures = 0
      return { username: owner.username, password }
    } finally {
      message.fill(0)
      this.recovering = false
    }
  }

  async changeCredentials(
    token: string,
    input: { username: string, password: string },
    verify: Parameters<SetupStore['changeOwnerCredentials']>[4],
    request?: Parameters<SetupStore['changeOwnerCredentials']>[5],
  ) {
    const now = this.now()
    const owner = this.store.setupOwner()
    if (!owner || !this.store.hasSetupSession(token, true)) return 'unauthorized'
    if (this.changing || now < this.nextChangeAt) return 'busy'
    this.changing = true
    this.nextChangeAt = now + 1000
    const message = Buffer.from(input.password, 'utf8')
    try {
      if (!/^[a-zA-Z0-9._-]{3,32}$/.test(input.username) || [...input.password].length < 15 ||
          message.length > 256 || message.toString('utf8') !== input.password) return 'invalid_input'
      if (await verifyPassword(message, owner.verifier)) return 'password_reused'
      const verifier = await hashPassword(message)
      const result = this.store.changeOwnerCredentials(
        token, owner.verifier, input.username.toLowerCase(), verifier, verify, request,
      )
      if (result === 'changed') {
        this.nextResumeAt = 0
        this.resumeFailures = 0
      }
      return result
    } finally {
      message.fill(0)
      this.changing = false
    }
  }

  private rejectResume() {
    if (this.resumeFailures === 0) this.failureWindowEndsAt = this.now() + resumeFailureWindowMs
    this.resumeFailures++
    return 'invalid_credentials' as const
  }
}

function validTimeZone(value: string): boolean {
  if (value.length > 64 || !/^[A-Za-z][A-Za-z0-9_+/-]*$/.test(value) || value === 'Local') return false
  try {
    new Intl.DateTimeFormat('en', { timeZone: value })
    return true
  } catch (error) {
    if (error instanceof RangeError) return false
    throw error
  }
}

async function hashPassword(message: Buffer): Promise<string> {
  const nonce = randomBytes(16)
  const { memory, passes, parallelism } = passwordCost
  const tag = await derivePasswordTag(message, nonce, passes)
  const base64 = (bytes: Buffer) => bytes.toString('base64').replace(/=+$/, '')
  return `$argon2id$v=19$m=${memory},t=${passes},p=${parallelism}$${base64(nonce)}$${base64(tag)}`
}

async function verifyPassword(message: Buffer, verifier: string): Promise<number | null> {
  const match = verifierFormat.exec(verifier)
  const [, storedPasses, salt, digest] = match ?? []
  if (!storedPasses || !salt || !digest) return null
  const passes = Number(storedPasses)
  const nonce = Buffer.from(salt, 'base64')
  const tag = Buffer.from(digest, 'base64')
  return timingSafeEqual(tag, await derivePasswordTag(message, nonce, passes)) ? passes : null
}

function derivePasswordTag(message: Buffer, nonce: Buffer, passes: number): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    argon2('argon2id', { ...passwordCost, passes, nonce, message }, (error, key) => {
      if (error) reject(error)
      else resolve(key)
    })
  })
}
