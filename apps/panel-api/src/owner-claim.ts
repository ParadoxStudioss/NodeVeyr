import { argon2, randomBytes } from 'node:crypto'
import type { SetupStore } from './setup-store.ts'

const passwordCost = { memory: 19456, passes: 2, parallelism: 1, tagLength: 32 }

export class OwnerClaim {
  private readonly store: SetupStore
  private claiming = false

  constructor(store: SetupStore) {
    this.store = store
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
        return this.store.claimOwner(token, { timezone, username: username.toLowerCase(), passwordVerifier })
          ? 'claimed'
          : 'invalid_claim'
      } finally {
        this.claiming = false
      }
    } finally {
      message.fill(0)
    }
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
  const tag = await new Promise<Buffer>((resolve, reject) => {
    argon2('argon2id', { ...passwordCost, nonce, message }, (error, key) => {
      if (error) reject(error)
      else resolve(key)
    })
  })
  const base64 = (bytes: Buffer) => bytes.toString('base64').replace(/=+$/, '')
  const { memory, passes, parallelism } = passwordCost
  return `$argon2id$v=19$m=${memory},t=${passes},p=${parallelism}$${base64(nonce)}$${base64(tag)}`
}
