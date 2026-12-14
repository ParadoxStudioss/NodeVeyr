import { randomBytes, type KeyObject } from 'node:crypto'
import { Secret, TOTP } from 'otpauth'
import { openCredential, sealCredential } from './credential-envelope.ts'
import type { SetupStore } from './setup-store.ts'

const period = 30
const contextFor = (ownerId: string) => 'nodeveyr:owner-totp:' + ownerId

export class OwnerEnrollment {
  private readonly store: SetupStore
  private readonly key: KeyObject
  private nextVerificationAt = 0

  constructor(store: SetupStore, key: KeyObject) {
    this.store = store
    this.key = key
  }

  begin(token: string): string | null {
    const stored = this.store.enrollmentSecret(token, ownerId => {
      const secret = randomBytes(20)
      try {
        return sealCredential(this.key, contextFor(ownerId), secret)
      } finally {
        secret.fill(0)
      }
    })
    if (!stored) return null
    const secret = this.readSecret(stored.ownerId, stored.envelope)
    try {
      return secret.base32
    } finally {
      secret.bytes.fill(0)
    }
  }

  confirm(token: string, code: string) {
    if (!this.store.hasSetupSession(token)) return 'unauthorized'
    if (!this.allowVerification()) return 'busy'
    return this.store.confirmEnrollment(token, this.verifier(code))
  }

  issueRecoveryCodes(token: string, code: string) {
    if (!this.store.hasSetupSession(token, true)) return 'unauthorized'
    if (!this.allowVerification()) return 'busy'
    return this.store.issueRecoveryCodes(token, this.verifier(code))
  }

  stepUp(token: string, code: string) {
    if (!this.store.hasSetupSession(token, true)) return 'unauthorized'
    if (!this.allowVerification()) return 'busy'
    return this.store.stepUpSetup(token, this.verifier(code))
  }

  private allowVerification(): boolean {
    const now = performance.now()
    if (now < this.nextVerificationAt) return false
    this.nextVerificationAt = now + 1000
    return true
  }

  verifier(code: string) {
    return (ownerId: string, envelope: Uint8Array, timestamp: number) => {
      const secret = this.readSecret(ownerId, envelope)
      try {
        const totp = new TOTP({ secret, period, digits: 6, algorithm: 'SHA1' })
        const offset = totp.validate({ token: code, timestamp, window: 1 })
        return offset === null ? null : Math.floor(timestamp / (period * 1000)) + offset
      } finally {
        secret.bytes.fill(0)
      }
    }
  }

  private readSecret(ownerId: string, envelope: Uint8Array): Secret {
    const raw = openCredential(this.key, contextFor(ownerId), envelope)
    try {
      const secret = new Secret({ buffer: Uint8Array.from(raw).buffer })
      return secret
    } finally {
      raw.fill(0)
    }
  }
}
