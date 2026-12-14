import { createCipheriv, createDecipheriv, createSecretKey, randomBytes, type KeyObject } from 'node:crypto'
import { closeSync, constants, fstatSync, openSync, readSync } from 'node:fs'
import { isAbsolute } from 'node:path'

const algorithm = 'aes-256-gcm'
const nonceLength = 12
const authTagLength = 16
const envelopeVersion = 1

export function readCredentialKey(path: string): KeyObject {
  if (!isAbsolute(path)) throw new Error('Expected an absolute app credential key path')
  const file = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  const bytes = Buffer.alloc(33)
  try {
    const info = fstatSync(file)
    if (!info.isFile() || info.uid !== process.geteuid?.() || info.nlink !== 1 ||
        (info.mode & 0o077) !== 0 || info.size !== 32 || readSync(file, bytes) !== 32) {
      throw new Error('Unsafe app credential key file')
    }
    return createSecretKey(bytes.subarray(0, 32))
  } finally {
    bytes.fill(0)
    closeSync(file)
  }
}

export function sealCredential(key: KeyObject, context: string, value: Uint8Array): Buffer {
  const nonce = randomBytes(nonceLength)
  const cipher = createCipheriv(algorithm, key, nonce, { authTagLength })
  cipher.setAAD(Buffer.from(context))
  const body = Buffer.concat([cipher.update(value), cipher.final()])
  return Buffer.concat([Buffer.of(envelopeVersion), nonce, cipher.getAuthTag(), body])
}

export function openCredential(key: KeyObject, context: string, value: Uint8Array): Buffer {
  const tagStart = 1 + nonceLength
  const bodyStart = tagStart + authTagLength
  if (value.length <= bodyStart || value[0] !== envelopeVersion) throw new Error('Invalid credential envelope')
  const decipher = createDecipheriv(algorithm, key, value.subarray(1, tagStart), { authTagLength })
  decipher.setAAD(Buffer.from(context))
  decipher.setAuthTag(value.subarray(tagStart, bodyStart))
  return Buffer.concat([decipher.update(value.subarray(bodyStart)), decipher.final()])
}
