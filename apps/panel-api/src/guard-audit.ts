import { createHash, createHmac, timingSafeEqual, type KeyObject } from 'node:crypto'
import type { DatabaseSync } from 'node:sqlite'

export const emptyGuardHead = { sequence: 0, digest: '0'.repeat(64) }
type GuardHead = { sequence: number, digest: string }
export const guardHeadFormat = 'nodeveyr:guard-head:v1'
export type GuardCheckpoint = GuardHead & {
  instanceId: string
  format: typeof guardHeadFormat
  authenticator: string
}

export function auditReceiptDigest(
  sequence: unknown,
  previous: unknown,
  occurredAt: unknown,
  outcome: unknown,
  scope: unknown[],
): string {
  return createHash('sha256').update(JSON.stringify([sequence, previous, occurredAt, outcome, scope])).digest('hex')
}

export function readGuardHead(db: DatabaseSync): GuardHead {
  const head = db.prepare('SELECT sequence, digest FROM guard_audit ORDER BY sequence DESC LIMIT 1').get()
  if (!head) return emptyGuardHead
  if (typeof head.sequence !== 'number' || typeof head.digest !== 'string') throw new Error('Invalid audit head')
  return { sequence: head.sequence, digest: head.digest }
}

export function verifyGuardReceipts(db: DatabaseSync, instanceId: string, expected: GuardHead): void {
  let head = emptyGuardHead
  let pendingOperation: string | null = null
  const receipts = db.prepare(`
    SELECT audit.sequence, audit.previous_digest, audit.occurred_at, audit.outcome,
      audit.digest, operation.id, operation.actor_id, operation.tenant, operation.node,
      operation.action, operation.request_digest, operation.result, operation.policy_revision
    FROM guard_audit AS audit
    JOIN guard_operations AS operation ON operation.id = audit.operation_id
    ORDER BY audit.sequence
  `).iterate()
  for (const row of receipts) {
    const { sequence, previous_digest, occurred_at, outcome, digest, id, actor_id, tenant, node,
      action, request_digest, result, policy_revision } = row
    if (typeof id !== 'string' || sequence !== head.sequence + 1 || previous_digest !== head.digest ||
        tenant !== instanceId || node !== instanceId ||
        (pendingOperation === null ? outcome !== 'ACCEPTED' : outcome !== 'CONFIRMED' || id !== pendingOperation) ||
        digest !== auditReceiptDigest(sequence, previous_digest, occurred_at, outcome,
          [id, actor_id, tenant, node, action, request_digest, result, policy_revision])) {
      throw new Error('Invalid audit receipt')
    }
    pendingOperation = outcome === 'ACCEPTED' ? id : null
    head = { sequence, digest }
  }
  const operations = db.prepare('SELECT count(*) AS total FROM guard_operations').get()?.total
  if (pendingOperation !== null || operations !== head.sequence / 2 ||
      head.sequence !== expected.sequence || head.digest !== expected.digest) {
    throw new Error('Incomplete audit chain')
  }
}

function anchorMAC(key: KeyObject, instanceId: string, head: GuardHead): Buffer {
  return createHmac('sha256', key)
    .update(JSON.stringify([guardHeadFormat, instanceId, head.sequence, head.digest])).digest()
}

export function matchesGuardCheckpoint(
  db: DatabaseSync,
  instanceId: string,
  key: KeyObject,
  checkpoint: GuardCheckpoint,
  head: GuardHead,
): boolean {
  const { sequence, digest, authenticator } = checkpoint
  if (checkpoint.instanceId !== instanceId || checkpoint.format !== guardHeadFormat ||
      !Number.isSafeInteger(sequence) || sequence < 0 || sequence > head.sequence ||
      !/^[a-f0-9]{64}$/.test(authenticator)) return false
  const storedDigest = sequence === 0 ? emptyGuardHead.digest :
    db.prepare('SELECT digest FROM guard_audit WHERE sequence = ?').get(sequence)?.digest
  return storedDigest === digest &&
    timingSafeEqual(Buffer.from(authenticator, 'hex'), anchorMAC(key, instanceId, checkpoint))
}

export function checkGuardAnchor(db: DatabaseSync, instanceId: string, key: KeyObject | null) {
  const saved = db.prepare('SELECT sequence, digest, mac FROM guard_audit_anchor WHERE singleton = 1').get()
  if (!saved) throw new Error('Missing audit anchor')
  const head = readGuardHead(db)
  if (saved.mac === null && saved.sequence === 0 && saved.digest === emptyGuardHead.digest) return null
  if (!key || !(saved.mac instanceof Uint8Array) || saved.mac.length !== 32 ||
      saved.sequence !== head.sequence || saved.digest !== head.digest ||
      !timingSafeEqual(saved.mac, anchorMAC(key, instanceId, head))) {
    throw new Error('Invalid audit anchor')
  }
  return { ...head, authenticator: Buffer.from(saved.mac).toString('hex') }
}

export function sealGuardAnchor(db: DatabaseSync, instanceId: string, key: KeyObject, head: GuardHead): void {
  db.prepare('UPDATE guard_audit_anchor SET sequence = ?, digest = ?, mac = ? WHERE singleton = 1')
    .run(head.sequence, head.digest, anchorMAC(key, instanceId, head))
}
