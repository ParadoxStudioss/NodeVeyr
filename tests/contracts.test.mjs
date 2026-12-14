import assert from 'node:assert/strict'
import { test } from 'node:test'
import { Value } from '@sinclair/typebox/value'
import { EnvelopeSchema, EventSchema, PanelReadySchema, OperationSchema, isTerminalOperation } from '../packages/contracts/src/index.ts'

test('both consumers use the same Stage 1 Panel readiness wire example', () => {
  const ready = JSON.parse('{"version":1,"ready":true,"node":"24.24.0","sqlite":"3.54.1"}')
  assert.equal(Value.Check(PanelReadySchema, ready), true)
  for (const bad of [{ ...ready, version: 2 }, { ...ready, futureRequired: true }, { ...ready, node: 'x'.repeat(2049) }, { ...ready, ready: undefined }, []]) {
    assert.equal(Value.Check(PanelReadySchema, bad), false)
  }
  assert.throws(() => JSON.parse('{"version":1'))
})

test('v1 requires its operation and event envelope fields and terminal acknowledgement', () => {
  const now = '2026-12-13T23:07:05Z'
  assert.equal(Value.Check(EnvelopeSchema, { version: 1, requestId: 'test', ok: true, data: null }), true)
  assert.equal(Value.Check(EnvelopeSchema, { version: 1, requestId: 'test', ok: true }), false)
  assert.equal(Value.Check(OperationSchema, { version: 1, id: 'op', state: 'APPLIED', updatedAt: now }), true)
  assert.equal(isTerminalOperation('APPLIED'), false)
  assert.equal(isTerminalOperation('UNKNOWN'), false)
  assert.equal(isTerminalOperation('CONFIRMED'), true)
  assert.equal(Value.Check(EventSchema, { version: 1, instanceId: 'node', streamId: 'stream', generation: 'boot', sequence: 0, occurredAt: now, observedAt: now, type: 'boot', quality: 'CURRENT', body: null }), true)
})
