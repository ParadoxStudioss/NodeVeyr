import assert from 'node:assert/strict'
import test from 'node:test'
import { decideGuard } from '../apps/panel-api/src/guard.ts'

const scope = { tenant: 'tenant-a', node: 'node-a' }
const installation = { ...scope, resource: 'installation', id: 'node-a' }
const license = { ...scope, resource: 'game-license', id: 'fxserver' }
const owner = { ...scope, id: 'owner-a', role: 'owner' }
const staff = {
  ...scope, id: 'staff-a', role: 'staff',
  grants: [{ action: 'setup.snapshot.read', target: installation }],
}

test('Guard scopes actions to the trusted role, tenant, node, resource and grant', () => {
  const cases = [
    [null, 'setup.snapshot.read', installation, 'denied'],
    [owner, 'setup.snapshot.read', installation, 'allowed'],
    [staff, 'setup.snapshot.read', installation, 'allowed'],
    [{ ...staff, grants: [] }, 'setup.snapshot.read', installation, 'denied'],
    [{ ...staff, role: 'unknown' }, 'setup.snapshot.read', installation, 'denied'],
    [owner, 'setup.audit.read', installation, 'allowed'],
    [{ ...staff, grants: [{ action: 'setup.audit.read', target: installation }] }, 'setup.audit.read', installation, 'denied'],
    [owner, 'setup.audit.read', { ...installation, node: 'node-b' }, 'denied'],
    [staff, 'setup.defer', installation, 'denied'],
    [{ ...staff, grants: [{ action: 'setup.license.write', target: license }] }, 'setup.license.write', license, 'denied'],
    [owner, 'unknown', installation, 'denied'],
    [owner, 'constructor', installation, 'denied'],
    [owner, 'setup.snapshot.read', { ...installation, tenant: 'tenant-b' }, 'denied'],
    [owner, 'setup.snapshot.read', { ...installation, node: 'node-b' }, 'denied'],
    [staff, 'setup.snapshot.read', { ...installation, id: 'other' }, 'denied'],
    [owner, 'setup.snapshot.read', license, 'denied'],
    [owner, 'setup.license.write', { ...license, id: 'other' }, 'denied'],
  ]
  for (const [actor, action, target, code] of cases) {
    assert.deepEqual(decideGuard(actor, action, target), { code, policyRevision: 1 })
  }
})

test('Guard distinguishes recent step-up from a challenge consumed for the operation', () => {
  assert.equal(decideGuard(owner, 'setup.defer', installation).code, 'allowed')
  assert.equal(decideGuard(owner, 'setup.license.write', license).code, 'step_up_required')
  assert.equal(decideGuard(owner, 'setup.license.write', license, 'recent').code, 'allowed')
  assert.equal(decideGuard(owner, 'owner.credentials.write', installation, 'recent').code, 'step_up_required')
  assert.equal(decideGuard(owner, 'owner.credentials.write', installation, 'fresh').code, 'allowed')
  assert.equal(decideGuard(owner, 'setup.staff.invite', installation, 'recent').code, 'reason_required')
  assert.equal(decideGuard(owner, 'setup.staff.invite', installation, 'recent', 'setup_support').code, 'allowed')
  assert.equal(decideGuard(staff, 'setup.staff.invite', installation, 'recent', 'setup_support').code, 'denied')
})

test('Stage 4 player and resource operations require owner scope and recent MFA', () => {
  for (const action of ['runtime.players.write', 'runtime.resources.write']) {
    assert.equal(decideGuard(owner, action, installation).code, 'step_up_required')
    assert.equal(decideGuard(owner, action, installation, 'recent').code, 'allowed')
    assert.equal(decideGuard(staff, action, installation, 'fresh').code, 'denied')
    assert.equal(decideGuard(owner, action, { ...installation, tenant: 'other' }, 'fresh').code, 'denied')
  }
  assert.equal(decideGuard(owner, 'runtime.operations.read', installation).code, 'allowed')
  assert.equal(decideGuard(staff, 'runtime.operations.read', installation).code, 'denied')
})

test('Stage 11 observability mutations and exports require recent owner MFA', () => {
  for(const action of ['observability.manage','observability.export']) {
    assert.equal(decideGuard(owner,action,installation).code,'step_up_required')
    assert.equal(decideGuard(owner,action,installation,'recent').code,'allowed')
    assert.equal(decideGuard(staff,action,installation,'fresh').code,'denied')
    assert.equal(decideGuard(owner,action,{...installation,tenant:'other'},'fresh').code,'denied')
  }
})
