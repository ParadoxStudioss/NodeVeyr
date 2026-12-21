export const staffInviteReasons = ['setup_support', 'configuration_review'] as const
export type StaffInviteReason = typeof staffInviteReasons[number]
export type GuardChallenge = 'none' | 'recent' | 'fresh'
interface GuardPolicy {
  resource: 'installation' | 'game-license'
  staff: boolean
  challenge: GuardChallenge
  reasons?: readonly StaffInviteReason[]
}

const policies = {
  'setup.audit.read': { resource: 'installation', staff: false, challenge: 'none' },
  'setup.snapshot.read': { resource: 'installation', staff: true, challenge: 'none' },
  'setup.staff.invite': { resource: 'installation', staff: false, challenge: 'recent', reasons: staffInviteReasons },
  'setup.staff.revoke': { resource: 'installation', staff: false, challenge: 'none' },
  'setup.defer': { resource: 'installation', staff: false, challenge: 'none' },
  'setup.license.write': { resource: 'game-license', staff: false, challenge: 'recent' },
  'runtime.status.read': { resource: 'installation', staff: false, challenge: 'none' },
  'runtime.players.read': { resource: 'installation', staff: false, challenge: 'none' },
  'world.duty.write': { resource: 'installation', staff: false, challenge: 'recent' },
  'world.map.read': { resource: 'installation', staff: false, challenge: 'none' },
  'world.characters.read': { resource: 'installation', staff: false, challenge: 'none' },
  'world.inventory.read': { resource: 'installation', staff: false, challenge: 'none' },
  'world.economy.read': { resource: 'installation', staff: false, challenge: 'none' },
  'world.network.read': { resource: 'installation', staff: false, challenge: 'none' },
  'runtime.operations.read': { resource: 'installation', staff: false, challenge: 'none' },
  'runtime.players.write': { resource: 'installation', staff: false, challenge: 'recent' },
  'runtime.resources.write': { resource: 'installation', staff: false, challenge: 'recent' },
  'runtime.console.read': { resource: 'installation', staff: false, challenge: 'none' },
  'runtime.lifecycle.write': { resource: 'installation', staff: false, challenge: 'recent' },
  'runtime.console.write': { resource: 'installation', staff: false, challenge: 'recent' },
  'connect.manage': { resource: 'installation', staff: false, challenge: 'recent' },
  'connect.revoke': { resource: 'installation', staff: false, challenge: 'none' },
  'cluster.manage': { resource: 'installation', staff: false, challenge: 'recent' },
  'cluster.revoke': { resource: 'installation', staff: false, challenge: 'none' },
  'intelligence.manage': { resource: 'installation', staff: false, challenge: 'recent' },
  'intelligence.revoke': { resource: 'installation', staff: false, challenge: 'none' },
  'observability.manage': { resource: 'installation', staff: false, challenge: 'recent' },
  'observability.export': { resource: 'installation', staff: false, challenge: 'recent' },
  'studio.read': { resource: 'installation', staff: false, challenge: 'none' },
  'studio.write': { resource: 'installation', staff: false, challenge: 'recent' },
  'vault.manage': { resource: 'installation', staff: false, challenge: 'recent' },
  'updates.manage': { resource: 'installation', staff: false, challenge: 'recent' },
  'owner.credentials.write': { resource: 'installation', staff: false, challenge: 'fresh' },
  'privacy.export': { resource: 'installation', staff: false, challenge: 'recent' },
  'privacy.delete': { resource: 'installation', staff: false, challenge: 'recent' },
  'privacy.retention': { resource: 'installation', staff: false, challenge: 'recent' },
  'privacy.hold': { resource: 'installation', staff: false, challenge: 'recent' },
} as const satisfies Record<string, GuardPolicy>

export type GuardAction = keyof typeof policies
export type GuardTarget = Readonly<{
  tenant: string
  node: string
  resource: typeof policies[GuardAction]['resource']
  id: string
}>

type GuardActor = Readonly<{
  id: string
  tenant: string
  node: string
  role: 'owner' | 'staff'
  grants?: readonly { action: GuardAction, target: GuardTarget }[]
}>

const policyRevision = 1

export function decideGuard(
  actor: GuardActor | null,
  action: string,
  target: GuardTarget,
  challenge: GuardChallenge = 'none',
  reason?: StaffInviteReason,
) {
  const policy: GuardPolicy | null = Object.hasOwn(policies, action) ? policies[action as GuardAction] : null
  if (!policy || !actor?.id || !target.tenant || !target.node || actor.tenant !== target.tenant ||
      actor.node !== target.node || policy.resource !== target.resource ||
      (target.resource === 'installation' ? target.id !== target.node : target.id !== 'fxserver')) {
    return { code: 'denied', policyRevision } as const
  }
  if (actor.role !== 'owner' && (actor.role !== 'staff' || !policy.staff || !actor.grants?.some(grant =>
    grant.action === action && grant.target.tenant === target.tenant && grant.target.node === target.node &&
    grant.target.resource === target.resource && grant.target.id === target.id))) {
    return { code: 'denied', policyRevision } as const
  }
  if ((policy.challenge === 'fresh' && challenge !== 'fresh') ||
      (policy.challenge === 'recent' && challenge !== 'recent' && challenge !== 'fresh')) {
    return { code: 'step_up_required', policyRevision } as const
  }
  if (policy.reasons && !policy.reasons.some(allowed => allowed === reason)) {
    return { code: 'reason_required', policyRevision } as const
  }
  return { code: 'allowed', policyRevision } as const
}
