const policies = {
  'setup.snapshot.read': { resource: 'installation', staff: true, challenge: 'none' },
  'setup.defer': { resource: 'installation', staff: false, challenge: 'none' },
  'setup.license.write': { resource: 'game-license', staff: false, challenge: 'recent' },
  'owner.credentials.write': { resource: 'installation', staff: false, challenge: 'fresh' },
} as const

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

export type GuardChallenge = 'none' | 'recent' | 'fresh'
const policyRevision = 1

export function decideGuard(
  actor: GuardActor | null,
  action: string,
  target: GuardTarget,
  challenge: GuardChallenge = 'none',
) {
  const policy = Object.hasOwn(policies, action) ? policies[action as GuardAction] : null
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
  return { code: 'allowed', policyRevision } as const
}
