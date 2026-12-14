import { Type, type Static } from '@sinclair/typebox'
import { Value } from '@sinclair/typebox/value'

export const SchemaVersion = 1 as const
const Version = Type.Literal(SchemaVersion)
const VersionString = Type.String({ pattern: '^[0-9]+\\.[0-9]+\\.[0-9]+$', maxLength: 32 })
const ID = Type.String({ minLength: 1, maxLength: 128 })
const UTC = Type.String({ pattern: '^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d(?:\\.\\d+)?Z$', maxLength: 32 })
const strict = { additionalProperties: false } as const

export const PanelReadySchema = Type.Object({
  version: Version,
  ready: Type.Boolean(),
  node: VersionString,
  sqlite: VersionString,
}, strict)
export type PanelReady = Static<typeof PanelReadySchema>

export const ReadinessSchema = Type.Union([
  Type.Object({ version: Version, ready: Type.Literal(true), dataFormat: Type.Literal(1), code: Type.Literal('READY'), node: VersionString, sqlite: VersionString }, strict),
  Type.Object({ version: Version, ready: Type.Literal(false), dataFormat: Type.Literal(1), code: Type.Literal('PANEL_UNAVAILABLE') }, strict),
])
export type Readiness = Static<typeof ReadinessSchema>

const ErrorSchema = Type.Object({
  code: Type.Union([
    Type.Literal('INVALID_REQUEST'), Type.Literal('UNSUPPORTED_VERSION'), Type.Literal('PANEL_UNAVAILABLE'),
    Type.Literal('CONFLICT'), Type.Literal('NOT_AUTHORIZED'), Type.Literal('RESYNC_REQUIRED'),
  ]),
  message: Type.String({ minLength: 1, maxLength: 240 }),
  retryable: Type.Boolean(),
  operationId: Type.Optional(ID),
}, strict)
export const EnvelopeSchema = Type.Union([
  Type.Object({ version: Version, requestId: ID, ok: Type.Literal(true), data: Type.Unknown() }, { ...strict, required: ['version', 'requestId', 'ok', 'data'] }),
  Type.Object({ version: Version, requestId: ID, ok: Type.Literal(false), error: ErrorSchema }, strict),
])
export type Envelope = Static<typeof EnvelopeSchema>

export const OperationState = {
  REQUESTED: 'REQUESTED', ACCEPTED: 'ACCEPTED', EXECUTING: 'EXECUTING', APPLIED: 'APPLIED',
  CONFIRMED: 'CONFIRMED', REJECTED: 'REJECTED', FAILED: 'FAILED', EXPIRED: 'EXPIRED',
  CANCELLED: 'CANCELLED', UNKNOWN: 'UNKNOWN',
} as const
export const OperationSchema = Type.Object({
  version: Version,
  id: ID,
  state: Type.Enum(OperationState),
  updatedAt: UTC,
  error: Type.Optional(ErrorSchema),
}, strict)
export type Operation = Static<typeof OperationSchema>
export const isTerminalOperation = (state: Operation['state']) =>
  state === 'CONFIRMED' || state === 'REJECTED' || state === 'FAILED' || state === 'EXPIRED' || state === 'CANCELLED'

export const EventSchema = Type.Object({
  version: Version,
  instanceId: ID,
  streamId: ID,
  generation: ID,
  sequence: Type.Integer({ minimum: 0, maximum: Number.MAX_SAFE_INTEGER }),
  occurredAt: UTC,
  observedAt: UTC,
  type: ID,
  quality: Type.Union([Type.Literal('CURRENT'), Type.Literal('STALE'), Type.Literal('GAP')]),
  body: Type.Unknown(),
  operationId: Type.Optional(ID),
}, strict)
export type Event = Static<typeof EventSchema>

export function isReadiness(value: unknown): value is Readiness {
  return Value.Check(ReadinessSchema, value)
}
