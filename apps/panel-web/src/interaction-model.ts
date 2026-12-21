/** Pure presentation limits. Never truncate the authoritative backend snapshot. */
export const PAGE_SIZE = 50
export function pageWindow<T>(items: readonly T[], requested: number, size = PAGE_SIZE) {
  const count = Math.max(1, Math.ceil(items.length / size))
  const page = Math.max(0, Math.min(Number.isSafeInteger(requested) ? requested : 0, count - 1))
  return { page, count, rows: items.slice(page * size, (page + 1) * size), total: items.length }
}
export function mergeConsole<T extends { cursor: number }>(old: { cursor: number; lines: T[] } | undefined, incoming: { cursor: number; gap: boolean; lines: T[] }) {
  const lines = !old || incoming.gap || incoming.cursor < old.cursor ? incoming.lines : [...old.lines, ...incoming.lines.filter(line => line.cursor > old.cursor)]
  return lines.slice(-300)
}

/** A topology edge represents a received member observation, not an inferred link or latency. */
export function observationState(seen: number, now: number) {
  const age = now - seen
  return !Number.isFinite(age) || seen <= 0 || age < 0 ? 'unknown' : age <= 15 ? 'fresh' : 'stale'
}
export function observationIdentity(o: {node:string; membershipGeneration:number; snapshot:{epoch:string; generation:number; boot?:string}}) {
  return JSON.stringify([o.node,o.membershipGeneration,o.snapshot.epoch,o.snapshot.generation,o.snapshot.boot??''])
}
export function currentReview(review: {revision:number} | undefined, revision: number | undefined) {
  return !!review && revision !== undefined && review.revision === revision
}
