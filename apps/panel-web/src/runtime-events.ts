import { mergeConsole } from './interaction-model.ts'
import { useEffect, useState } from 'react'

export type Session = { id: string; personId?: string; source: number; name: string; joinedMs: number }
export type Bridge = { state: string; boot?: string; generation?: number; sequence?: number; observedAt?: string }
export type Roster = { bridge: Bridge; sessions?: Session[] | null }
export type Resource = { name: string; serial: number; state: string; dependencies?: string[]; constraints?: boolean; protected: boolean }
export type Operation = { operationId: string; effect: string; target?: string; state: string; at: string }
export type History = { id: string; personId?: string; firstSeen: string; lastSeen: string; ended?: string; interrupted?: boolean }
export type FrameworkSnapshot = { schema: number; state: string; selection: string; selected?: string; observedAt: string; candidates: { id: string; resource: string; serial: number; state: string; version?: string }[] }
export type Operations = { framework?: FrameworkSnapshot; bridge: Bridge; resources?: Resource[] | null; operations?: Operation[] | null; history?: History[] | null }
export type ConsolePage = { gap: boolean; cursor: number; lines: { cursor: number; text: string }[] }
type WireFrame = { roster: Roster; operations: Operations; console: ConsolePage }
export type RuntimeStream = { frame?: WireFrame; connected: boolean; revoked?: boolean }

export function useRuntimeEvents(): RuntimeStream {
  const [stream, setStream] = useState<RuntimeStream>({ connected: false })
  useEffect(() => {
    let stopped = false, socket: WebSocket | undefined, retry: number | undefined, watchdog: number | undefined
    let delay = 1000
    const connect = () => {
      if (stopped) return
      const ws = new WebSocket(`${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}/api/runtime/events`)
      socket = ws
      const refreshWatchdog = () => { window.clearTimeout(watchdog); watchdog = window.setTimeout(() => ws.close(), 6500) }
      refreshWatchdog()
      ws.onmessage = event => {
        if (stopped || socket !== ws) return
        try {
          const incoming = JSON.parse(String(event.data)) as WireFrame
          if (!incoming.roster?.bridge || !incoming.operations?.bridge || !Number.isSafeInteger(incoming.console?.cursor)) throw new Error('Invalid runtime frame')
          refreshWatchdog(); delay = 1000
          setStream(previous => {
            const old = previous.frame?.console
            const lines = incoming.console.lines ?? []
            // New connection starts with cursor zero; a gap or reset replaces the previous tail.
            const merged = mergeConsole(old, { ...incoming.console, lines })
            return { connected: true, frame: { ...incoming, console: { ...incoming.console, lines: merged } } }
          })
        } catch { ws.close() }
      }
      ws.onerror = () => ws.close()
      ws.onclose = event => {
        if (stopped || socket !== ws) return
        window.clearTimeout(watchdog)
        setStream({ connected: false, revoked: event.code === 1008 })
        if (event.code === 1008) return // no silent retries after explicit authorization revocation
        retry = window.setTimeout(connect, delay); delay = Math.min(delay * 2, 5000)
      }
    }
    connect()
    return () => { stopped = true; window.clearTimeout(retry); window.clearTimeout(watchdog); socket?.close() }
  }, [])
  return stream
}
