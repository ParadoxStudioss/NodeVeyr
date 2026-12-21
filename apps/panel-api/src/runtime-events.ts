import { request, type IncomingMessage, type Server } from 'node:http'
import { join } from 'node:path'
import type { Duplex } from 'node:stream'
import { WebSocket, WebSocketServer } from 'ws'
import type { SetupStore } from './setup-store.ts'

const frameLimit = 8 * 1024 * 1024
function readFrame(socketPath: string, cursor: number, signal: AbortSignal): Promise<{ console: { cursor: number } }> {
  return new Promise((resolve, reject) => {
    const req = request({ socketPath, path: `/runtime-events?after=${cursor}`, method: 'GET', signal }, res => {
      if (res.statusCode !== 200) { res.resume(); reject(new Error('Core unavailable')); return }
      const chunks: Buffer[] = []; let size = 0
      res.on('data', (part: Buffer) => {
        size += part.length
        if (size > frameLimit) { req.destroy(new Error('Frame too large')); return }
        chunks.push(part)
      })
      res.on('error', reject)
      res.on('aborted', () => reject(new Error('Core frame interrupted')))
      res.on('end', () => {
        try {
          const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { console: { cursor: number } }
          if (!Number.isSafeInteger(parsed.console?.cursor) || parsed.console.cursor < 0) throw new Error('Invalid cursor')
          resolve(parsed)
        } catch (error) { reject(error) }
      })
    })
    req.setTimeout(1500, () => req.destroy(new Error('Core timed out')))
    req.on('error', reject); req.end()
  })
}

export function attachRuntimeEvents(server: Server, authorizedPanel: (request: IncomingMessage) => boolean, store: SetupStore, dataRoot: string) {
  const sockets = new WebSocketServer({ noServer: true, maxPayload: 1024, perMessageDeflate: false })
  const socketPath = join(dataRoot, 'run', 'operator', 'setup.sock')
  const reject = (socket: Duplex, status: string) => socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`)
  const upgrade = (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    if (req.url !== '/runtime/events') return
    socket.on('error', () => socket.destroy())
    if (!authorizedPanel(req)) { reject(socket, '403 Forbidden'); return }
    const token = req.headers['x-nodeveyr-setup-session']
    const allowed = () => typeof token === 'string' && store.canReadRuntime(token, 'runtime.players.read') &&
      store.canReadRuntime(token, 'runtime.console.read') && store.canReadRuntime(token, 'runtime.operations.read')
    try { if (!allowed()) { reject(socket, '403 Forbidden'); return } } catch { reject(socket, '503 Service Unavailable'); return }
    if (sockets.clients.size >= 4) { reject(socket, '429 Too Many Requests'); return }
    sockets.handleUpgrade(req, socket, head, client => {
      const life = new AbortController(); let cursor = 0; let timer: NodeJS.Timeout | undefined; let closer: NodeJS.Timeout | undefined
      const close = (code: number) => {
        life.abort(); clearTimeout(timer)
        if (client.readyState === WebSocket.OPEN) { client.close(code); closer = setTimeout(() => client.terminate(), 1000) }
      }
      const publish = async () => {
        if (life.signal.aborted || client.readyState !== WebSocket.OPEN) return
        try {
          if (!allowed()) { close(1008); return }
          if (client.bufferedAmount !== 0) { close(1013); return }
          const frame = await readFrame(socketPath, cursor, life.signal)
          if (life.signal.aborted) return
          if (!allowed()) { close(1008); return }
          const text = JSON.stringify(frame)
          if (Buffer.byteLength(text) > frameLimit) { close(1009); return }
          client.send(text); cursor = frame.console.cursor
          timer = setTimeout(() => void publish(), 1200)
        } catch { if (!life.signal.aborted) close(1011) }
      }
      const timeout = setTimeout(() => close(1000), 30_000)
      client.on('close', () => { life.abort(); clearTimeout(timer); clearTimeout(timeout); clearTimeout(closer) })
      client.on('message', () => close(1008)); client.on('error', () => client.terminate())
      void publish()
    })
  }
  server.on('upgrade', upgrade)
  return () => { server.off('upgrade', upgrade); for (const client of sockets.clients) client.terminate(); sockets.close() }
}
