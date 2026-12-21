import type { IncomingMessage, Server } from 'node:http'
import type { Duplex } from 'node:stream'
import { WebSocket, WebSocketServer } from 'ws'
import type { SetupStore } from './setup-store.ts'

export function attachStaffEvents(server: Server, authorizedPanel: (request: IncomingMessage) => boolean, store: SetupStore) {
  const sockets = new WebSocketServer({ noServer: true, maxPayload: 1024, perMessageDeflate: false })
  const reject = (socket: Duplex, status: string) => {
    socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`)
  }
  const upgrade = (request: IncomingMessage, socket: Duplex, head: Buffer) => {
    if (request.url === '/runtime/events') return
    socket.on('error', () => socket.destroy())
    if (request.url !== '/setup/staff/events' || !authorizedPanel(request)) return reject(socket, '404 Not Found')
    const token = request.headers['x-nodeveyr-setup-session']
    if (typeof token !== 'string') return reject(socket, '403 Forbidden')
    if (sockets.clients.size >= 4) return reject(socket, '429 Too Many Requests')
    try {
      if (!store.readStaffSetupSnapshot(token)) return reject(socket, '403 Forbidden')
    } catch {
      return reject(socket, '503 Service Unavailable')
    }

    sockets.handleUpgrade(request, socket, head, client => {
      let previous: string | null = null
      let closing: NodeJS.Timeout | undefined
      const close = (code: number) => {
        if (client.readyState !== WebSocket.OPEN) return
        client.close(code)
        closing = setTimeout(() => client.terminate(), 1000)
      }
      const publish = () => {
        if (client.readyState !== WebSocket.OPEN) return
        try {
          const snapshot = store.readStaffSetupSnapshot(token)
          if (!snapshot) return close(1008)
          const frame = JSON.stringify(snapshot)
          if (frame !== previous) {
            if (client.bufferedAmount !== 0) return close(1013)
            client.send(frame)
            previous = frame
          }
        } catch {
          close(1011)
        }
      }
      const refresh = setInterval(publish, 500)
      const timeout = setTimeout(() => close(1000), 30_000)
      client.on('close', () => {
        clearInterval(refresh)
        clearTimeout(timeout)
        clearTimeout(closing)
      })
      client.on('error', () => client.terminate())
      client.on('message', () => close(1008))
      publish()
    })
  }
  server.on('upgrade', upgrade)
  return () => {
    server.off('upgrade', upgrade)
    for (const client of sockets.clients) client.terminate()
    sockets.close()
  }
}
