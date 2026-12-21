import { pageWindow } from './interaction-model.ts'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import type { Bridge, Operations, Resource, Roster, RuntimeStream } from './runtime-events.ts'

const selectionKey = 'playerSession'
const getSelection = () => new URL(window.location.href).searchParams.get(selectionKey) ?? ''
const resourceSelection = () => new URL(window.location.href).searchParams.get('resource') ?? ''
const resourceVersion = () => new URL(window.location.href).searchParams.get('resourceVersion') ?? ''
const resourceIdentity = (bridge: Bridge, resource: Resource) => `${bridge.boot ?? ''}.${bridge.generation ?? ''}.${resource.serial}`
const stateText: Record<string, string> = { accepted: 'Accepted — awaiting delivery', dispatched: 'Dispatched — awaiting game observation', confirmed: 'Confirmed by game observation', rejected: 'Rejected before effect', unknown: 'Outcome unknown — check current state' }

function useAction() {
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [stepUp, setStepUp] = useState(false)
  const [latest, setLatest] = useState('')
  const [scope, setScope] = useState('')
  const locked = useRef(false)
  async function run(bridge: Bridge, effect: string, target?: string, serial?: number) {
    if (locked.current || bridge.state !== 'ready' || !bridge.boot || bridge.generation === undefined) return
    locked.current = true; setBusy(true); setNotice(''); setLatest(''); setScope(target ?? '')
    const operationId = crypto.randomUUID()
    try {
      const response = await fetch('/api/runtime/action', { method: 'POST', headers: { 'Content-Type': 'application/json' }, signal: AbortSignal.timeout(6000), body: JSON.stringify({ operationId, effect, boot: bridge.boot, generation: bridge.generation, target, serial }) })
      const body = await response.json() as { code?: string }
      if (body.code === 'step_up_required') { setStepUp(true); setNotice('Verify your authenticator before retrying.') }
      else if (!response.ok) setNotice('Not queued. Check the current target, dependencies and pending operations.')
      else { setLatest(operationId); setNotice('Accepted, awaiting the game-side receipt.') }
    } catch { setNotice('Delivery could not be established. Check operation history before retrying.'); setLatest(operationId) }
    finally { locked.current = false; setBusy(false) }
  }
  async function verify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); const form = event.currentTarget; const body = JSON.stringify(Object.fromEntries(new FormData(form))); form.reset()
    try {
      const response = await fetch('/api/setup/mfa/step-up', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body, signal: AbortSignal.timeout(4500) })
      if (!response.ok) throw new Error('Step-up failed')
      setStepUp(false); setNotice('Authenticator verified. Review the current selection and retry.')
    } catch { setNotice('Authenticator verification failed.') }
  }
  return { busy, notice, stepUp, latest, scope, run, verify }
}
function ActionFeedback({ action, operations }: { action: ReturnType<typeof useAction>; operations?: Operations }) {
  const receipt = operations?.operations?.find(item => item.operationId === action.latest)
  return <>
    {action.stepUp && <form onSubmit={action.verify}>
      <label>Authenticator code<input name="code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" required /></label>
      <button type="submit">Verify administration access</button>
    </form>}
    {(receipt || action.notice) && <p role="status">{receipt ? stateText[receipt.state] ?? receipt.state : action.notice}</p>}
  </>
}

function PageControls({ window, onChange }: { window: { page: number; count: number; total: number }; onChange: (page: number) => void }) {
  return <div className="runtime-actions" aria-label="List pagination"><button type="button" className="secondary" disabled={window.page === 0} onClick={() => onChange(window.page - 1)}>Previous</button><span>{window.total} records · Page {window.page + 1} of {window.count}</span><button type="button" className="secondary" disabled={window.page + 1 >= window.count} onClick={() => onChange(window.page + 1)}>Next</button></div>
}
export function RosterInspector({ stream, onInspect }: { stream: RuntimeStream; onInspect?: (session: string) => void }) {
  const [roster, setRoster] = useState<Roster>()
  const [operations, setOperations] = useState<Operations>()
  const [selected, setSelected] = useState(getSelection)
  const [filter, setFilter] = useState('')
  const [playerPage, setPlayerPage] = useState(0)
  const [resourcePage, setResourcePage] = useState(0)
  const [sort, setSort] = useState<'name' | 'source'>('name')
  const [tab, setTab] = useState<'session' | 'bridge' | 'history'>('session')
  const [expanded, setExpanded] = useState(false)
  const [wide, setWide] = useState(false)
  const [resource, setResource] = useState(resourceSelection)
  const [resourceFence, setResourceFence] = useState(resourceVersion)
  const [resourceExpanded, setResourceExpanded] = useState(false)
  const [resourceFilter, setResourceFilter] = useState('')
  const lastPlayerButton = useRef<HTMLElement | null>(null)
  const lastResourceButton = useRef<HTMLElement | null>(null)
  const playerPanel = useRef<HTMLElement>(null)
  const resourcePanel = useRef<HTMLElement>(null)
  const action = useAction()
  const resourceAction = useAction()

  useEffect(() => {
    if (stream.connected || stream.revoked) return
    setRoster(undefined); setOperations(undefined)
    const lifetime = new AbortController()
    let timer: number | undefined
    async function read() {
      const fetchJSON = async <T,>(url: string): Promise<T> => {
        const response = await fetch(url, { cache: 'no-store', signal: AbortSignal.any([lifetime.signal, AbortSignal.timeout(4000)]) })
        if (!response.ok) throw new Error('Unavailable')
        return await response.json() as T
      }
      const [players, ops] = await Promise.allSettled([fetchJSON<Roster>('/api/runtime/players'), fetchJSON<Operations>('/api/runtime/operations')])
      if (lifetime.signal.aborted) return
      setRoster(players.status === 'fulfilled' ? players.value : { bridge: { state: 'unavailable' } })
      setOperations(ops.status === 'fulfilled' ? ops.value : { bridge: { state: 'unavailable' } })
      timer = window.setTimeout(() => void read(), 3000)
    }
    void read()
    return () => { lifetime.abort(); window.clearTimeout(timer) }
  }, [stream.connected, stream.revoked])
  useEffect(() => {
    const restore = () => { setSelected(getSelection()); setResource(resourceSelection()); setResourceFence(resourceVersion()); setExpanded(false); setResourceExpanded(false); setTab('session') }
    window.addEventListener('popstate', restore)
    return () => window.removeEventListener('popstate', restore)
  }, [])
  function select(id: string) {
    const url = new URL(window.location.href)
    if (id) url.searchParams.set(selectionKey, id); else url.searchParams.delete(selectionKey)
    window.history.pushState(null, '', url); setSelected(id); setTab('session')
    if (id) requestAnimationFrame(() => playerPanel.current?.focus()); else { setExpanded(false); requestAnimationFrame(() => { if (lastPlayerButton.current?.isConnected) lastPlayerButton.current.focus(); else document.getElementById('roster-heading')?.focus() }) }
  }
  function selectResource(name: string, version = '') {
    const url = new URL(window.location.href)
    if (name) { url.searchParams.set('resource', name); url.searchParams.set('resourceVersion', version) } else { url.searchParams.delete('resource'); url.searchParams.delete('resourceVersion'); setResourceExpanded(false) }
    window.history.pushState(null, '', url); setResource(name); setResourceFence(version)
    if (name) requestAnimationFrame(() => resourcePanel.current?.focus()); else requestAnimationFrame(() => { if (lastResourceButton.current?.isConnected) lastResourceButton.current.focus(); else document.getElementById('resource-heading')?.focus() })
  }

  const liveRoster = stream.revoked ? undefined : stream.connected ? stream.frame?.roster : roster
  const liveOps = stream.revoked ? undefined : stream.connected ? stream.frame?.operations : operations
  const ready = liveRoster?.bridge.state === 'ready'
  const sessions = ready ? liveRoster.sessions ?? [] : []
  const session = sessions.find(item => item.id === selected)
  const search = filter.trim().toLocaleLowerCase()
  const rows = sessions.filter(item => item.name.toLocaleLowerCase().includes(search) || String(item.source).includes(search))
    .sort((a, b) => sort === 'name' ? a.name.localeCompare(b.name) || a.source - b.source : a.source - b.source)
  const resources = liveOps?.bridge.state === 'ready' ? liveOps.resources ?? [] : []
  const playerWindow = pageWindow(rows, playerPage)
  const resourceWindow = pageWindow(resources.filter(item => item.name.toLowerCase().includes(resourceFilter.toLowerCase())), resourcePage)
  const selectedResource = resources.find(item => item.name === resource)
  const resourceCurrent = !!selectedResource && !!liveOps && resourceFence === resourceIdentity(liveOps.bridge, selectedResource)
  const dependents = (r: Resource) => resources.filter(item => item.dependencies?.includes(r.name))
  const locked = (r: Resource) => r.protected || r.constraints || dependents(r).some(item => item.state === 'started')
  const dependencyReady = (r: Resource) => (r.dependencies ?? []).every(dep => resources.some(item => item.name === dep && item.state === 'started'))
  const sameGeneration = liveRoster?.bridge.boot === liveOps?.bridge.boot && liveRoster?.bridge.generation === liveOps?.bridge.generation && liveRoster?.bridge.sequence === liveOps?.bridge.sequence
  const canAct = liveOps?.bridge.state === 'ready' && !!liveOps.bridge.boot && liveOps.bridge.generation !== undefined
  const pending = liveOps?.operations?.some(item => item.state === 'accepted' || item.state === 'dispatched') ?? false
  const lastTerminal = (liveOps?.operations ?? []).filter(item => ['confirmed', 'rejected', 'unknown'].includes(item.state)).sort((a,b) => b.at.localeCompare(a.at))[0]
  return <>
    <section aria-labelledby="roster-heading" className="operations-section">
      <div className="operations-heading"><h2 id="roster-heading" tabIndex={-1}>Player roster</h2><span className="operations-quality" data-live={stream.connected}>{stream.connected ? 'Live stream' : 'Polling / reconnecting'}</span></div>
      {!ready && <p role="status">{liveRoster ? 'Live roster unavailable.' : 'Checking the Bridge…'}</p>}
      <div className="operations-layout" data-open={!!selected} data-expanded={expanded} data-wide={wide && expanded}>
        <div className="operations-list">
          {ready && <>
            <label>Filter by name or source<input value={filter} onChange={event => { setFilter(event.target.value); setPlayerPage(0) }} /></label>
            <label>Sort players<select value={sort} onChange={event => { setSort(event.target.value === 'source' ? 'source' : 'name'); setPlayerPage(0) }}><option value="name">Name</option><option value="source">Server source</option></select></label>
            {rows.length ? <ul>{playerWindow.rows.map(item => <li key={item.id}>
              <button type="button" className="secondary operation-row" aria-pressed={selected === item.id} onClick={event => { lastPlayerButton.current = event.currentTarget; select(item.id) }}>{item.name || 'Unnamed player'} · {item.source}</button>
            </li>)}</ul> : <p>{sessions.length ? 'No players match the filter.' : 'No players are connected.'}</p>}
            <PageControls window={playerWindow} onChange={setPlayerPage} />
          </>}
        </div>
        {selected && <section className="operation-inspector" aria-label="Player inspector" tabIndex={-1} ref={playerPanel} onKeyDown={event => { if (event.key === 'Escape') select('') }}>
          {session ? <>
            <h3>{session.name || 'Unnamed player'}</h3>
            <div className="runtime-actions">
              <button type="button" className="secondary" aria-pressed={tab === 'session'} onClick={() => setTab('session')}>Session</button>
              <button type="button" className="secondary" aria-pressed={tab === 'bridge'} onClick={() => setTab('bridge')}>Bridge health</button>
              <button type="button" className="secondary" aria-pressed={tab === 'history'} onClick={() => setTab('history')}>History</button>
            </div>
            {tab === 'session' ? <p>Server source {session.source}. Joined at {Math.floor(session.joinedMs / 1000).toLocaleString()} seconds of server uptime.</p> : tab === 'bridge' ? <p>Bridge ready{liveRoster?.bridge.observedAt ? ' · Last observed ' + new Date(liveRoster.bridge.observedAt).toLocaleTimeString() : ''}.</p> : <ul>{(liveOps?.history ?? []).filter(item => item.id === session.id || !!session.personId && item.personId === session.personId).map(item => <li key={item.id}>{new Date(item.firstSeen).toLocaleString()} – {item.ended ? new Date(item.ended).toLocaleString() : `${item.interrupted ? 'Observation interrupted; last seen' : 'Last seen'} ${new Date(item.lastSeen).toLocaleString()}`}</li>)}</ul>}
            <button type="button" className="secondary" onClick={() => { select(''); onInspect?.(session.id) }}>Open persistent profile</button>
            <button type="button" className="secondary" disabled={!canAct || !sameGeneration || pending || action.busy} onClick={() => { select(''); onInspect?.(session.id) }}>Open moderation controls</button>
            {action.scope === session.id && <ActionFeedback action={action} operations={liveOps} />}
          </> : <p role="status">{ready ? 'This player session is no longer active.' : 'This player session cannot be verified right now.'}</p>}
          <button type="button" className="secondary" onClick={() => setExpanded(value => !value)}>{expanded ? 'Collapse workspace' : 'Expand workspace'}</button>
          {expanded && <label>Workspace width<select value={wide ? 'wide' : 'balanced'} onChange={event => setWide(event.target.value === 'wide')}><option value="balanced">Balanced</option><option value="wide">Wide inspector</option></select></label>}
          <button type="button" className="secondary" onClick={() => select('')}>Clear player selection</button>
        </section>}
      </div>
    </section>
    <section className="operations-section" aria-labelledby="resource-heading">
      <div className="operations-heading"><h2 id="resource-heading" tabIndex={-1}>Resources</h2><span className="operations-quality" data-live={canAct}>{canAct ? `${resources.length} observed` : 'Unavailable'}</span></div>
      <label>Search resources<input value={resourceFilter} onChange={event => { setResourceFilter(event.target.value); setResourcePage(0) }} /></label>
      <button type="button" className="secondary" disabled={!canAct || pending || resourceAction.busy} onClick={() => { if (liveOps) void resourceAction.run(liveOps.bridge, 'resource.refresh') }}>Refresh resource inventory</button>
      <div className="operations-layout" data-open={!!resource} data-expanded={resourceExpanded}>
        <div className="operations-list"><ul>{resourceWindow.rows.map(item => <li key={item.name}>
          <button type="button" className="secondary operation-row" aria-pressed={resource === item.name} onClick={event => { lastResourceButton.current = event.currentTarget; selectResource(item.name, liveOps ? resourceIdentity(liveOps.bridge, item) : '') }}>{item.name} <span>{item.state}</span></button>
        </li>)}</ul><PageControls window={resourceWindow} onChange={setResourcePage} /></div>
        {resource && <section className="operation-inspector" aria-label="Resource inspector" ref={resourcePanel} tabIndex={-1} onKeyDown={event => { if (event.key === 'Escape') selectResource('') }}>
          {selectedResource ? <>
            <h3>{selectedResource.name}</h3>{!resourceCurrent && <><p role="status">Resource identity or state changed. Select the current resource again before performing an action.</p><button type="button" className="secondary" onClick={() => { if (liveOps) selectResource(selectedResource.name, resourceIdentity(liveOps.bridge, selectedResource)) }}>Review updated resource</button></>}<p>Observed state: {selectedResource.state}</p>
            {selectedResource.protected && <p>Protected system resource.</p>}{selectedResource.constraints && <p>Manifest contains unsupported dependency constraints or aliases.</p>}
            <h4>Declared dependencies</h4><ul>{(selectedResource.dependencies ?? []).map(name => <li key={name}>{name}</li>)}</ul>
            <h4>Dependent resources</h4><ul>{dependents(selectedResource).map(item => <li key={item.name}>{item.name} · {item.state}</li>)}</ul>
            <p>Dynamic dependencies are not guaranteed to be discoverable.</p>
            <div className="runtime-actions">{(['start', 'stop', 'restart'] as const).map(effect => <button key={effect} type="button" className="secondary" disabled={!canAct || !resourceCurrent || pending || resourceAction.busy || selectedResource.protected || selectedResource.constraints || (effect === 'start' ? !dependencyReady(selectedResource) || !['stopped', 'uninitialized'].includes(selectedResource.state) : locked(selectedResource) || selectedResource.state !== 'started' || effect === 'restart' && !dependencyReady(selectedResource))} onClick={() => { if (liveOps && window.confirm(`${effect} ${selectedResource.name}?`)) void resourceAction.run(liveOps.bridge, `resource.${effect}`, selectedResource.name, selectedResource.serial) }}>{effect}</button>)}</div>
          </> : <p role="status">This resource is unavailable or no longer installed.</p>}
          <button className="secondary" type="button" onClick={() => setResourceExpanded(value => !value)}>{resourceExpanded ? 'Collapse resource workspace' : 'Expand resource workspace'}</button>
          <button className="secondary" type="button" onClick={() => selectResource('')}>Close resource inspector</button>
        </section>}
      </div>
      <ActionFeedback action={resourceAction} operations={liveOps} />
      <div className="operation-notice" role="status" aria-atomic="true">{lastTerminal ? `Latest operation: ${lastTerminal.effect} — ${stateText[lastTerminal.state] ?? lastTerminal.state}` : 'No completed operations observed.'}</div>
      <details><summary>Recent operation receipts</summary><ul>{(liveOps?.operations ?? []).slice().reverse().map(item => <li key={item.operationId}>{item.effect} · {stateText[item.state] ?? item.state} · {new Date(item.at).toLocaleTimeString()}</li>)}</ul></details>
    </section>
  </>
}
