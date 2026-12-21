import { CommunityWorkspace, PublicCommunity } from './community-workspace.tsx'
import { StrictMode, useEffect, useRef, useState, type MouseEvent, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import { isReadiness, type Readiness } from '@nodeveyr/contracts'
import { designTokens } from '@nodeveyr/ui'
import { ModerationWorkspace } from './moderation-workspace.tsx'
import { OwnerSetup } from './owner-setup'
import wordmark from '../../../branding/logos/svg/nodeveyr-horizontal-dark.svg'
import mark from '../../../branding/logos/svg/nodeveyr-mark-dark.svg'
import overviewIcon from '../../../branding/icons/dashboard.svg'
import runtimeIcon from '../../../branding/icons/core.svg'
import preferencesIcon from '../../../branding/icons/settings.svg'
import favicon from '../../../branding/icons/favicon.ico'
import 'virtual:nodeveyr-tokens.css'
import './shell.css'
try { document.documentElement.dataset.reduce = String(localStorage.getItem('nodeveyr.reduce-motion') === 'true') } catch {}

const routes = [
  { path: '/', title: 'Overview', icon: overviewIcon },
  { path: '/runtime', title: 'Runtime', icon: runtimeIcon },
  { path: '/preferences', title: 'Preferences', icon: preferencesIcon },
] as const
const iconLink = document.createElement('link')
iconLink.rel = 'icon'
iconLink.href = favicon
document.head.append(iconLink)

type Route = typeof routes[number]['path']
type InspectorTab = 'summary' | 'versions'
type Location = { route: Route; inspector: boolean; expanded: boolean; tab: InspectorTab }
type Health =
  | { kind: 'loading' }
  | { kind: 'online'; data: Extract<Readiness, { ready: true }>; observed: number }
  | { kind: 'offline' }
  | { kind: 'stale'; data: Extract<Readiness, { ready: true }>; observed: number }
  | { kind: 'error' }

function readLocation(): Location {
  const query = new URLSearchParams(window.location.search)
  return {
    route: routes.find(entry => entry.path === window.location.pathname)?.path ?? '/',
    inspector: query.get('inspector') === 'readiness',
    expanded: query.get('width') === 'expanded',
    tab: query.get('tab') === 'versions' ? 'versions' : 'summary',
  }
}

function useReadiness(): Health {
  const [health, setHealth] = useState<Health>({ kind: 'loading' })
  useEffect(() => {
    const lifetime = new AbortController()
    let timer: number | undefined
    async function refresh() {
      try {
        const response = await fetch('/health/ready', {
          cache: 'no-store', signal: AbortSignal.any([lifetime.signal, AbortSignal.timeout(2400)]),
        })
        const payload: unknown = await response.json()
        if (lifetime.signal.aborted) return
        if (!isReadiness(payload) || response.status !== (payload.ready ? 200 : 503)) {
          setHealth({ kind: 'error' })
        } else if (payload.ready) {
          setHealth({ kind: 'online', data: payload, observed: Date.now() })
        } else {
          setHealth({ kind: 'offline' })
        }
      } catch {
        if (lifetime.signal.aborted) return
        setHealth(previous => previous.kind === 'online' || previous.kind === 'stale'
          ? { ...previous, kind: 'stale' }
          : { kind: 'offline' })
      } finally {
        if (!lifetime.signal.aborted) timer = window.setTimeout(refresh, 3000)
      }
    }
    void refresh()
    return () => { lifetime.abort(); window.clearTimeout(timer) }
  }, [])
  return health
}

function useNarrow() {
  const [narrow, setNarrow] = useState(() => matchMedia('(max-width: 1050px)').matches)
  useEffect(() => {
    const query = matchMedia('(max-width: 1050px)')
    const update = () => setNarrow(query.matches)
    query.addEventListener('change', update)
    update()
    return () => query.removeEventListener('change', update)
  }, [])
  return narrow
}

function readPreference(key: string) {
  try { return localStorage.getItem(key) === 'true' } catch { return false }
}

function savePreference(key: string, value: boolean) {
  try { localStorage.setItem(key, String(value)) } catch { /* The preference still applies for this page. */ }
}

const presentation = {
  loading: ['Checking readiness', 'Waiting for the local runtime to respond.'],
  online: ['Operational', 'The control plane is responding to readiness checks.'],
  offline: ['Unavailable', 'The control plane did not report readiness. Check the local process and try again.'],
  stale: ['Connection lost', 'Showing the last successful observation.'],
  error: ['Invalid response', 'The runtime returned an unsupported readiness response.'],
} satisfies Record<Health['kind'], [string, string]>

function Status({ health }: { health: Health }) {
  return <span className={'status status--' + health.kind}><span className="dot" aria-hidden="true" />{presentation[health.kind][0]}</span>
}

function Details({ health }: { health: Health }) {
  if (health.kind === 'loading') return <div className="skeleton" aria-label="Loading versions" />
  if (health.kind !== 'online' && health.kind !== 'stale') return <p className="empty">Version information is currently unavailable.</p>
  return <dl className="facts">
    <div><dt>Node.js</dt><dd>{health.data.node}</dd></div>
    <div><dt>SQLite</dt><dd>{health.data.sqlite}</dd></div>
    <div><dt>Data format</dt><dd>{health.data.dataFormat}</dd></div>
  </dl>
}

function Modal({ label, className = '', children, onClose }: {
  label: string; className?: string; children: ReactNode; onClose: () => void
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const element = dialog.current
    element?.showModal()
    element?.querySelector<HTMLElement>('[data-initial-focus]')?.focus()
    return () => element?.close()
  }, [])
  return <dialog ref={dialog} aria-label={label} className={className} onCancel={event => {
    event.preventDefault()
    onClose()
  }} onClick={event => { if (event.currentTarget === event.target) onClose() }}>
    <div className="dialog-content">{children}</div>
  </dialog>
}

function Inspector({ location, health, onUpdate, onClose }: {
  location: Location; health: Health; onUpdate: (next: Partial<Location>) => void; onClose: () => void
}) {
  const closeButton = useRef<HTMLButtonElement>(null)
  useEffect(() => { closeButton.current?.focus() }, [])
  return <>
    <div className="inspector-head">
      <div><p className="section-label">Control plane</p><h2 id="inspector-title">Readiness</h2></div>
      <button ref={closeButton} className="icon-button" aria-label="Close readiness" onClick={onClose}>×</button>
    </div>
    <div className="inspector-tools">
      <div role="tablist" aria-label="Readiness views" onKeyDown={event => {
        if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return
        event.preventDefault()
        const tab = event.key === 'Home' ? 'summary' : event.key === 'End' ? 'versions' : location.tab === 'summary' ? 'versions' : 'summary'
        onUpdate({ tab })
        document.getElementById('tab-' + tab)?.focus()
      }}>
        {(['summary', 'versions'] as const).map(tab => <button key={tab} type="button" role="tab" id={'tab-' + tab}
          aria-controls="readiness-panel" aria-selected={location.tab === tab} tabIndex={location.tab === tab ? 0 : -1}
          onClick={() => onUpdate({ tab })}>{tab === 'summary' ? 'Summary' : 'Versions'}</button>)}
      </div>
      <button className="secondary size-button" aria-pressed={location.expanded}
        onClick={() => onUpdate({ expanded: !location.expanded })}>{location.expanded ? 'Narrow' : 'Widen'}</button>
    </div>
    <div role="tabpanel" className="inspect-body" id="readiness-panel" aria-labelledby={'tab-' + location.tab} tabIndex={0}>
      {location.tab === 'versions' ? <Details health={health} /> : <>
        <Status health={health} />
        <p>{presentation[health.kind][1]}</p>
        {(health.kind === 'online' || health.kind === 'stale') && <Observed when={health.observed} />}
      </>}
    </div>
  </>
}

function Observed({ when }: { when: number }) {
  const date = new Date(when)
  return <p className="observation">Last successful check <time dateTime={date.toISOString()}>
    {date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
  </time></p>
}

function App() {
  const health = useReadiness()
  const narrow = useNarrow()
  const [location, setLocation] = useState(readLocation)
  const [collapsed, setCollapsed] = useState(() => readPreference('nodeveyr.rail'))
  const [reduce, setReduce] = useState(() => readPreference('nodeveyr.reduce-motion'))
  const [palette, setPalette] = useState(false)
  const [search, setSearch] = useState('')
  const heading = useRef<HTMLHeadingElement>(null)
  const inspectorTrigger = useRef<HTMLButtonElement>(null)
  const paletteTrigger = useRef<HTMLElement | null>(null)
  const paletteButton = useRef<HTMLButtonElement>(null)
  const active = routes.find(route => route.path === location.route)!
  const commands = routes.filter(route => route.title.toLowerCase().includes(search.trim().toLowerCase()))

  useEffect(() => {
    const update = () => setLocation(readLocation())
    window.addEventListener('popstate', update)
    return () => window.removeEventListener('popstate', update)
  }, [])

  function navigate(next: Location, replace = false) {
    const query = new URLSearchParams()
    if (next.inspector) {
      query.set('inspector', 'readiness')
      if (next.expanded) query.set('width', 'expanded')
      if (next.tab === 'versions') query.set('tab', 'versions')
    }
    const url = next.route + (query.size ? '?' + query.toString() : '')
    if (url !== window.location.pathname + window.location.search) {
      if (replace) history.replaceState(null, '', url)
      else history.pushState(null, '', url)
    }
    setLocation(next)
  }

  function go(route: Route, event?: MouseEvent<HTMLAnchorElement>) {
    if (event && (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey)) return
    event?.preventDefault()
    navigate({ route, inspector: false, expanded: false, tab: 'summary' })
    setPalette(false)
    requestAnimationFrame(() => heading.current?.focus({ preventScroll: true }))
  }

  function openPalette(trigger: HTMLElement | null) {
    paletteTrigger.current = trigger
    setSearch('')
    setPalette(true)
  }

  function closePalette() {
    setPalette(false)
    requestAnimationFrame(() => (paletteTrigger.current ?? paletteButton.current)?.focus())
  }

  function closeInspector() {
    navigate({ ...location, inspector: false, expanded: false, tab: 'summary' }, true)
    requestAnimationFrame(() => (inspectorTrigger.current ?? heading.current)?.focus())
  }

  useEffect(() => {
    const key = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        if (palette) closePalette()
        else if (!location.inspector || !narrow) openPalette(document.activeElement as HTMLElement | null)
      } else if (event.key === 'Escape' && !narrow && location.inspector && !palette) {
        closeInspector()
      }
    }
    window.addEventListener('keydown', key)
    return () => window.removeEventListener('keydown', key)
  })

  const inspector = <Inspector location={location} health={health} onClose={closeInspector}
    onUpdate={next => navigate({ ...location, ...next }, true)} />

  return <div className="frame" data-reduce={reduce} data-collapsed={collapsed}
    data-inspector={location.inspector && !narrow ? (location.expanded ? 'expanded' : 'compact') : 'closed'}>
    <a className="skip" href="#main">Skip to content</a>
    <header className="top">
      <a className="brand" href="/" onClick={event => go('/', event)}>
        <picture><source media="(max-width: 479px)" srcSet={mark} /><img src={wordmark} alt={designTokens.brand.name} /></picture>
      </a>
      <div className="context"><span>Local workspace</span><strong>{active.title}</strong></div>
      <button ref={paletteButton} className="command-button" onClick={event => openPalette(event.currentTarget)}>
        <span aria-hidden="true">⌕</span><span className="command-text">Go to</span><kbd aria-hidden="true">Ctrl K</kbd>
      </button>
    </header>
    <nav className="rail" aria-label="Primary">
      <button className="rail-button rail-toggle" aria-label="Workspace navigation" title={collapsed ? 'Expand navigation' : 'Collapse navigation'}
        aria-pressed={collapsed} onClick={() => { savePreference('nodeveyr.rail', !collapsed); setCollapsed(!collapsed) }}>
        <span className="rail-symbol" aria-hidden="true">☰</span><span className="rail-text">Workspace</span>
      </button>
      {routes.map(route => <a key={route.path} href={route.path} aria-label={route.title} aria-current={route.path === location.route ? 'page' : undefined}
        onClick={event => go(route.path, event)} className="rail-button">
        <img alt="" src={route.icon} /><span className="rail-text">{route.title}</span>
      </a>)}
      <div className="rail-footer"><img src={mark} alt="" /><span className="rail-text">NodeVeyr</span></div>
    </nav>
    <main id="main" tabIndex={-1}>
      <div className="page" key={location.route}>
        <div className="page-head"><h1 tabIndex={-1} ref={heading}>{active.title}</h1></div>
        {location.route === '/preferences' ? <section className="card preference" aria-labelledby="motion">
          <div><h2 id="motion">Reduce motion</h2><p>Turn off interface transitions for this browser.</p></div>
          <label><input type="checkbox" checked={reduce} onChange={event => {
            const next = event.target.checked
            savePreference('nodeveyr.reduce-motion', next)
            document.documentElement.dataset.reduce = String(next)
            setReduce(next)
          }} /> Reduce motion</label>
        </section> : <>
          <section aria-labelledby="health-heading" className="card health-card">
            <div className="card-head"><div className="module-icon"><img alt="" src={runtimeIcon} /></div><h2 id="health-heading">Control plane</h2></div>
            <div className="health-body">
              <div role="status"><Status health={health} /><p>{presentation[health.kind][1]}</p></div>
              {(health.kind === 'online' || health.kind === 'stale') && <Observed when={health.observed} />}
            </div>
            <footer className="card-footer">
              <button ref={inspectorTrigger} className="secondary" aria-expanded={location.inspector}
                onClick={() => navigate({ ...location, inspector: true, tab: 'summary' })}>View readiness <span aria-hidden="true">↗</span></button>
            </footer>
          </section>
          {location.route === '/runtime' && <section className="card versions-card" aria-labelledby="versions-heading">
            <h2 id="versions-heading">Runtime versions</h2><Details health={health} />
          </section>}
        </>}
      </div>
    </main>
    {location.inspector && (narrow
      ? <Modal label="Readiness" className="drawer" onClose={closeInspector}>{inspector}</Modal>
      : <aside aria-labelledby="inspector-title" className="inspector">{inspector}</aside>)}
    {palette && <Modal label="Commands" className="palette" onClose={closePalette}>
      <div className="palette-header"><h2>Go to</h2><button className="icon-button" aria-label="Close commands" onClick={closePalette}>×</button></div>
      <input aria-label="Find a page" placeholder="Find a page" value={search} data-initial-focus onChange={event => setSearch(event.target.value)}
        onKeyDown={event => {
          if (event.key === 'Enter' && commands[0]) { event.preventDefault(); go(commands[0].path) }
          if (event.key === 'ArrowDown') document.querySelector<HTMLElement>('.command-list button')?.focus()
        }} />
      <div className="command-list">{commands.map(command => <button className="rail-button" key={command.path}
        onClick={() => go(command.path)}><img alt="" src={command.icon} />{command.title}<span aria-hidden="true">↵</span></button>)}</div>
      {!commands.length && <p className="empty">No matching pages.</p>}
    </Modal>}
  </div>
}

createRoot(document.getElementById('root')!).render(<StrictMode>{location.pathname==='/portal'?<main className="card"><CommunityWorkspace portal /></main>:location.pathname==='/status'?<main><PublicCommunity /></main>:new URLSearchParams(location.search).get("staff")==="1"?<main className="card"><ModerationWorkspace staffOnly /><CommunityWorkspace staff /></main>:<OwnerSetup><App /></OwnerSetup>}</StrictMode>)
