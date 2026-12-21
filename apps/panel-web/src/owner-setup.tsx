import { MotionPreference } from './interaction-preferences.tsx'
import { ConnectWorkspace } from './connect-workspace.tsx'
import { ClusterWorkspace } from './cluster-workspace.tsx'
import { AutomationWorkspace } from './automation-workspace.tsx'
import { IntelligenceWorkspace } from './intelligence-workspace.tsx'
import { StudioWorkspace } from './studio-workspace.tsx'
import { VaultWorkspace } from './vault-workspace.tsx'
import { TelemetryWorkspace } from './telemetry-workspace.tsx'
import { WorldWorkspace } from './world-workspace.tsx'
import { FrameworkWorkspace } from './framework-workspace.tsx'
import { CommunityWorkspace } from './community-workspace.tsx'
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import wordmark from '../../../branding/logos/svg/nodeveyr-horizontal-dark.svg'
import { UpdatesWorkspace } from './updates-workspace.tsx'
import { ModerationWorkspace } from './moderation-workspace.tsx'
import { RosterInspector } from './roster-inspector.tsx'
import { useRuntimeEvents, type RuntimeStream } from './runtime-events.ts'

type GamePhase = 'secret_staging' | 'allocation_readiness' | 'game_deferred'
type Phase = 'loading' | 'owner_claim' | 'mfa_enrollment' | 'resume_required' | 'resume_mfa' | GamePhase | 'unavailable'

function isGamePhase(phase: unknown): phase is GamePhase {
  return phase === 'secret_staging' || phase === 'allocation_readiness' || phase === 'game_deferred'
}

const claimErrors = new Map([
  [400, 'Check the setup code, username, time zone and password.'],
  [403, 'The setup code may have expired or been replaced. Issue a new code in the server terminal.'],
  [429, 'Another claim is being processed. Try again in a moment.'],
])

const resumeErrors = new Map([
  [400, 'Check the owner username and password.'],
  [403, 'Check the owner credentials and use a fresh authenticator code or an unused recovery code if required.'],
  [429, 'Wait a moment before trying again.'],
])

const gameProcessStates = {
  inactive: 'FXServer supervision is inactive',
  stopped: 'FXServer is stopped',
  running: 'FXServer process is running',
  stopping: 'FXServer is stopping',
  exited: 'FXServer exited',
  failed: 'FXServer exited with an error',
} as const

function GameProcessStatus({ stream }: { stream: RuntimeStream }) {
  const [revision, refresh] = useState(0)
  const [message, setMessage] = useState('Checking FXServer process status…')
  const [runtime, setRuntime] = useState<{ state: string; generation?: number; server?: { ready: boolean; players?: number }; restart?: { state: string; dueAt?: string } }>()
  const [activity, setActivity] = useState('')
  const [busy, setBusy] = useState(false)
  const [stepUp, setStepUp] = useState(false)
  const [follow, setFollow] = useState(true)
  const [consolePage, setConsolePage] = useState<{ gap: boolean; lines: { cursor: number; text: string }[] }>({ gap: false, lines: [] })
  const consoleRef = useRef<HTMLDivElement>(null)
  const tailPinned = useRef(true)
  useEffect(() => { if (follow && stream.connected && stream.frame) setConsolePage(stream.frame.console) }, [stream, follow])
  useEffect(() => {
    const output = consoleRef.current
    if (output && follow && tailPinned.current) output.scrollTop = output.scrollHeight
  }, [consolePage, follow])
  useEffect(() => {
    const request = new AbortController()
    let timer: number | undefined
    async function read() {
      try {
        const response = await fetch('/api/runtime/status', { signal: AbortSignal.any([request.signal, AbortSignal.timeout(4500)]), cache: 'no-store' })
        if (response.status === 403) {
          setRuntime(undefined); setConsolePage({ gap: false, lines: [] }); setActivity(''); setMessage('An authenticated owner session is required')
          return
        }
        if (!response.ok) throw new Error('Runtime status unavailable')
        const status = await response.json() as NonNullable<typeof runtime> & { build?: number }
        const { state, build } = status
        if (typeof state !== 'string' || !Object.hasOwn(gameProcessStates, state)) throw new Error('Invalid runtime status')
        if (request.signal.aborted) return
        setRuntime(status)
        const label = gameProcessStates[state as keyof typeof gameProcessStates]
        setMessage(Number.isSafeInteger(build) ? `${label} (build ${build})` : label)
        if (follow && !stream.connected && state !== 'inactive') {
          const output = await fetch('/api/runtime/console?after=0', { signal: AbortSignal.any([request.signal, AbortSignal.timeout(4500)]), cache: 'no-store' })
          if (output.ok) {
            const page = await output.json() as typeof consolePage
            if (!request.signal.aborted) setConsolePage({ ...page, lines: page.lines.slice(-300) })
          }
        }
      } catch {
        if (!request.signal.aborted) { setRuntime(undefined); setMessage('Unable to read FXServer process status') }
      } finally { if (!request.signal.aborted) timer = window.setTimeout(() => void read(), 3000) }
    }
    void read()
    return () => { request.abort(); window.clearTimeout(timer) }
  }, [revision, follow, stream.connected])

  async function apply(effect: string, fields: { command?: string; delaySeconds?: number } = {}) {
    if (runtime?.generation === undefined || busy) return
    setBusy(true)
    setActivity('')
    try {
      const response = await fetch('/api/runtime/effect', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, signal: AbortSignal.timeout(10000),
        body: JSON.stringify({ effect, generation: runtime.generation, operationId: crypto.randomUUID(), ...fields }),
      })
      const result = await response.json() as { code?: string; result?: string; operationId?: string }
      if (result.code === 'step_up_required') setStepUp(true)
      else if (!response.ok) setActivity('The operation could not be completed. Check the current process status before retrying.')
      else {
        const label = result.result === 'queued' ? 'Console command queued' : result.result === 'plan_recorded' ? 'Restart plan saved' : 'Process state updated'
        setActivity(result.operationId ? `${label} (${result.operationId})` : label)
      }
    } catch { setActivity('The operation could not be confirmed. Refresh the process status.') }
    finally { setBusy(false); refresh(value => value + 1) }
  }

  async function verify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const body = JSON.stringify(Object.fromEntries(new FormData(form)))
    form.reset()
    try {
      const response = await fetch('/api/setup/mfa/step-up', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body, signal: AbortSignal.timeout(4500),
      })
      if (!response.ok) throw new Error('Verification unavailable')
      setStepUp(false)
      setActivity('Authenticator verified. Retry the runtime operation.')
    } catch { setActivity('Authenticator verification failed. Use a fresh code and try again.') }
  }

  const available = runtime?.generation !== undefined
  const running = runtime?.state === 'running'
  const planned = runtime?.restart?.state === 'scheduled' || runtime?.restart?.state === 'waiting_for_empty'
  return <section aria-labelledby="fxserver-heading">
    <h2 id="fxserver-heading">FXServer process</h2>
    <p role="status">{message}</p>
    <button className="secondary" type="button" onClick={() => refresh(value => value + 1)}>Refresh process status</button>
    {runtime?.state === 'inactive' && <p>Install and configure the runtime from the local operator terminal, then restart NodeVeyr to load the configuration.</p>}
    {available && <>
      <p>{runtime?.server?.ready ? 'Vanilla resources are ready.' : 'Vanilla resources are waiting for readiness.'}</p>
      <div className="runtime-actions">
        <button type="button" disabled={busy || running} onClick={() => void apply('start')}>Start</button>
        <button className="secondary" type="button" disabled={busy || !running} onClick={() => { if (window.confirm('Stop FXServer now?')) void apply('stop') }}>Stop</button>
        <button className="secondary" type="button" disabled={busy || !running} onClick={() => { if (window.confirm('Restart FXServer now?')) void apply('restart') }}>Restart</button>
      </div>
      {stepUp && <form onSubmit={verify}>
        <label>Authenticator code<input name="code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" required /></label>
        <button type="submit">Verify runtime access</button>
      </form>}
      <form onSubmit={event => {
        event.preventDefault()
        const minutes = Number(new FormData(event.currentTarget).get('delay'))
        void apply(planned ? 'postpone' : 'schedule', { delaySeconds: minutes * 60 })
      }}>
        <label>Restart delay (minutes)<input name="delay" type="number" min="1" max="1440" defaultValue="5" required /></label>
        <button type="submit" disabled={busy || !running}>{planned ? 'Postpone restart' : 'Schedule restart'}</button>
        {planned && <button type="button" className="secondary" disabled={busy} onClick={() => void apply('cancel')}>Cancel restart</button>}
      </form>
      {planned && runtime?.restart?.dueAt && <p>Restart when the server is empty after {new Date(runtime.restart.dueAt).toLocaleTimeString()}.</p>}
      <h3>FXServer console</h3>
      <button type="button" className="secondary" onClick={() => setFollow(value => !value)}>{follow ? 'Pause console updates' : 'Resume console updates'}</button>
      <div className="runtime-console" ref={consoleRef} tabIndex={0} aria-label="FXServer console output" onScroll={event => {
        const output = event.currentTarget
        tailPinned.current = output.scrollHeight - output.scrollTop - output.clientHeight < 16
      }}>
        {consolePage.gap && <div>Earlier output has rotated.</div>}
        {consolePage.lines.length === 0 && <div>No console output yet.</div>}
        {consolePage.lines.map(line => <div key={line.cursor}>{line.text}</div>)}
      </div>
      <form onSubmit={event => {
        event.preventDefault()
        const command = String(new FormData(event.currentTarget).get('command') ?? '')
        event.currentTarget.reset()
        void apply('command', { command })
      }}>
        <label>Console command<input name="command" maxLength={140} required /></label>
        <button type="submit" disabled={busy || !running}>Send command</button>
      </form>
      {activity && <p role="status">{activity}</p>}
    </>}
  </section>
}
function RuntimeWorkspace() {
  const stream = useRuntimeEvents()
  const [inspect, setInspect] = useState<string>()
  if (stream.revoked) return <p role="alert">Runtime access was revoked. Return to this workspace after reauthorization.</p>
  return <><GameProcessStatus stream={stream} /><TelemetryWorkspace /><RosterInspector stream={stream} onInspect={setInspect} /><FrameworkWorkspace stream={stream} /><WorldWorkspace /><ModerationWorkspace initialSession={inspect} /></>
}
const ownerViews = [
  ['runtime', 'Runtime', RuntimeWorkspace], ['updates', 'Updates', UpdatesWorkspace],
  ['vault', 'Vault', VaultWorkspace], ['studio', 'Studio', StudioWorkspace],
  ['intelligence', 'Intelligence', IntelligenceWorkspace], ['automation', 'Automation', AutomationWorkspace],
  ['cluster', 'Cluster', ClusterWorkspace], ['connect', 'Connect', ConnectWorkspace], ['community', 'Community', CommunityWorkspace],
] as const
function ownerView() { const key = new URL(location.href).searchParams.get('workspace'); return ownerViews.find(item => item[0] === key)?.[0] ?? 'runtime' }
function OwnerWorkspaces() {
  const [view, setView] = useState(ownerView)
  const [collapsed, setCollapsed] = useState(() => { try { return localStorage.getItem('nodeveyr.owner-nav') === 'true' } catch { return false } })
  const [query, setQuery] = useState('')
  const palette = useRef<HTMLDialogElement>(null)
  const paletteTrigger = useRef<HTMLElement | null>(null)
  const heading = useRef<HTMLHeadingElement>(null)
  const scrolls = useRef(new Map<string, number>())
  const scroll = useRef<HTMLDivElement>(null)
  const current = ownerViews.find(item => item[0] === view) ?? ownerViews[0]
  const Workspace = current[2]
  useEffect(() => { const restore = () => { setView(ownerView()); requestAnimationFrame(() => heading.current?.focus({preventScroll:true})) }; window.addEventListener('popstate', restore); return () => window.removeEventListener('popstate', restore) }, [])
  useEffect(() => { if (scroll.current) scroll.current.scrollTop = scrolls.current.get(view) ?? 0 }, [view])
  function openCommands() {
    if (!palette.current || palette.current.open || document.querySelector('dialog[open]')) return
    paletteTrigger.current = document.activeElement as HTMLElement | null; setQuery(''); palette.current.showModal()
  }
  useEffect(() => {
    const key = (event: KeyboardEvent) => { if ((event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === 'k') { if (document.querySelector('dialog[open]')) return; event.preventDefault(); openCommands() } }
    window.addEventListener('keydown', key); return () => window.removeEventListener('keydown', key)
  }, [])
  function go(next: typeof view) {
    if (palette.current?.open) { if (next !== view) paletteTrigger.current = null; palette.current.close() }
    if (next === view) return
    const url = new URL(location.href); url.searchParams.set('workspace', next)
    for (const key of ['playerSession', 'resource', 'resourceVersion']) url.searchParams.delete(key)
    history.pushState(null, '', url); setView(next); requestAnimationFrame(() => heading.current?.focus({ preventScroll: true }))
  }
  return <section className="nv-owner-workspaces" aria-label="Owner administration" data-collapsed={collapsed}>
    <header className="nv-owner-context"><div><small>Local installation · Owner</small><h2 ref={heading} tabIndex={-1}>{current[1]}</h2></div><div className="nv-owner-nav"><MotionPreference /><button type="button" className="secondary" onClick={openCommands}>Go to · Ctrl / ⌘ K</button></div></header>
    <nav aria-label="Owner workspaces" className="nv-owner-nav"><button type="button" className="secondary" aria-expanded={!collapsed} aria-controls="nv-owner-links" onClick={() => { const next = !collapsed; setCollapsed(next); try { localStorage.setItem('nodeveyr.owner-nav', String(next)) } catch {} }}>{collapsed ? 'Show workspaces' : 'Hide workspaces'}</button>
      <div id="nv-owner-links" hidden={collapsed}>{ownerViews.map(item => <button key={item[0]} type="button" className="secondary" aria-current={view === item[0] ? 'page' : undefined} onClick={() => go(item[0])}>{item[1]}</button>)}</div>
    </nav>
    <dialog ref={palette} aria-label="Go to owner workspace" className="palette" onClose={() => { paletteTrigger.current?.focus({ preventScroll: true }) }}>
      <div className="palette-header"><h2>Go to workspace</h2><button type="button" className="secondary" onClick={() => palette.current?.close()}>Close</button></div>
      <label>Find workspace<input autoFocus value={query} onChange={event => setQuery(event.target.value)} onKeyDown={event => { if (event.key === 'Enter') { const next = ownerViews.find(item => item[1].toLowerCase().includes(query.toLowerCase())); if (next) { event.preventDefault(); go(next[0]) } } }} /></label>
      <div className="command-list">{ownerViews.filter(item => item[1].toLowerCase().includes(query.toLowerCase())).map(item => <button key={item[0]} type="button" className="secondary" onClick={() => go(item[0])}>{item[1]}</button>)}</div>
    </dialog>
    <div className="nv-owner-view" role="region" aria-label={`${current[1]} workspace`} tabIndex={0} ref={scroll} onScroll={event => scrolls.current.set(view, event.currentTarget.scrollTop)}><Workspace key={view} /></div>
  </section>
}
export function OwnerSetup({ children }: { children: ReactNode }) {
  const https = window.location.protocol === 'https:'
  const [phase, setPhase] = useState<Phase>('loading')
  const [revision, retry] = useState(0)
  const [submitting, setSubmitting] = useState(false)
  const [message, setMessage] = useState('')
  const [enrollmentKey, setEnrollmentKey] = useState('')
  const [licenseConfigured, setLicenseConfigured] = useState(false)
  const [usingRecoveryCode, setUsingRecoveryCode] = useState(false)
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([])
  const [stepUpRequired, setStepUpRequired] = useState(false)
  const [changingOwner, setChangingOwner] = useState(false)

  useEffect(() => {
    if (!https) return
    const lifetime = new AbortController()
    async function readPhase() {
      try {
        const response = await fetch('/api/setup', {
          cache: 'no-store', signal: AbortSignal.any([lifetime.signal, AbortSignal.timeout(3000)]),
        })
        if (!response.ok) throw new Error('Setup unavailable')
        const { phase, canResume, licenseConfigured } = await response.json()
        if (!lifetime.signal.aborted) {
          if (phase === 'owner_claim') setPhase(phase)
          else if (phase === 'mfa_enrollment') setPhase(canResume === true ? phase : 'resume_required')
          else if (isGamePhase(phase)) {
            setLicenseConfigured(licenseConfigured === true)
            setPhase(canResume === true ? phase : 'resume_mfa')
          }
          else setPhase('unavailable')
        }
      } catch {
        if (!lifetime.signal.aborted) setPhase('unavailable')
      }
    }
    void readPhase()
    return () => lifetime.abort()
  }, [https, revision])

  // Recheck the existing Guard-backed session even in workspaces with no active socket.
  // Fail closed on explicit revocation; temporary transport loss remains a local status error.
  useEffect(() => {
    if (!https || !isGamePhase(phase) || submitting || changingOwner) return
    const life = new AbortController()
    let timer: number | undefined, checking = false
    const check = async () => {
      if (checking || life.signal.aborted) return
      checking = true
      try {
        const response = await fetch('/api/setup', { cache: 'no-store', signal: AbortSignal.any([life.signal, AbortSignal.timeout(3000)]) })
        const result = response.ok ? await response.json() : undefined
        if (!life.signal.aborted && (response.status === 401 || response.status === 403 || (response.ok && result?.canResume !== true))) {
          setRecoveryCodes([]); setEnrollmentKey(''); setStepUpRequired(false); setMessage('Owner session expired or was revoked. Sign in again.'); setPhase('loading'); retry(value => value + 1)
        }
      } catch { /* Do not infer revocation from network failure. Domain actions still require Guard. */ }
      finally { checking = false; if (!life.signal.aborted) timer = window.setTimeout(check, 5000) }
    }
    const visible = () => { if (!document.hidden && !checking) { window.clearTimeout(timer); void check() } }
    document.addEventListener('visibilitychange', visible); timer = window.setTimeout(check, 5000)
    return () => { life.abort(); window.clearTimeout(timer); document.removeEventListener('visibilitychange', visible) }
  }, [https, phase, submitting, changingOwner])

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const input = new FormData(form)
    const resuming = phase === 'resume_required' || phase === 'resume_mfa'
    setSubmitting(true)
    setMessage('')
    try {
      const response = await fetch(resuming ? '/api/setup/resume' : '/api/setup/claim', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(Object.fromEntries(input)),
        signal: AbortSignal.timeout(4500),
      })
      if (response.status === 201) {
        form.reset()
        setUsingRecoveryCode(false)
        setPhase('loading')
        retry(value => value + 1)
      } else {
        const errors = resuming ? resumeErrors : claimErrors
        setMessage(errors.get(response.status) ?? 'Setup is temporarily unavailable.')
      }
    } catch {
      setMessage('Setup could not confirm the result. Reload to check the installation before trying again.')
    } finally {
      setSubmitting(false)
    }
  }

  async function generateRecoveryCodes(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const body = JSON.stringify(Object.fromEntries(new FormData(form)))
    form.reset()
    setSubmitting(true)
    setMessage('')
    try {
      const response = await fetch('/api/setup/recovery-codes', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body,
        signal: AbortSignal.timeout(4500),
      })
      if (response.status === 201) {
        const { codes } = await response.json()
        if (!Array.isArray(codes) || codes.length === 0 || !codes.every(code =>
          typeof code === 'string' && /^[a-f0-9]{32}$/.test(code))) throw new Error('Invalid recovery response')
        setRecoveryCodes(codes)
      } else if (response.status === 403) {
        setPhase('loading')
        retry(value => value + 1)
      } else if (response.status === 400 || response.status === 429) {
        setMessage('Wait for a fresh code in your authenticator, then try again.')
      } else {
        setMessage('Recovery codes are temporarily unavailable.')
      }
    } catch {
      setMessage('Recovery codes could not be confirmed. Generate a fresh set if none appeared.')
    } finally {
      setSubmitting(false)
    }
  }

  async function submitGameSetup(action: 'license' | 'defer', form?: HTMLFormElement) {
    const body = form ? JSON.stringify(Object.fromEntries(new FormData(form))) : '{}'
    form?.reset()
    setSubmitting(true)
    setMessage('')
    try {
      const response = await fetch('/api/setup/' + action, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
        signal: AbortSignal.timeout(4500),
      })
      if (response.ok) {
        const { phase, licenseConfigured } = await response.json()
        if (!isGamePhase(phase)) throw new Error('Invalid setup response')
        setPhase(phase)
        setLicenseConfigured(licenseConfigured === true)
      } else if (response.status === 403 || response.status === 409) {
        const { code } = await response.json()
        if (code === 'step_up_required') setStepUpRequired(true)
        else {
          setPhase('loading')
          retry(value => value + 1)
        }
      } else if (response.status === 503) {
        setMessage('Configure the server’s app credential key before saving a license.')
      } else {
        setMessage('The setup change could not be saved. Check the input and try again.')
      }
    } catch {
      setMessage('The change could not be confirmed. Reload to check your setup progress.')
    } finally {
      setSubmitting(false)
    }
  }

  async function verifySensitiveSetup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const body = JSON.stringify(Object.fromEntries(new FormData(form)))
    form.reset()
    setSubmitting(true)
    setMessage('')
    try {
      const response = await fetch('/api/setup/mfa/step-up', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body,
        signal: AbortSignal.timeout(4500),
      })
      if (response.status === 201) {
        setStepUpRequired(false)
        setMessage('Authenticator verified. Enter the FXServer license key to save it.')
      } else if (response.status === 403) {
        setStepUpRequired(false)
        setPhase('loading')
        retry(value => value + 1)
      } else if (response.status === 400 || response.status === 429) {
        setMessage('Wait for a fresh code in your authenticator, then try again.')
      } else {
        setMessage('Authenticator verification is temporarily unavailable.')
      }
    } catch {
      setMessage('Verification could not be confirmed. Reload to check your setup session.')
    } finally {
      setSubmitting(false)
    }
  }

  async function enroll(code?: string) {
    setSubmitting(true)
    setMessage('')
    try {
      const response = await fetch('/api/setup/mfa/' + (code ? 'confirm' : 'begin'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: code ? JSON.stringify({ code }) : '{}',
        signal: AbortSignal.timeout(4500),
      })
      if (response.status === 403) {
        setEnrollmentKey('')
        setPhase('resume_required')
      } else if (response.status === 503) {
        setMessage('Configure the server’s app credential key before enrolling an authenticator.')
      } else if (response.status === 429) {
        setMessage('Wait a moment before trying again.')
      } else if (response.ok && code) {
        setEnrollmentKey('')
        setPhase('loading')
        retry(value => value + 1)
      } else if (response.ok) {
        const { secret } = await response.json()
        if (typeof secret !== 'string' || !/^[A-Z2-7]{32}$/.test(secret)) throw new Error('Invalid enrollment response')
        setEnrollmentKey(secret)
      } else {
        setMessage(code ? 'Check the current code in your authenticator.' : 'Enrollment is temporarily unavailable.')
      }
    } catch {
      setMessage('The enrollment request could not be confirmed. Reload to check your setup progress.')
    } finally {
      setSubmitting(false)
    }
  }

  async function changeOwner(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const body = JSON.stringify(Object.fromEntries(new FormData(form)))
    form.reset()
    setSubmitting(true)
    setMessage('')
    try {
      const response = await fetch('/api/setup/owner-credentials', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
        signal: AbortSignal.timeout(4500),
      })
      if (response.ok || response.status === 403) {
        setChangingOwner(false)
        setRecoveryCodes([])
        setPhase('loading')
        retry(value => value + 1)
      } else {
        const { code } = await response.json()
        if (code === 'password_reused') setMessage('Choose a different password.')
        else if (code === 'invalid_code' || response.status === 429) setMessage('Try again with a fresh authenticator code.')
        else setMessage('Check the new username and password, then try again.')
      }
    } catch {
      setMessage('The change could not be confirmed. Reload to check your setup session.')
    } finally {
      setSubmitting(false)
    }
  }

  async function signOut() {
    setSubmitting(true)
    setMessage('')
    try {
      const response = await fetch('/api/setup/logout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
        signal: AbortSignal.timeout(4500),
      })
      if (!response.ok) throw new Error('Sign-out failed')
      setEnrollmentKey('')
      setRecoveryCodes([])
      setStepUpRequired(false)
      setLicenseConfigured(false)
      setPhase(phase === 'mfa_enrollment' ? 'resume_required' : 'resume_mfa')
    } catch {
      setMessage('Sign-out could not be confirmed. Reload to check your session.')
    } finally {
      setSubmitting(false)
    }
  }

  if (!https) return children

  return <main className={isGamePhase(phase) && !changingOwner ? "setup setup--owner" : "setup"}>
    <img className="setup-brand" src={wordmark} alt="NodeVeyr" />
    <section className="card setup-card" aria-labelledby="setup-title">
      {changingOwner && isGamePhase(phase) ? <>
        <h1 id="setup-title">Change owner credentials</h1>
        <p>This signs the owner out, revokes recovery codes and requires a new authenticator.</p>
        <form onSubmit={changeOwner}>
          <fieldset disabled={submitting}>
            <label>New username
              <input name="username" autoComplete="username" minLength={3} maxLength={32} required />
            </label>
            <label>New password
              <input name="password" type="password" autoComplete="new-password" minLength={15} maxLength={256} required />
            </label>
            <label>Fresh authenticator code
              <input name="code" inputMode="numeric" pattern="[0-9]{6}" autoComplete="one-time-code" required />
            </label>
            <button type="submit" className="secondary">Replace owner credentials</button>
            <button type="button" className="secondary" onClick={() => { setChangingOwner(false); setMessage('') }}>Cancel</button>
          </fieldset>
          {message && <p role="alert">{message}</p>}
        </form>
      </> : phase === 'owner_claim' ? <>
        <h1 id="setup-title">Create the owner account</h1>
        <p>Run <code>nodeveyr setup-claim</code> as the server’s workload user to get a setup code. It expires in 15 minutes.</p>
        <form onSubmit={submit}>
          <fieldset disabled={submitting}>
            <label>Setup code
              <input name="token" type="password" autoComplete="off" pattern="[0-9a-f]{64}" required />
            </label>
            <label>Username
              <input name="username" autoComplete="username" minLength={3} maxLength={32} required />
            </label>
            <label>Time zone
              <input name="timezone" defaultValue={Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'} maxLength={64} required />
            </label>
            <div className="setup-field">
              <label htmlFor="setup-password">Password</label>
              <input id="setup-password" name="password" type="password" autoComplete="new-password" minLength={15} maxLength={256}
                aria-describedby="setup-password-length" required />
              <small id="setup-password-length">Use at least 15 characters.</small>
            </div>
            <button type="submit" className="secondary">{submitting ? 'Creating account…' : 'Create owner account'}</button>
          </fieldset>
          {message && <p role="alert">{message}</p>}
        </form>
      </> : phase === 'mfa_enrollment' ? <>
        <h1 id="setup-title">Owner account created</h1>
        <p>Set up an authenticator app to protect the owner account.</p>
        {enrollmentKey ? <form onSubmit={event => {
          event.preventDefault()
          const form = event.currentTarget
          const code = String(new FormData(form).get('code') ?? '')
          form.reset()
          void enroll(code)
        }}>
          <fieldset disabled={submitting}>
            <label>Authenticator setup key
              <input type="text" readOnly value={enrollmentKey} autoComplete="off" spellCheck={false} />
            </label>
            <label>Authenticator code
              <input name="code" type="text" inputMode="numeric" pattern="[0-9]{6}" autoComplete="one-time-code" required />
            </label>
            <button type="submit" className="secondary">Confirm authenticator</button>
          </fieldset>
        </form> : <button type="button" className="secondary" disabled={submitting} onClick={() => void enroll()}>Set up authenticator</button>}
        {message && <p role="alert">{message}</p>}
      </> : phase === 'secret_staging' ? <>
        <h1 id="setup-title">Authenticator enrolled</h1>
        {stepUpRequired ? <form onSubmit={verifySensitiveSetup}>
          <fieldset disabled={submitting}>
            <p>Verify your authenticator before saving the FXServer license key.</p>
            <label>Authenticator verification code
              <input name="code" type="text" inputMode="numeric" pattern="[0-9]{6}" autoComplete="one-time-code" required />
            </label>
            <button type="submit" className="secondary">Verify authenticator</button>
            <button type="button" className="secondary" onClick={() => { setStepUpRequired(false); setMessage('') }}>Cancel verification</button>
          </fieldset>
          {message && <p role="alert">{message}</p>}
        </form> : <form onSubmit={event => {
          event.preventDefault()
          void submitGameSetup('license', event.currentTarget)
        }}>
          <fieldset disabled={submitting}>
            <label>FXServer license key
              <input name="license" type="password" autoComplete="off" maxLength={256} pattern="[A-Za-z0-9_\x2D]+" required />
            </label>
            <button type="submit" className="secondary">Save license</button>
            <button type="button" className="secondary" onClick={() => void submitGameSetup('defer')}>Set up the game later</button>
          </fieldset>
          {message && <p role="alert">{message}</p>}
        </form>}
      </> : phase === 'allocation_readiness' || phase === 'game_deferred' ? <>
        <h1 id="setup-title">{phase === 'game_deferred' ? 'Game setup deferred' : 'Game allocations pending'}</h1>
        <p>{licenseConfigured ? 'FXServer license saved.' : 'FXServer license pending.'}</p>
        {phase === 'allocation_readiness' &&
          <button type="button" className="secondary" disabled={submitting} onClick={() => void submitGameSetup('defer')}>Set up the game later</button>}
        {message && <p role="alert">{message}</p>}
      </> : phase === 'resume_required' || phase === 'resume_mfa' ? <>
        <h1 id="setup-title">Owner setup requires authorization</h1>
        <p>Sign in as the owner to continue setup.</p>
        <form onSubmit={submit}>
          <fieldset disabled={submitting}>
            <label>Username
              <input name="username" autoComplete="username" minLength={3} maxLength={32} required />
            </label>
            <label>Password
              <input name="password" type="password" autoComplete="current-password" minLength={15} maxLength={256} required />
            </label>
            {phase === 'resume_mfa' && <>
              {usingRecoveryCode ? <label>Recovery code
                <input name="recoveryCode" type="password" pattern="[0-9a-f]{32}" autoComplete="off" required />
              </label> : <label>Authenticator code
                <input name="code" type="text" inputMode="numeric" pattern="[0-9]{6}" autoComplete="one-time-code" required />
              </label>}
              <button type="button" className="secondary" onClick={() => {
                setUsingRecoveryCode(value => !value)
                setMessage('')
              }}>{usingRecoveryCode ? 'Use an authenticator code' : 'Use a recovery code'}</button>
            </>}
            <button type="submit" className="secondary">{submitting ? 'Verifying…' : 'Resume owner setup'}</button>
          </fieldset>
          {message && <p role="alert">{message}</p>}
        </form>
      </> : phase === 'unavailable' ? <>
        <h1 id="setup-title">Setup unavailable</h1>
        <button type="button" className="secondary" onClick={() => { setPhase('loading'); retry(value => value + 1) }}>Try again</button>
      </> : <h1 id="setup-title" role="status">Loading setup…</h1>}
      {isGamePhase(phase) && !changingOwner && <OwnerWorkspaces />}
      {isGamePhase(phase) && !changingOwner && <details>
        <summary>Recovery codes</summary>
        {recoveryCodes.length ? <>
          <p>Save these codes somewhere secure. Each code works once and this is the only time they are shown.</p>
          <ul>{recoveryCodes.map(code => <li key={code}><code style={{ overflowWrap: 'anywhere' }}>{code}</code></li>)}</ul>
          <button type="button" className="secondary" onClick={() => setRecoveryCodes([])}>Hide recovery codes</button>
        </> : <form onSubmit={generateRecoveryCodes}>
          <fieldset disabled={submitting}>
            <p>Generating a new set replaces every unused recovery code.</p>
            <label>Fresh authenticator code
              <input name="code" type="text" inputMode="numeric" pattern="[0-9]{6}" autoComplete="one-time-code" required />
            </label>
            <button type="submit" className="secondary">Generate recovery codes</button>
          </fieldset>
        </form>}
      </details>}
      {isGamePhase(phase) && !changingOwner &&
        <button type="button" className="secondary" disabled={submitting} onClick={() => {
          setChangingOwner(true)
          setMessage('')
        }}>Change owner credentials</button>}
      {!changingOwner && (phase === 'mfa_enrollment' || isGamePhase(phase)) &&
        <button type="button" className="secondary" disabled={submitting} onClick={() => void signOut()}>Sign out</button>}
    </section>
  </main>
}
