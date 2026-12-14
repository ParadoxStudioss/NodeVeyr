import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import wordmark from '../../../branding/logos/svg/nodeveyr-horizontal-dark.svg'

type Phase = 'loading' | 'owner_claim' | 'mfa_enrollment' | 'unavailable'

const claimErrors = new Map([
  [400, 'Check the setup code, username, time zone and password.'],
  [403, 'The setup code may have expired or been replaced. Issue a new code in the server terminal.'],
  [429, 'Another claim is being processed. Try again in a moment.'],
])

export function OwnerSetup({ children }: { children: ReactNode }) {
  const https = window.location.protocol === 'https:'
  const [phase, setPhase] = useState<Phase>('loading')
  const [revision, retry] = useState(0)
  const [submitting, setSubmitting] = useState(false)
  const [message, setMessage] = useState('')

  useEffect(() => {
    if (!https) return
    const lifetime = new AbortController()
    async function readPhase() {
      try {
        const response = await fetch('/api/setup', {
          cache: 'no-store', signal: AbortSignal.any([lifetime.signal, AbortSignal.timeout(3000)]),
        })
        if (!response.ok) throw new Error('Setup unavailable')
        const { phase } = await response.json()
        if (!lifetime.signal.aborted) {
          setPhase(phase === 'owner_claim' || phase === 'mfa_enrollment' ? phase : 'unavailable')
        }
      } catch {
        if (!lifetime.signal.aborted) setPhase('unavailable')
      }
    }
    void readPhase()
    return () => lifetime.abort()
  }, [https, revision])

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const input = new FormData(form)
    setSubmitting(true)
    setMessage('')
    try {
      const response = await fetch('/api/setup/claim', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(Object.fromEntries(input)),
        signal: AbortSignal.timeout(4500),
      })
      if (response.status === 201 && (await response.json()).phase === 'mfa_enrollment') {
        form.reset()
        setPhase('mfa_enrollment')
      } else {
        setMessage(claimErrors.get(response.status) ?? 'Setup is temporarily unavailable.')
      }
    } catch {
      setMessage('Setup could not confirm the result. Reload to check the installation before trying again.')
    } finally {
      setSubmitting(false)
    }
  }

  if (!https) return children

  return <main className="setup">
    <img className="setup-brand" src={wordmark} alt="NodeVeyr" />
    <section className="card setup-card" aria-labelledby="setup-title">
      {phase === 'owner_claim' ? <>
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
        <p>Multi-factor authentication enrollment is the next setup step.</p>
      </> : phase === 'unavailable' ? <>
        <h1 id="setup-title">Setup unavailable</h1>
        <button type="button" className="secondary" onClick={() => { setPhase('loading'); retry(value => value + 1) }}>Try again</button>
      </> : <h1 id="setup-title" role="status">Loading setup…</h1>}
    </section>
  </main>
}
