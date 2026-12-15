import { useEffect, useState } from 'react'

type Session = { id: string; source: number; name: string; joinedMs: number }
type Roster = { bridge: { state: string; observedAt?: string }; sessions?: Session[] | null }

const selectionKey = 'playerSession'
const getSelection = () => new URL(window.location.href).searchParams.get(selectionKey) ?? ''

export function RosterInspector() {
  const [roster, setRoster] = useState<Roster>()
  const [selected, setSelected] = useState(getSelection)
  const [filter, setFilter] = useState('')
  const [sort, setSort] = useState<'name' | 'source'>('name')
  const [tab, setTab] = useState<'session' | 'bridge'>('session')

  useEffect(() => {
    const lifetime = new AbortController()
    let timer: number | undefined
    async function read() {
      try {
        const response = await fetch('/api/runtime/players', {
          cache: 'no-store', signal: AbortSignal.any([lifetime.signal, AbortSignal.timeout(4000)]),
        })
        if (!response.ok) throw new Error('Roster unavailable')
        const snapshot = await response.json() as Roster
        if (!lifetime.signal.aborted) setRoster(snapshot)
      } catch {
        if (!lifetime.signal.aborted) setRoster({ bridge: { state: 'unavailable' } })
      } finally {
        if (!lifetime.signal.aborted) timer = window.setTimeout(() => void read(), 3000)
      }
    }
    const restore = () => { setSelected(getSelection()); setTab('session') }
    window.addEventListener('popstate', restore)
    void read()
    return () => {
      lifetime.abort()
      window.clearTimeout(timer)
      window.removeEventListener('popstate', restore)
    }
  }, [])

  function select(id: string) {
    const url = new URL(window.location.href)
    if (id) url.searchParams.set(selectionKey, id)
    else url.searchParams.delete(selectionKey)
    window.history.pushState(null, '', url)
    setSelected(id)
    setTab('session')
  }

  const ready = roster?.bridge.state === 'ready'
  const sessions = ready ? roster.sessions ?? [] : []
  const session = sessions.find(item => item.id === selected)
  const search = filter.trim().toLocaleLowerCase()
  const rows = sessions.filter(item => item.name.toLocaleLowerCase().includes(search) || String(item.source).includes(search))
    .sort((a, b) => sort === 'name' ? a.name.localeCompare(b.name) || a.source - b.source : a.source - b.source)

  return <section aria-labelledby="roster-heading">
    <h2 id="roster-heading">Player roster</h2>
    {!ready && <p role="status">{roster ? 'Live roster unavailable.' : 'Checking the Bridge…'}</p>}
    {ready && <>
      <label>Filter by name or source<input value={filter} onChange={event => setFilter(event.target.value)} /></label>
      <label>Sort players<select value={sort} onChange={event => setSort(event.target.value === 'source' ? 'source' : 'name')}>
        <option value="name">Name</option><option value="source">Server source</option>
      </select></label>
      {rows.length ? <ul>{rows.map(item => <li key={item.id}>
        <button type="button" className="secondary" aria-pressed={selected === item.id} onClick={() => select(item.id)}>
          {item.name || 'Unnamed player'} · {item.source}
        </button>
      </li>)}</ul> : <p>{sessions.length ? 'No players match the filter.' : 'No players are connected.'}</p>}
    </>}
    {selected && <section aria-label="Player inspector">
      {session ? <>
        <h3>{session.name || 'Unnamed player'}</h3>
        <button type="button" className="secondary" aria-pressed={tab === 'session'} onClick={() => setTab('session')}>Session</button>
        <button type="button" className="secondary" aria-pressed={tab === 'bridge'} onClick={() => setTab('bridge')}>Bridge health</button>
        {tab === 'session' ? <p>Server source {session.source}. Joined at {Math.floor(session.joinedMs / 1000).toLocaleString()} seconds of server uptime.</p>
          : <p>Bridge ready{roster?.bridge.observedAt ? ' · Last observed ' + new Date(roster.bridge.observedAt).toLocaleTimeString() : ''}.</p>}
      </> : <p role="status">{ready ? 'This player session is no longer active.' : 'This player session cannot be verified right now.'}</p>}
      <button type="button" className="secondary" onClick={() => select('')}>Clear player selection</button>
    </section>}
  </section>
}
