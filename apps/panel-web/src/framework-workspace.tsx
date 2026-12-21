import { useEffect, useState } from 'react'
import type { FrameworkSnapshot, Operations, RuntimeStream } from './runtime-events.ts'

const states: Record<string,string> = {
 standalone: 'Standalone mode — no framework authority selected',
 detected: 'Detected — real framework qualification remains pending',
 ambiguous: 'Multiple frameworks detected — select a single authority',
 not_ready: 'Selected framework is not running or not ready',
 invalid_selection: 'Invalid framework selection — framework features disabled',
}
export function FrameworkWorkspace({stream}: {stream:RuntimeStream}) {
 const [fallback,setFallback]=useState<FrameworkSnapshot>()
 useEffect(()=>{
  if(stream.connected) {setFallback(undefined);return}
  const lifetime=new AbortController();let timer:number|undefined
  const refresh=async()=>{
   try {
    const response=await fetch('/api/runtime/operations',{cache:'no-store',signal:AbortSignal.any([lifetime.signal,AbortSignal.timeout(2400)])})
    if(!response.ok) throw new Error('Framework observation unavailable')
    const data=await response.json() as Operations
    if(!lifetime.signal.aborted) setFallback(data.bridge.state==='ready'?data.framework:undefined)
   }catch{if(!lifetime.signal.aborted)setFallback(undefined)}
   finally{if(!lifetime.signal.aborted)timer=window.setTimeout(refresh,3000)}
  };void refresh();return()=>{lifetime.abort();window.clearTimeout(timer)}
 },[stream.connected])
 const frame=stream.connected && stream.frame?.operations.bridge.state==='ready'?stream.frame.operations.framework:stream.connected?undefined:fallback
 const valid=frame?.schema===1 && Array.isArray(frame.candidates)?frame:undefined
 return <section className="card" aria-labelledby="framework-heading">
  <h2 id="framework-heading">Framework discovery</h2>
  <p role="status">{valid?states[valid.state]??'Unsupported discovery state':'No fresh compatible framework observation.'}</p>
  {valid && <><dl className="facts"><div><dt>Selection</dt><dd>{valid.selection}</dd></div><div><dt>Selected authority</dt><dd>{valid.selected??'None'}</dd></div><div><dt>Observed</dt><dd><time dateTime={valid.observedAt}>{new Date(valid.observedAt).toLocaleString()}</time></dd></div></dl>
  {valid.candidates.length>0 && <table><caption>Recognized runtime resources</caption><thead><tr><th scope="col">Framework</th><th scope="col">Resource</th><th scope="col">State</th><th scope="col">Reported version</th></tr></thead><tbody>{valid.candidates.map(item=><tr key={item.id}><th scope="row">{item.id}</th><td>{item.resource}</td><td>{item.state}</td><td>{item.version??'Unknown'}</td></tr>)}</tbody></table>}
  <p>Discovery is not certification. Optional scoped observations are available in World & framework operations when enabled and pinned. Actual API results are checked per session; detection does not grant writes.</p></>}
 </section>
}
