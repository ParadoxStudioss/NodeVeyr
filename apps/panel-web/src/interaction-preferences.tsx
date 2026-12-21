import { useEffect, useState } from 'react'
const key = 'nodeveyr.reduce-motion'
export function MotionPreference() {
  const [reduce, setReduce] = useState(() => { try { return localStorage.getItem(key) === 'true' } catch { return false } })
  useEffect(() => { document.documentElement.dataset.reduce = String(reduce); try { localStorage.setItem(key, String(reduce)) } catch {} }, [reduce])
  return <label className="nv-motion-control"><input type="checkbox" checked={reduce} onChange={event => setReduce(event.target.checked)} /> Reduce interface motion</label>
}
