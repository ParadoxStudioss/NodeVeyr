import { createRoot, type Root } from 'react-dom/client'
import { type ReactNode } from 'react'

type Entry={text:string;active:boolean;select:()=>void}
const roots=new WeakMap<HTMLElement,Root>()
function mount(node:HTMLElement, child:ReactNode){let root=roots.get(node);if(!root){root=createRoot(node);roots.set(node,root)}root.render(child)}
function Records({entries}:{entries:Entry[]}){return <>{entries.map((entry,i)=><button type="button" className="row" aria-pressed={entry.active} onClick={entry.select} key={i}>{entry.text}</button>)}</>}
function Value({value,depth=0}:{value:unknown;depth?:number}):ReactNode{
 if(value===null||value===undefined)return <span className="muted">Unavailable</span>
 if(typeof value==='string'||typeof value==='number'||typeof value==='boolean')return <span>{String(value)}</span>
 if(depth>=4)return <span className="muted">Additional detail omitted</span>
 if(Array.isArray(value))return value.length?<div className="record-stack">{value.slice(0,100).map((v,i)=><div className="record-card" key={i}><Value value={v} depth={depth+1}/></div>)}</div>:<span className="muted">No recorded entries</span>
 if(typeof value==='object')return <dl className="record-grid">{Object.entries(value).slice(0,40).map(([key,v])=><div key={key}><dt>{key.replaceAll('_',' ').replace(/([a-z])([A-Z])/g,'$1 $2')}</dt><dd><Value value={v} depth={depth+1}/></dd></div>)}</dl>
 return <span className="muted">Unavailable</span>
}
const renderer={list:(node:HTMLElement,entries:Entry[])=>mount(node,<Records entries={entries}/>),detail:(node:HTMLElement,value:unknown)=>mount(node,<Value value={value}/>),clear:(node:HTMLElement)=>{const root=roots.get(node);if(root){root.unmount();roots.delete(node)}node.replaceChildren()}}
Object.defineProperty(window,'NVRender',{value:renderer,writable:false,configurable:false})
// Import after the renderer exists. The controller performs all input, authorization and request lifecycle handling.
void import('./ui/app.js')
