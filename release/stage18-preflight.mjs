// Read-only, offline readiness report. A successful preflight is NOT a passed gate.
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { snapshot } from './candidate-audit.mjs'
export function assess(pins, facts) {
  const checks = [
    ['Node', facts.node===pins.node && facts.abi===pins.nodeModuleABI, `${facts.node} / ABI ${facts.abi}`, `${pins.node} / ABI ${pins.nodeModuleABI}`],
    ['npm', facts.npm===pins.npm, facts.npm, pins.npm],
    ['Go', facts.go==='go'+pins.go, facts.go, 'go'+pins.go],
    ['Manifest and SQLite pins', facts.pinsOK===true, facts.pinsOK?'match':'failed', 'match'],
    ['Docker daemon', facts.dockerOK===true, facts.dockerOK?'available':'unavailable', 'available'],
    ['Docker Buildx', facts.buildxOK===true, facts.buildxOK?'available':'unavailable', 'available'],
    ['Lua', /^Lua 5\.4(?:\.|\s|$)/.test(facts.lua??''), facts.lua, 'Lua 5.4'],
  ].map(([name,ok,observed,required])=>({name,status:ok?'PASS':'BLOCKED',observed:observed??'unavailable',required}))
  return {checks,localPrerequisitesReady:checks.every(x=>x.status==='PASS'),releaseReady:false,fullGatesPassed:0,remainingExternal:['Independent builders and trusted runtime artifact','Disposable Docker and Panel/Wings environments','Signed prior/current runtime and recovery fixtures','Independent evidence review']}
}
function run(cmd,args,cwd,env={}) {
  const result=spawnSync(cmd,args,{cwd,env:{...process.env,...env},encoding:'utf8',timeout:15000,maxBuffer:1024*1024})
  return {ok:result.status===0,output:(result.stdout??'').trim()}
}
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href){
  const root=fileURLToPath(new URL('../',import.meta.url)); const pins=JSON.parse(readFileSync(new URL('./toolchain.json',import.meta.url),'utf8'))
  const npm=run('npm',['--version'],root),go=run('go',['env','GOVERSION'],root,{GOTOOLCHAIN:'local',GOPROXY:'off'}),lua=run('lua5.4',['-v'],root)
  const report=assess(pins,{node:process.versions.node,abi:process.versions.modules,npm:npm.ok?npm.output:null,go:go.ok?go.output:null,lua:lua.ok?lua.output:null,pinsOK:run('npm',['run','check:pins'],root).ok,dockerOK:run('docker',['info','--format','{{.ServerVersion}}'],root).ok,buildxOK:run('docker',['buildx','version'],root).ok})
  report.sourceSha256=(await snapshot(root)).sha256
  console.log(JSON.stringify(report,null,2));if(!report.localPrerequisitesReady)process.exitCode=2
}
