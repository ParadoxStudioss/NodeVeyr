// Automated synthetic player/resource interaction against the freshly built UI.
// This does not start FiveM or require a human player.
import assert from 'node:assert/strict'
import { createServer } from 'node:https'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { execFileSync } from 'node:child_process'
import { once } from 'node:events'
import { chromium, expect } from '@playwright/test'

const temp = mkdtempSync(join(tmpdir(), 'nv04-browser-'))
const key = join(temp, 'key.pem'), cert = join(temp, 'cert.pem')
execFileSync('openssl', ['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-keyout',key,'-out',cert], {stdio:'ignore'})
const dist = resolve('apps/panel-web/dist')
const bridge = {state:'ready',boot:'fixture-boot',generation:1,sequence:1,observedAt:new Date().toISOString()}
const players = [{id:'fixture-boot.1.1',source:7,name:'Alpha',joinedMs:1000,personId:'synthetic-alpha'},{id:'fixture-boot.1.2',source:8,name:'Beta',joinedMs:2000,personId:'synthetic-beta'}]
let roster, operations, requestBodies, connection
function reset() {
  roster = {bridge:{...bridge},sessions:structuredClone(players)}
  operations = {bridge:{...bridge}, resources:[{name:'fixture',serial:1,state:'started',protected:false},{name:'mapmanager',serial:2,state:'started',protected:true}], operations:[], history:[]}
  requestBodies=[]; connection=undefined
}
reset()
const frame = () => ({roster,operations,console:{cursor:0,lines:[],gap:false}})
function publish() { connection?.send(JSON.stringify(frame())) }
const json = (res,status,value) => res.writeHead(status,{'content-type':'application/json','cache-control':'no-store'}).end(JSON.stringify(value))
const server = createServer({key:readFileSync(key),cert:readFileSync(cert)},async (req,res) => {
  const path = new URL(req.url,'https://localhost').pathname
  if(path==='/api/setup') return json(res,200,{phase:'game_deferred',canResume:true,licenseConfigured:true})
  if(path==='/api/runtime/status') return json(res,200,{state:'running',generation:1,server:{ready:true,players:2}})
  if(path==='/api/runtime/players') return json(res,200,roster)
  if(path==='/api/runtime/operations') return json(res,200,operations)
  if(path==='/api/runtime/console') return json(res,200,frame().console)
  if(path==='/api/moderation/command') {const chunks=[];for await(const part of req)chunks.push(part);const body=JSON.parse(Buffer.concat(chunks).toString());if(body.op==='list')return json(res,200,{players:[]});if(body.op==='profile_for_session'||body.op==='profile'){requestBodies.push(body);return json(res,200,{id:'fixture-beta',name:'Beta',playtimeMs:0,aliases:[],sessions:[],notes:[],policies:[],watches:[],effects:[],activeSessions:[{id:players[1].id}]})}return json(res,403,{code:'forbidden'})}
  if(path==='/api/runtime/action' && req.method==='POST') {
    const chunks=[]; for await(const part of req) chunks.push(part)
    requestBodies.push(JSON.parse(Buffer.concat(chunks).toString())); return json(res,403,{code:'runtime_access_denied'})
  }
  if(path.startsWith('/api/')) return json(res,404,{})
  const file=path==='/'?'index.html':path.slice(1)
  if(!/^(?:index\.html|assets\/[\w.-]+)$/.test(file)) return res.writeHead(404).end()
  try { const body=await readFile(resolve(dist,file)); const type={html:'text/html',css:'text/css',js:'text/javascript',svg:'image/svg+xml',ico:'image/x-icon'}[file.split('.').at(-1)] ?? 'application/octet-stream';res.writeHead(200,{'content-type':type}).end(body) }
  catch {res.writeHead(404).end()}
})
server.listen(0,'127.0.0.1'); await once(server,'listening')
const url=`https://127.0.0.1:${server.address().port}`
let browser
try {
  browser=await chromium.launch({executablePath:process.env.NODEVEYR_BROWSER_EXECUTABLE})
  for(const [width,motion] of [[360,'reduce'],[768,'no-preference'],[1440,'no-preference']]) {
    reset()
    const context=await browser.newContext({viewport:{width,height:900},reducedMotion:motion,ignoreHTTPSErrors:true})
    try {
      const page=await context.newPage(); const errors=[];page.on('pageerror',e=>errors.push(e.message))
      await page.routeWebSocket('**/api/runtime/events',ws=>{connection=ws;publish()})
      await page.goto(url)
      const alpha=page.getByRole('button',{name:'Alpha · 7',exact:true}); const beta=page.getByRole('button',{name:'Beta · 8',exact:true})
      await expect(alpha).toBeVisible(); await alpha.click(); if(width<=850) await page.keyboard.press('Escape'); await beta.click()
      const inspector=page.getByRole('region',{name:'Player inspector'})
      await expect(inspector.getByRole('heading',{name:'Beta'})).toBeVisible()
      await expect(inspector).toBeFocused()
      await inspector.getByRole('button',{name:'Expand workspace'}).click(); await expect(inspector.getByRole('button',{name:'Collapse workspace'})).toBeVisible()
      await inspector.getByRole('button',{name:'Open moderation controls'}).click()
      await expect(page.getByRole('region',{name:'Persistent player profile'})).toBeVisible(); assert.ok(requestBodies.some(x=>x.session===players[1].id))
      await page.getByRole('region',{name:'Persistent player profile'}).getByRole('button',{name:'Close profile'}).click();await beta.focus();await expect(beta).toBeFocused()
      const resource=page.getByRole('button',{name:'fixture started',exact:true}); await resource.click()
      const ri=page.getByRole('region',{name:'Resource inspector'}); await expect(ri.getByRole('button',{name:'stop',exact:true})).toBeEnabled()
      operations={...operations,resources:operations.resources.map(r=>r.name==='fixture'?{...r,serial:3}:r)};publish()
      await expect(ri.getByText('Resource identity or state changed.',{exact:false})).toBeVisible();await expect(ri.getByRole('button',{name:'stop',exact:true})).toBeDisabled()
      if(width<=850) await ri.getByRole('button',{name:'Close resource inspector'}).click(); await resource.click(); await expect(ri.getByRole('button',{name:'stop',exact:true})).toBeEnabled()
      if(motion==='reduce') assert.equal(await ri.evaluate(el=>getComputedStyle(el).animationName),'none')
      roster={bridge:{...bridge,state:'stale'},sessions:[]}; operations={...operations,bridge:{...bridge,state:'stale'},resources:[]};
      connection.close({code:1011,reason:'synthetic disconnect'}); await expect(page.getByText('Polling / reconnecting')).toBeVisible()
      await expect(page.getByText('Live roster unavailable.')).toBeVisible()
      assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));assert.deepEqual(errors,[])
      console.log(`PASS stage 04 synthetic browser ${width}px / ${motion}`)
    } finally {await context.close()}
  }
} finally {await browser?.close();await new Promise(r=>server.close(r));rmSync(temp,{recursive:true,force:true})}
