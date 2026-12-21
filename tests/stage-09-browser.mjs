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

const temp = mkdtempSync(join(tmpdir(), 'nv09-browser-'))
const key = join(temp, 'key.pem'), cert = join(temp, 'cert.pem')
execFileSync('openssl', ['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-keyout',key,'-out',cert], {stdio:'ignore'})
const dist = resolve('apps/panel-web/dist')
const bridge = {state:'ready',boot:'fixture-boot',generation:1,sequence:1,observedAt:new Date().toISOString()}
const players = [{id:'fixture-boot.1.1',source:7,name:'Alpha',joinedMs:1000,personId:'synthetic-alpha'},{id:'fixture-boot.1.2',source:8,name:'Beta',joinedMs:2000,personId:'synthetic-beta'}]
let characterRevision=1;let roster, operations, requestBodies, connection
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
  if(path.startsWith('/api/world/')&&req.method==='GET'){const v=path.split('/').at(-1);const row={session:players[0].id,source:7,name:'Alpha'};if(v==='map')row.position={x:120,y:240,z:20,bucket:3};if(v==='characters')row.character={character:'fixture-character-'+characterRevision,characterSerial:characterRevision,resourceSerial:4,authority:'qbcore',resource:'qb-core',job:'police',duty:'off',dutyWritable:true};if(v==='network')row.ping=42;return json(res,200,{state:'sampled',bridge,observedAt:new Date().toISOString(),total:1,sampled:1,enabled:true,pinned:true,rows:[row],provenance:'Fixture',endpoint:v==='network'?{state:'responded',edge:'Core → local FXServer /info.json',elapsedMs:1,httpStatus:200}:undefined})}
  if(path==='/api/world/duty')return json(res,403,{code:'world_denied'})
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
try{browser=await chromium.launch({executablePath:process.env.NODEVEYR_BROWSER_EXECUTABLE});const page=await browser.newPage({ignoreHTTPSErrors:true,reducedMotion:'reduce'});await page.routeWebSocket('**/api/runtime/events',ws=>{connection=ws;publish()});await page.goto(url);const world=page.getByRole('region',{name:'World & framework operations'});await expect(world.getByRole('img',{name:/Game coordinate grid/})).toBeVisible();await expect(world.getByText('120, 240, 20')).toBeVisible();await world.getByRole('button',{name:'Characters',exact:true}).click();await world.getByRole('button',{name:'Inspect',exact:true}).click();await world.getByLabel('Reason for reversible duty change').fill('Fixture review');await expect(world.getByRole('button',{name:/Preview & confirm/})).toBeEnabled();characterRevision=2;await expect(world.getByText('Selected session is not in this sample; actions disabled.')).toBeVisible();await expect(world.getByRole('button',{name:/Preview & confirm/})).toHaveCount(0);await world.getByRole('button',{name:'Network',exact:true}).click();await expect(world.getByText(/Measured local HTTP response/)).toBeVisible();await expect(world.getByText('42',{exact:true})).toBeVisible();console.log('PASS Stage 9 packaged world fixture')}
finally{await browser?.close();await new Promise(r=>server.close(r));rmSync(temp,{recursive:true,force:true})}
