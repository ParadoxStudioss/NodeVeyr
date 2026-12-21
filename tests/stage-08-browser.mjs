// Packaged UI smoke test with isolated synthetic community API; no Discord or FiveM traffic.
import { createServer } from 'node:https'
import { mkdtempSync,readFileSync,rmSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join,resolve } from 'node:path'
import { execFileSync } from 'node:child_process'
import { once } from 'node:events'
import { chromium,expect } from '@playwright/test'
const temp=mkdtempSync(join(tmpdir(),'nv08-browser-')),key=join(temp,'key.pem'),cert=join(temp,'cert.pem');
execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-keyout',key,'-out',cert],{stdio:'ignore'});
const dist=resolve('apps/panel-web/dist');let accepted=false;
const item={id:'fixture-case',kind:'ticket',title:'Fixture ticket',state:'open',revision:1};
const json=(r,s,b)=>r.writeHead(s,{'content-type':'application/json','cache-control':'no-store'}).end(JSON.stringify(b));
const server=createServer({key:readFileSync(key),cert:readFileSync(cert)},async(req,res)=>{
 const p=new URL(req.url,'https://localhost').pathname;
 if(p==='/api/community/public')return json(res,200,{enabled:true,state:'stale',terms:'Fixture terms',items:[{id:'one',title:'Fixture incident',body:'Public only',kind:'incident',created:Date.now()}]});
 if(p==='/api/community/accept'){accepted=true;return json(res,200,{status:'accepted'})}
 if(p==='/api/community/portal'){if(!accepted)return json(res,401,{code:'unauthorized'});const b=[];for await(const chunk of req)b.push(chunk);const data=JSON.parse(Buffer.concat(b).toString());if(data.op==='detail')return json(res,200,{case:item,messages:[{id:'m1',visibility:'public',body:'Visible reply',created:Date.now()}],actions:[]});return json(res,200,{cases:[item],applications:[],forms:[],notifications:[],policies:[]})}
 if(p.startsWith('/api/'))return json(res,404,{});
 const file=['/','/status','/portal'].includes(p)?'index.html':p.slice(1);if(!/^(?:index\.html|assets\/[\w.-]+)$/.test(file))return res.writeHead(404).end();
 try{const b=await readFile(resolve(dist,file));return res.writeHead(200,{'content-type':{html:'text/html',css:'text/css',js:'text/javascript',svg:'image/svg+xml'}[file.split('.').at(-1)]??'application/octet-stream'}).end(b)}catch{return res.writeHead(404).end()}
});
server.listen(0,'127.0.0.1');await once(server,'listening');let browser;
try{browser=await chromium.launch({headless:true});const page=await browser.newPage({ignoreHTTPSErrors:true,reducedMotion:'reduce'}),url=`https://127.0.0.1:${server.address().port}`;await page.goto(url+'/status');await expect(page.getByText('Observed runtime: stale')).toBeVisible();await expect(page.getByText('Fixture incident')).toBeVisible();await page.goto(url+'/portal');await page.getByLabel('Single-use player invitation').fill('a'.repeat(64));await page.getByRole('button',{name:'Connect account'}).click();await page.getByRole('button',{name:/Fixture ticket/}).click();await expect(page.getByText('Visible reply')).toBeVisible();await expect(page.getByText('Private staff note',{exact:true})).toHaveCount(0);await page.getByRole('button',{name:'inbox',exact:true}).click();console.log('Stage 8 packaged portal/status smoke fixture passed')}finally{await browser?.close();server.close();rmSync(temp,{recursive:true,force:true})}
