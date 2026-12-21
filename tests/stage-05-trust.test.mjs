import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { Readable } from 'node:stream';
import { discover, semver } from '../internal/updater/tuf.cjs';
const require = createRequire(join(resolve(dirname(realpathSync(process.execPath)), '../lib/node_modules/npm'), 'package.json'));
const client = require('tuf-js');
const { DownloadHTTPError } = require('tuf-js/dist/error.js');
const hash = b => createHash('sha256').update(b).digest('hex');
// Fixture-only OLPC encoding: all generated values are ASCII, integers or booleans.
// Real verification uses upstream TUF, not this fixture serializer.
const canonical = v => Array.isArray(v) ? '['+v.map(canonical).join(',')+']' : v && typeof v === 'object' ? '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k])).join(',')+'}' : JSON.stringify(v);
const pair = () => { const {publicKey, privateKey}=generateKeyPairSync('ed25519'); const key={keytype:'ed25519',scheme:'ed25519',keyval:{public:publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex')}};return {key,privateKey,id:hash(canonical(key))}; };
const now = Date.now();const future = new Date(now+86400000).toISOString().replace(/\.\d+Z$/,'Z');const past = new Date(now-86400000).toISOString().replace(/\.\d+Z$/,'Z');
const envelope = (signed, keys) => Buffer.from(JSON.stringify({signed,signatures:keys.map(k=>({keyid:k.id,sig:sign(null,Buffer.from(canonical(signed)),k.privateKey).toString('hex')}))}));
const fileInfo = b => ({length:b.length,hashes:{sha256:hash(b)}});
function fixture({wrongSigner=false,expired=false,wrongTarget=false,channel='stable',version=2}={}){
 const dir=mkdtempSync(join(tmpdir(),'nodeveyr-tuf-')); const out=join(dir,'out'),cache=join(dir,'cache');mkdirSync(out);mkdirSync(cache);
 const a=pair(),b=pair(),c=pair(),evil=pair();const roles={root:{keyids:[a.id,b.id],threshold:2},targets:{keyids:[c.id],threshold:1},snapshot:{keyids:[c.id],threshold:1},timestamp:{keyids:[c.id],threshold:1}};
 const base=(_type,v=1,expires=future)=>({_type,spec_version:'1.0.31',version:v,expires});const root=envelope({...base('root'),consistent_snapshot:false,roles,keys:Object.fromEntries([a,b,c].map(k=>[k.id,k.key]))},[a,b]);const rootFile=join(dir,'root.json');writeFileSync(rootFile,root);
 const bytes=Buffer.from('test payload only');const manifest={format:1,version:'0.2.0',channel,platform:'linux/amd64',target:'nodeveyr-linux-amd64.tar',size:bytes.length,sha256:wrongTarget?'0'.repeat(64):hash(bytes),impact:'panel_only',compatibility:{appABI:1,bridgeABI:1,runtimeABI:1,schemaMin:12,schemaMax:12},migrations:[],provenance:{sourceRevision:'a'.repeat(40)}};
 const assets={'stable.json':Buffer.from(JSON.stringify({format:1,versions:['0.1.1','0.2.0']})),'stable-0.2.0.json':Buffer.from(JSON.stringify(manifest)),'stable-0.2.0-nodeveyr-linux-amd64.tar':bytes};
 const targets=envelope({...base('targets',version),targets:Object.fromEntries(Object.entries(assets).map(([k,v])=>[k,fileInfo(v)]))},[wrongSigner?evil:c]);const snapshot=envelope({...base('snapshot',version),meta:{'targets.json':{version,...fileInfo(targets)}}},[c]);const timestamp=envelope({...base('timestamp',version,expired?past:future),meta:{'snapshot.json':{version,...fileInfo(snapshot)}}},[c]);
 const files={'timestamp.json':timestamp,'snapshot.json':snapshot,'targets.json':targets,...assets};
 const fetcher=new class extends client.BaseFetcher {async fetch(url){const name=url.split('/').at(-1);if(!files[name])throw new DownloadHTTPError('fixture missing',404);return Readable.from([files[name]])}}();
 const config={repo:'test/release',channel:'stable',floor:'0.1.0',rootFile,rootHash:hash(root),cache,out,client,fetcher,metadataBaseUrl:'https://fixture.invalid/metadata/',targetBaseUrl:'https://fixture.invalid/targets/'};
 return {dir,config,files,bytes,cleanup:()=>rmSync(dir,{recursive:true,force:true})};
}
test('real TUF accepts threshold-root signed target, semver selection and cached revalidation',async()=>{const f=fixture();try{const m=await discover(f.config);assert.equal(m.version,'0.2.0');assert.deepEqual(readFileSync(join(f.config.out,'payload.tar')),f.bytes);assert.equal((await discover({...f.config,expected:'0.2.0',cachedPayload:join(f.config.out,'payload.tar')})).version,'0.2.0');assert.equal(await discover({...f.config,floor:'0.2.0'}),null);assert.equal(semver('1.0.0-beta.10','1.0.0-beta.2'),1);}finally{f.cleanup()}});
for(const [name,opts] of [['wrong signer',{wrongSigner:true}],['expired timestamp',{expired:true}],['manifest hash mismatch',{wrongTarget:true}],['channel mismatch',{channel:'beta'}]])test(`reject ${name}`,async()=>{const f=fixture(opts);try{await assert.rejects(discover(f.config))}finally{f.cleanup()}});
test('reject root substitution and corrupted payload',async()=>{const f=fixture();try{await assert.rejects(discover({...f.config,rootHash:'0'.repeat(64)}));f.files['stable-0.2.0-nodeveyr-linux-amd64.tar']=Buffer.from('tampered payload!');await assert.rejects(discover(f.config));}finally{f.cleanup()}});
test('seed exact version and interrupted first trust binding resume',async()=>{const f=fixture();try{mkdirSync(join(f.config.cache,'metadata'));writeFileSync(join(f.config.cache,'metadata','root.json'),readFileSync(f.config.rootFile));const m=await discover({...f.config,floor:'0.0.0',expected:'0.2.0'});assert.equal(m.version,'0.2.0');assert.equal(readFileSync(join(f.config.cache,'anchor'),'utf8'),f.config.rootHash+'\n');}finally{f.cleanup()}});
test('missing binding over advanced metadata fails closed',async()=>{const f=fixture();try{await discover(f.config);rmSync(join(f.config.cache,'anchor'));await assert.rejects(discover(f.config));}finally{f.cleanup()}});
test('installer bundle public signed fixture verifies, and wrong root is rejected',async()=>{const dir=mkdtempSync(join(tmpdir(),'nodeveyr-stage06-static-'));try{const out=join(dir,'out'),cache=join(dir,'cache');mkdirSync(out);mkdirSync(cache);const source=resolve('installer/fixtures/stage-06');const rootFile=join(source,'root.json');const rootHash=readFileSync(join(source,'root.sha256'),'utf8').trim();const fetcher=new class extends client.BaseFetcher {async fetch(url){const name=url.split('/').at(-1);try{return Readable.from([readFileSync(join(source,name))])}catch{throw new DownloadHTTPError('fixture missing',404)}}}();const opts={repo:'fixture/releases',channel:'stable',floor:'0.0.0',expected:'0.1.0',rootFile,rootHash,cache,out,client,fetcher,metadataBaseUrl:'https://fixture.invalid/meta/',targetBaseUrl:'https://fixture.invalid/targets/'};const m=await discover(opts);assert.equal(m.version,'0.1.0');assert.equal(hash(readFileSync(join(out,'payload.tar'))),m.sha256);assert.match(readFileSync(join(out,'payload.tar'),'utf8'),/NOT AN EXECUTABLE PACKAGE/);await assert.rejects(discover({...opts,rootHash:'a'.repeat(64)}))}finally{rmSync(dir,{recursive:true,force:true})}});
