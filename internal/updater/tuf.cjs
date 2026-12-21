'use strict';
// Executed by the immutable Go supervisor, not the replaceable Panel. The
// TUF implementation is supplied by the pinned Node/npm runtime image.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { createRequire } = require('node:module');
const { Readable } = require('node:stream');
const MAX = 2 * 1024 ** 3;
function runtimeClient() {
  const node = fs.realpathSync(process.execPath);
  const npm = path.resolve(path.dirname(node), '../lib/node_modules/npm');
  const req = createRequire(path.join(npm, 'package.json'));
  const pkg = req('./package.json');
  if (pkg.version !== '11.21.3' || process.versions.node !== '24.24.0') throw new Error('Unqualified TUF runtime');
  const client = req('tuf-js');
  const version = JSON.parse(fs.readFileSync(path.join(npm,'node_modules/tuf-js/package.json'))).version;
  if (version !== '6.0.3') throw new Error('Unqualified TUF client version');
  return { client, req, version };
}
const digest = x => crypto.createHash('sha256').update(x).digest('hex');
const safeRepo = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9_.-]{1,100}$/;
function durable(file) { const fd=fs.openSync(file,'r');try{fs.fsyncSync(fd)}finally{fs.closeSync(fd)} }
function durableTree(dir) { for(const f of fs.readdirSync(dir)){const p=path.join(dir,f),s=fs.lstatSync(p);if(!s.isFile()||s.nlink!==1||s.size>1024*1024)throw new Error('Unsafe trust cache');if(/\.json\.[a-f0-9]{16}$/.test(f)){fs.rmSync(p);continue}if(!/^[A-Za-z0-9_.-]+\.json$/.test(f))throw new Error('Unexpected metadata file');const doc=JSON.parse(fs.readFileSync(p));if(!Number.isSafeInteger(doc.signed?.version)||doc.signed.version<1)throw new Error('Corrupt trusted cache');durable(p)}durable(dir); }
function atomic(file, bytes) { const tmp=file+'.'+crypto.randomBytes(8).toString('hex');try{fs.writeFileSync(tmp,bytes,{flag:'wx',mode:0o600});durable(tmp);fs.renameSync(tmp,file);durable(path.dirname(file));}finally{fs.rmSync(tmp,{force:true})} }
function versionParts(v) { const m=/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/.exec(v); if(!m||v.length>100||m[4]?.split('.').some(p=>/^0\d+$/.test(p)))throw new Error('Invalid version');return m.slice(1); }
function semver(a,b){ const x=versionParts(a),y=versionParts(b);for(let i=0;i<3;i++){const c=BigInt(x[i])-BigInt(y[i]);if(c)return c>0n?1:-1}if(x[3]===y[3])return 0;if(!x[3])return 1;if(!y[3])return -1;const p=x[3].split('.'),q=y[3].split('.');for(let i=0;i<Math.min(p.length,q.length);i++){if(p[i]===q[i])continue;const n=/^\d+$/.test(p[i]),m=/^\d+$/.test(q[i]);if(n&&m)return BigInt(p[i])>BigInt(q[i])?1:-1;if(n!==m)return n?-1:1;return p[i]>q[i]?1:-1}return Math.sign(p.length-q.length)}
// Metadata and targets are separate fixed GitHub release tags. TUF validates
// metadata roles, expiry, version floors and target bytes independently of GitHub.
function githubFetcher(repo, req, client) {
  if (!safeRepo.test(repo)||repo.split('/').some(s=>s==='.'||s==='..')) throw new Error('Invalid repository');
  const base=`https://github.com/${repo}/releases/download/`;
  const {DownloadHTTPError}=req(path.join('tuf-js','dist','error.js'));
  return new class extends client.BaseFetcher {
    async downloadFile(url,maxLength,handler){const u=new URL(url);const limit=u.pathname.includes('/tuf-metadata/')?1024*1024:MAX;if(!Number.isSafeInteger(maxLength)||maxLength<1||maxLength>limit)throw new Error('Release fetch bound exceeded');return super.downloadFile(url,maxLength,handler)}
    async fetch(input) {
      let u=new URL(input);if(!u.href.startsWith(base)||u.search||u.hash)throw new Error('Invalid release URL');
      const signal=AbortSignal.timeout(120000);
      for(let i=0;i<5;i++){
        const res=await fetch(u,{redirect:'manual',signal,headers:{'accept-encoding':'identity'}});
        if([301,302,303,307,308].includes(res.status)){const next=new URL(res.headers.get('location')||'',u);await res.body?.cancel();if(next.protocol!=='https:'||next.username||next.password||next.port||!['github.com','release-assets.githubusercontent.com','objects.githubusercontent.com'].includes(next.hostname)||(next.hostname==='github.com'&&!next.href.startsWith(base)))throw new Error('Unsafe release redirect');u=next;continue}
        if(!res.ok||!res.body){await res.body?.cancel();throw new DownloadHTTPError('Release transport failed',res.status)}
        return Readable.fromWeb(res.body);
      }throw new Error('Too many release redirects');
    }
  }();
}
async function discover({repo,channel,floor,rootFile,rootHash,cache,out,client,fetcher,metadataBaseUrl,targetBaseUrl,expected,cachedPayload}) {
  if (!['stable','beta','nightly'].includes(channel)||!safeRepo.test(repo)||!/^[a-f0-9]{64}$/.test(rootHash))throw new Error('Invalid update settings');
  versionParts(floor);
  const rootInfo=fs.lstatSync(rootFile);if(!rootInfo.isFile()||rootInfo.size<1||rootInfo.size>512*1024)throw new Error('Unsafe root file');
  const root=fs.readFileSync(rootFile);if(root.length>512*1024||digest(root)!==rootHash)throw new Error('Pinned root mismatch');
  const requireThreshold=bytes=>{const role=JSON.parse(bytes).signed?.roles?.root;if(!Number.isSafeInteger(role?.threshold)||role.threshold<2||!Array.isArray(role.keyids)||new Set(role.keyids).size<role.threshold)throw new Error('Root requires threshold custody')};requireThreshold(root);
  fs.mkdirSync(cache,{recursive:true,mode:0o700});
  const binding=path.join(cache,'anchor');const metadataDir=path.join(cache,'metadata');
  if(!fs.existsSync(binding)){
    if(fs.existsSync(metadataDir)){
      // A killed first boot can leave only the original root or its temp file.
      // Never reconstruct a missing binding over advanced metadata/version floors.
      if(!fs.lstatSync(metadataDir).isDirectory())throw new Error('Unsafe trust metadata directory');
      for(const f of fs.readdirSync(metadataDir)){
        const p=path.join(metadataDir,f),s=fs.lstatSync(p);
        if(!s.isFile()||s.nlink!==1||s.size>512*1024)throw new Error('Unsafe incomplete trust cache');
        if(f==='root.json'&&digest(fs.readFileSync(p))===rootHash)continue;
        if(/^root\.json\.[a-f0-9]{16}$/.test(f)){fs.rmSync(p);continue;}
        throw new Error('Advanced or mismatched trust cache requires local recovery');
      }
    }else fs.mkdirSync(metadataDir,{mode:0o700});
    if(!fs.existsSync(path.join(metadataDir,'root.json')))atomic(path.join(metadataDir,'root.json'),root);
    atomic(binding,rootHash+'\n');
  }
  if(fs.readFileSync(binding,'utf8')!==rootHash+'\n')throw new Error('Trust anchor changed; local recovery required');
  durableTree(metadataDir);
  const base=`https://github.com/${repo}/releases/download/`;
  // TUF verifies each role before this persistence hook. Atomic replacement keeps
  // the previous verified metadata intact even if power is lost during a write.
  if(typeof client.Updater.prototype.persistMetadata!=='function')throw new Error('Unsupported TUF persistence interface');
  class DurableUpdater extends client.Updater { persistMetadata(role,bytes){if(!/^[A-Za-z0-9_.-]{1,128}$/.test(role)||role==='.'||role==='..')throw new Error('Unsupported role name');if(role==='root')requireThreshold(bytes);atomic(path.join(metadataDir,role+'.json'),bytes)} }
  const updater=new DurableUpdater({metadataDir,metadataBaseUrl:metadataBaseUrl||base+'tuf-metadata/',targetDir:out,targetBaseUrl:targetBaseUrl||base+'tuf-targets/',fetcher,config:{maxRootRotations:32,rootMaxLength:512*1024,timestampMaxLength:64*1024,snapshotMaxLength:512*1024,targetsMaxLength:1024*1024,fetchTimeout:120000,fetchRetries:0}});
  await updater.refresh();durableTree(metadataDir);requireThreshold(fs.readFileSync(path.join(metadataDir,'root.json')));
  const indexName=`${channel}.json`;const indexTarget=await updater.getTargetInfo(indexName);
  if(!indexTarget||indexTarget.length>128*1024||indexTarget.length<1)throw new Error('Missing signed channel index');
  const indexPath=path.join(out,'index.json');await updater.downloadTarget(indexTarget,indexPath);
  const index=JSON.parse(fs.readFileSync(indexPath,'utf8'));
  if(index.format!==1||!Array.isArray(index.versions)||index.versions.length>256)throw new Error('Invalid channel index');
  const versions=[...new Set(index.versions)];for(const v of versions){const p=versionParts(v);if((channel==='stable')!==!p[3])throw new Error('Channel/version mismatch')}
  versions.sort((a,b)=>semver(b,a));
  const version=expected ? versions.find(v=>v===expected&&semver(v,floor)>0) : versions.find(v=>semver(v,floor)>0);if(!version)return null;
  const name=`${channel}-${version}.json`;const manifestTarget=await updater.getTargetInfo(name);if(!manifestTarget||manifestTarget.length>65536||manifestTarget.length<1)throw new Error('Missing signed manifest');
  const manifestPath=path.join(out,'manifest.json');await updater.downloadTarget(manifestTarget,manifestPath);const m=JSON.parse(fs.readFileSync(manifestPath,'utf8'));
  if(m.version!==version||m.channel!==channel||m.platform!=='linux/amd64'||m.target!=='nodeveyr-linux-amd64.tar'||!Number.isSafeInteger(m.size)||m.size<1||m.size>MAX||!/^[a-f0-9]{64}$/.test(m.sha256))throw new Error('Manifest does not bind candidate');
  const target=await updater.getTargetInfo(`${channel}-${version}-nodeveyr-linux-amd64.tar`);
  if(!target||target.length!==m.size||target.hashes.sha256!==m.sha256)throw new Error('Signed target/manifest mismatch');
  const payload=path.join(out,'payload.tar');if(cachedPayload){if(!(await updater.findCachedTarget(target,cachedPayload)))throw new Error('Cached candidate no longer matches trusted target');}else{await updater.downloadTarget(target,payload);durable(payload);}durable(manifestPath);durable(out);return m;
}
module.exports={discover,semver,githubFetcher};
// Go supplies only validated settings as one JSON argument. No private signing keys.
if(require.main===module){(async()=>{const settings=JSON.parse(process.argv[2]);const {client,req}=runtimeClient();const fetcher=githubFetcher(settings.repo,req,client);const m=await discover({...settings,client,fetcher});process.stdout.write(JSON.stringify({found:!!m}));})().catch(()=>{process.stderr.write('Trusted release discovery failed; existing release unchanged.\n');process.exitCode=1;});}
