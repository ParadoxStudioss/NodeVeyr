// Prepare unsigned inputs for an external TUF publisher. No private keys or network.
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { lstat, readFile, mkdir, copyFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
const [out, channel, ...pairs] = process.argv.slice(2);
if (!out || !['stable','beta','nightly'].includes(channel) || pairs.length===0 || pairs.length%2 || pairs.length>512) throw Error('Usage: node release/prepare-tuf-targets.mjs <new output dir> <channel> <manifest.json> <payload.tar> [...]');
const versionRE=/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;
const records=[];const seen=new Set();
for(let i=0;i<pairs.length;i+=2){
  const mf=pairs[i],p=pairs[i+1];const m=JSON.parse(await readFile(mf,'utf8'));const v=typeof m.version==='string'&&versionRE.exec(m.version);
  if(!v||m.version.length>100||v[4]?.split('.').some(s=>/^0\d+$/.test(s))||((channel==='stable')===Boolean(v[4]))||m.channel!==channel||seen.has(m.version)||m.format!==1||m.platform!=='linux/amd64'||m.target!=='nodeveyr-linux-amd64.tar'||!Number.isSafeInteger(m.size)||m.size<1||m.size>2*1024**3||!(/^[a-f0-9]{64}$/.test(m.sha256)))throw Error('Invalid manifest');
  const st=await lstat(p);if(!st.isFile()||st.size!==m.size)throw Error('Payload size/type mismatch');
  const h=createHash('sha256');for await(const chunk of createReadStream(p))h.update(chunk);if(h.digest('hex')!==m.sha256)throw Error('Payload digest mismatch');
  seen.add(m.version);records.push({m,p});
}
await mkdir(out,{mode:0o700});
for(const {m,p} of records){const base=`${channel}-${m.version}`;await writeFile(join(out,base+'.json'),JSON.stringify(m,null,2)+'\n',{flag:'wx',mode:0o600});const dest=join(out,base+'-nodeveyr-linux-amd64.tar');await copyFile(p,dest,1);const h=createHash('sha256');for await(const chunk of createReadStream(dest))h.update(chunk);if(h.digest('hex')!==m.sha256)throw Error('Copied payload changed; discard entire output directory');}
await writeFile(join(out,channel+'.json'),JSON.stringify({format:1,versions:[...seen]},null,2)+'\n',{flag:'wx',mode:0o600});
console.log('Unsigned targets prepared; external TUF signing is REQUIRED.');
