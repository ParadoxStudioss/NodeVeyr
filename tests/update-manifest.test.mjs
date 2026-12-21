import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, writeFile, rm, symlink} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {makeManifest} from '../release/update-manifest.mjs';
const metadata={version:'0.1.1',channel:'stable',impact:'panel_only',sourceRevision:'a'.repeat(40),appABI:1,bridgeABI:1,runtimeABI:1,schemaMin:1,schemaMax:2,migrations:[]};
test('unsigned target metadata binds exact payload and compatibility',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'nv-update-'));try{
 const f=join(dir,'nodeveyr-linux-amd64.tar');const b=Buffer.from('test fixture, not a release');await writeFile(f,b);
 const m=await makeManifest(f,metadata);assert.equal(m.sha256,createHash('sha256').update(b).digest('hex'));assert.equal(m.size,b.length);assert.equal(m.platform,'linux/amd64');assert.equal(m.compatibility.schemaMax,2);
 assert.equal((await makeManifest(f,{...metadata,channel:'beta',version:'0.1.2-beta.1'})).channel,'beta');
 for(const patch of [{version:'01.1.0'},{version:'0.1.1-beta.1'},{version:'0.1.1-beta.01',channel:'beta'},{channel:'beta'},{sourceRevision:'unknown'},{schemaMin:3},{impact:'shell'},{migrations:['../../unsafe/']},{migrations:['x','x']}])await assert.rejects(makeManifest(f,{...metadata,...patch}));
 await rm(f);await writeFile(join(dir,'other'),b);await symlink(join(dir,'other'),f);await assert.rejects(makeManifest(f,metadata));
 }finally{await rm(dir,{recursive:true,force:true})}
});
