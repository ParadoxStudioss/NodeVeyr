import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,mkdtempSync,mkdirSync,writeFileSync,lstatSync,rmSync,symlinkSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {egg} from '../installer/generate-egg.mjs';
const script=readFileSync('installer/install.sh','utf8').replace(/\r\n/g, '\n');
test('PTDL_v2 export matches generated variable, startup and installation contract',()=>{const actual=JSON.parse(readFileSync('installer/egg-nodeveyr.json','utf8'));assert.deepEqual(actual,egg('~nodeveyr-provider:0.1.0','ParadoxStudioss/NodeVeyr-releases'));assert.equal(actual.meta.version,'PTDL_v2');assert.equal(actual.config.stop,'nodeveyr-stop');assert.equal(JSON.parse(actual.config.startup).done,'NODEVEYR_PROVIDER_READY');assert.deepEqual(JSON.parse(actual.config.files),{});assert.deepEqual(JSON.parse(actual.config.logs),{});assert.equal(actual.scripts.installation.script,script);assert.equal(actual.startup,'/opt/nodeveyr/nodeveyr provider-serve');assert.equal(new Set(actual.variables.map(x=>x.env_variable)).size,actual.variables.length);assert.ok(actual.variables.every(x=>x.user_editable===false&&x.field_type==='text'));assert.ok(!actual.variables.some(x=>/license|key|trust/i.test(x.env_variable)));});
test('release egg requires a pinned image and deployment with distinct allocations', () => {
    const digest = 'ghcr.io/example/nodeveyr@sha256:' + 'a'.repeat(64);
    const deployment = {
        installerImage: 'ghcr.io/example/nodeveyr-installer@sha256:' + 'c'.repeat(64),
        publicAuthority: 'panel.provider.example.com:443',
        gamePort: 30120,
        webPort: 40420,
        fxBuild: 12345,
        fxSha256: 'b'.repeat(64),
    };
    const result = egg(digest, 'example/releases', deployment);
    assert.equal(Object.values(result.docker_images)[0], digest);
    assert.equal(result.scripts.installation.container, deployment.installerImage);
    assert.match(result.scripts.installation.script, /provider-preload/);
    const defaults = Object.fromEntries(result.variables.map(variable => [variable.env_variable, variable.default_value]));
    assert.equal(defaults.NODEVEYR_PUBLIC_AUTHORITY, deployment.publicAuthority);
    assert.equal(defaults.NODEVEYR_PORT, String(deployment.webPort));
    assert.equal(defaults.FXSERVER_BUILD, String(deployment.fxBuild));
    assert.equal(defaults.FXSERVER_SHA256, deployment.fxSha256);
    assert.match(result.description, /30120.*40420/);
    assert.throws(() => egg(digest, 'example/releases'));
    for (const override of [{installerImage: digest}, {installerImage: 'ghcr.io/example/nodeveyr-installer:latest'}, {webPort: 30120}, {publicAuthority: 'panel.example.invalid:443'}, {publicAuthority: 'https://panel.provider.example.com:443'}, {fxSha256: ''}]) {
        assert.throws(() => egg(digest, 'example/releases', {...deployment, ...override}));
    }
    for (const image of ['ghcr.io/example/nodeveyr:latest', 'https://bad.invalid', '~nodeveyr-provider:latest']) {
        assert.throws(() => egg(image, 'example/releases', deployment));
    }
    for (const repo of ['https://bad.invalid/a/b', 'example/..', 'bad/space here']) {
        assert.throws(() => egg(digest, repo, deployment));
    }
});
test('installer safe repeat and symlink refusal using disposable mount fixture',()=>{const root=mkdtempSync(join(tmpdir(),'nodeveyr-egg-'));try{const mountinfo=join(root,"mountinfo");writeFileSync(mountinfo,`1 0 0:1 / ${root} rw - tmpfs tmpfs rw\n`);const local=script.replace('root=/mnt/server',`root='${root}'`).replace('/proc/self/mountinfo',mountinfo);const run=()=>spawnSync('bash',['-c',local],{encoding:'utf8'});assert.equal(run().status,0);const data=join(root,'nodeveyr');assert.equal(lstatSync(data).mode&0o777,0o700);writeFileSync(join(data,'sentinel'),'existing data');assert.equal(run().status,0);assert.equal(readFileSync(join(data,'sentinel'),'utf8'),'existing data');rmSync(data,{recursive:true});mkdirSync(join(root,'outside'));symlinkSync(join(root,'outside'),data);assert.notEqual(run().status,0);assert.equal(lstatSync(data).isSymbolicLink(),true);}finally{rmSync(root,{recursive:true,force:true});}});
