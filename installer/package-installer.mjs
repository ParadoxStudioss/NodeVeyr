import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {readFileSync,writeFileSync,mkdirSync,copyFileSync,lstatSync,readdirSync} from 'node:fs';
import {dirname,join,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {egg} from './generate-egg.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));
const [outArg,image='~nodeveyr-provider:0.1.0',repo='ParadoxStudioss/NodeVeyr-releases',deploymentPath]=process.argv.slice(2);
if(!outArg||process.argv.length>6)throw Error('Usage: node installer/package-installer.mjs <new output directory> [provider image ref] [owner/repo] [deployment.json]');
const deployment=deploymentPath ? JSON.parse(readFileSync(deploymentPath,'utf8')) : undefined;
const out=resolve(outArg);const generated=egg(image,repo,deployment);const tree=join(out,'tree');mkdirSync(out,{mode:0o755});mkdirSync(tree);
const pins=JSON.parse(readFileSync(join(root,'release/toolchain.json'),'utf8'));
const files=['installer/install.sh','installer/preload.sh','installer/generate-egg.mjs','installer/package-installer.mjs','images/runtime/Dockerfile','release/toolchain.json','release/update-manifest.mjs','release/prepare-tuf-targets.mjs','package.json','tests/stage-06-provider.sh','tests/stage-06-egg.test.mjs','tests/stage-05-trust.test.mjs','internal/updater/tuf.cjs'];
for(const name of readdirSync(join(root,'installer/fixtures/stage-06')).sort())files.push('installer/fixtures/stage-06/'+name);
function add(name,bytes){const dst=join(tree,name);mkdirSync(dirname(dst),{recursive:true});writeFileSync(dst,bytes,{flag:'wx',mode:0o644});}
for(const file of files){const src=join(root,file);const st=lstatSync(src);if(!st.isFile()||st.size>2*1024*1024)throw Error('Unsafe installer input '+file);add(file,readFileSync(src));}
add('installer/egg-nodeveyr.json',JSON.stringify(generated,null,2)+'\n');
add('installer/image-manifest.json',JSON.stringify({format:1,platform:pins.target,providerImage:image,releaseRepo:repo,baseGoImage:pins.goImage,baseNodeImage:pins.nodeImage,seedVersion:generated.variables.find(v=>v.env_variable==='NODEVEYR_VERSION').default_value,trustRoot:'independently provisioned at build; not included',qualification:'provider image not built or published by this bundle'},null,2)+'\n');
add('installer/installer-sbom.json',JSON.stringify({bomFormat:'CycloneDX',specVersion:'1.6',version:1,metadata:{component:{type:'application',name:'NodeVeyr installer source bundle',version:JSON.parse(readFileSync(join(root,'package.json'))).version}},components:[{type:'container',name:'Pinned Node runtime/installation image',version:pins.nodeImage},{type:'container',name:'Pinned Go build image',version:pins.goImage},{type:'application',name:'NodeVeyr provider image reference',version:image}]},null,2)+'\n');
const names=[...files,'installer/egg-nodeveyr.json','installer/image-manifest.json','installer/installer-sbom.json'].sort();const H=b=>createHash('sha256').update(b).digest('hex');
add('SHA256SUMS',names.map(n=>H(readFileSync(join(tree,n)))+'  '+n).join('\n')+'\n');
execFileSync('tar',['--format=ustar','--sort=name','--mtime=@0','--owner=0','--group=0','--numeric-owner','--mode=u+rwX,go+rX,go-w','-cf',join(out,'nodeveyr-installer.tar'),'-C',tree,'.'],{stdio:'inherit'});
writeFileSync(join(out,'nodeveyr-installer.tar.sha256'),H(readFileSync(join(out,'nodeveyr-installer.tar')))+'  nodeveyr-installer.tar\n',{flag:'wx'});
console.log('Installer source bundle prepared; provider image build, release signing and real import qualification are separate.');
