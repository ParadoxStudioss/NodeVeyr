// Generate unsigned target metadata for later TUF publication. This script
// deliberately does not create a trust root, sign, publish or activate anything.
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { lstat, writeFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { pathToFileURL } from 'node:url';

const versionPattern = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;
export async function makeManifest(file, metadata) {
  const { version, channel, impact, sourceRevision, appABI, bridgeABI, runtimeABI, schemaMin, schemaMax, migrations } = metadata;
  const match = typeof version === 'string' && versionPattern.exec(version);
  if (!match || version.length > 100 || match[4]?.split('.').some(p => /^0\d+$/.test(p))) throw new Error('Invalid release version');
  if (!['stable', 'beta', 'nightly'].includes(channel) || (channel === 'stable') === Boolean(match[4])) throw new Error('Channel/version mismatch');
  if (!['panel_only','bridge_reload','game_restart','provider_maintenance'].includes(impact)) throw new Error('Invalid update impact');
  if (typeof sourceRevision !== 'string' || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(sourceRevision)) throw new Error('Invalid source revision');
  if (![appABI,bridgeABI,runtimeABI,schemaMin,schemaMax].every(n=>Number.isSafeInteger(n)&&n>=1) || schemaMin>schemaMax || schemaMax>10000) throw new Error('Invalid compatibility range');
  if (!Array.isArray(migrations) || migrations.length>128 || migrations.some(n=>typeof n!=='string'||!/^([1-9]\d{0,14})\.[a-f0-9]{64}$/.test(n)) || new Set(migrations).size!==migrations.length) throw new Error('Invalid migration identifiers');
  if (migrations.some((n,i)=>i>0&&BigInt(n.split('.')[0])!==BigInt(migrations[i-1].split('.')[0])+1n) || migrations.some(n=>BigInt(n.split('.')[0])>BigInt(schemaMax)||BigInt(n.split('.')[0])<=BigInt(schemaMin))) throw new Error('Migration sequence outside declared range');
  const info=await lstat(file);
  if (!info.isFile() || info.size<1 || info.size>2*1024**3 || basename(file)!=='nodeveyr-linux-amd64.tar') throw new Error('Invalid release payload');
  const hash=createHash('sha256'); let size=0;
  for await (const chunk of createReadStream(file)) { size+=chunk.length; if(size>info.size) throw new Error('Payload changed while hashing'); hash.update(chunk); }
  const after=await lstat(file);
  if (size!==info.size || after.size!==info.size || after.ino!==info.ino || after.mtimeMs!==info.mtimeMs || after.ctimeMs!==info.ctimeMs) throw new Error('Payload changed while hashing');
  return { format:1, version, channel, platform:'linux/amd64', target:basename(file), size, sha256:hash.digest('hex'), impact, compatibility:{appABI,bridgeABI,runtimeABI,schemaMin,schemaMax}, migrations, provenance:{sourceRevision} };
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [file, config, output] = process.argv.slice(2);
  if (!file || !config || !output) throw new Error('Usage: node release/update-manifest.mjs <tar> <metadata.json> <output.json>');
  const {readFile}=await import('node:fs/promises');
  await writeFile(output, JSON.stringify(await makeManifest(file, JSON.parse(await readFile(config,'utf8'))),null,2)+'\n',{flag:'wx',mode:0o600});
}
