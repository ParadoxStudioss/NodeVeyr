import {readFileSync,writeFileSync} from 'node:fs'
import {createHash,sign,createPrivateKey} from 'node:crypto'
const [kind,input,privatePath,output,modulePath]=process.argv.slice(2)
if(!['package','catalog'].includes(kind)||!input||!privatePath||!output)throw Error('usage: sign.mjs package manifest.json private-key-path output.json module.wasm OR catalog catalog.json private-key-path output.json')
const key=createPrivateKey(readFileSync(privatePath));if(key.asymmetricKeyType!=='ed25519')throw Error('Ed25519 required')
const raw=JSON.parse(readFileSync(input,'utf8'))
const manifest=(m,hash=m.sha256)=>({id:m.id,version:m.version,publisher:m.publisher,abi:m.abi,permissions:m.permissions||[],sha256:hash})
const signature=v=>sign(null,Buffer.from(JSON.stringify(v)),key).toString('base64url')
let out;if(kind==='package'){const b=readFileSync(modulePath);if(b.length>262144)throw Error('WASM size');const m=manifest(raw,createHash('sha256').update(b).digest('hex'));out={manifest:m,module:b.toString('base64'),signature:signature(m)}}else{const c={version:1,sequence:raw.sequence,expires:raw.expires,entries:raw.entries.map(e=>({manifest:manifest(e.manifest),revoked:!!e.revoked})),revokedPublishers:raw.revokedPublishers||[],signature:''};c.signature=signature(c);out=c}
writeFileSync(output,JSON.stringify(out,null,2)+'\n',{mode:0o600,flag:'wx'})
