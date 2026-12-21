import {build} from 'esbuild'
import {mkdir,copyFile,readFile,writeFile} from 'node:fs/promises'
import {resolve,join} from 'node:path'
import {createHash} from 'node:crypto'
const out=resolve(process.argv[2]??'out/nui')
const source='game/nodeveyr_admin/ui'
await mkdir(out,{recursive:true})
for(const name of ['index.html','style.css','mark.svg'])await copyFile(join(source,name),join(out,name))
await build({entryPoints:['game/nodeveyr_admin/ui-react.tsx'],bundle:true,format:'iife',platform:'browser',target:'chrome103',jsx:'automatic',minify:true,legalComments:'inline',sourcemap:false,define:{'process.env.NODE_ENV':'"production"'},outfile:join(out,'app.js')})
const hashes={};for(const name of ['app.js','index.html','mark.svg','style.css'])hashes[name]=createHash('sha256').update(await readFile(join(out,name))).digest('hex')
await writeFile(join(out,'asset-manifest.json'),JSON.stringify(hashes,null,2)+'\n')
