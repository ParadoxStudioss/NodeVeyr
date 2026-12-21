import {readFileSync,writeFileSync} from 'node:fs'
const schema=JSON.parse(readFileSync(new URL('../internal/connect/openapi.json',import.meta.url)))
const paths=Object.fromEntries(Object.entries(schema.paths).map(([p,v])=>[v.get.operationId,p]))
const out=`// Generated from internal/connect/openapi.json; do not edit paths manually.\nexport const routes=Object.freeze(${JSON.stringify(paths,null,2)})\n`
const target=new URL('../packages/sdk/connect-routes.mjs',import.meta.url)
if(process.argv.includes('--check')){if(readFileSync(target,'utf8')!==out)throw Error('SDK routes are stale')}else writeFileSync(target,out)
