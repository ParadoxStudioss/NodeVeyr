import {closeSync,constants,fstatSync,openSync,readFileSync} from 'node:fs'
import {join} from 'node:path'
function privateJson(path:string,limit:number):any {
 const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK)
 try { const s=fstatSync(fd);if(!s.isFile()||s.nlink!==1||s.uid!==process.geteuid?.()||(s.mode&0o077)!==0||s.size>limit)throw Error('invalid cluster state');const b=readFileSync(fd);if(b.length>limit)throw Error('invalid cluster state');return JSON.parse(b.toString('utf8')) } finally {closeSync(fd)}
}
// Mapped staff retain local credentials/rank. Shared policy can only intersect
// their local permissions; missing/expired lease removes shared permissions.
export function clusterStaffScope(root:string,instance:string,staff:string,permissions:string[],now:number):string[]{
 let membership:any
 try {membership=privateJson(join(root,'state','cluster','membership.json'),512<<10)}catch(e){return (e as NodeJS.ErrnoException).code==='ENOENT'?permissions:[]}
 if(membership.installation!==instance)return []
 if(membership.role!=='member')return permissions
 try{const c=privateJson(join(root,'state','cluster','control.json'),4<<20);if(c.cluster!==membership.cluster||c.node!==membership.node||!Array.isArray(c.mappings))return [];const mapping=c.mappings.find((m:any)=>m.staff===staff);if(!mapping)return permissions;const seconds=Math.floor(now/1000);if(!Number.isSafeInteger(c.policyUntil)||!Number.isSafeInteger(c.lastSync)||seconds<c.lastSync||seconds>=c.policyUntil||!Array.isArray(c.policy?.rules))return [];const rules=c.policy.rules.filter((r:any)=>r.kind==='staff'&&r.subject===mapping.subject&&r.expires>seconds&&Array.isArray(r.permissions));if(rules.length===0)return [];return permissions.filter(p=>rules.every((r:any)=>r.permissions.includes(p)))}catch{return []}
}
