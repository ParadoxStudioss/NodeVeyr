// Separate Node/V8 process. The guest receives only numeric input and a single
// approved capability. No WASI, filesystem, network or host JS handles.
const fs=require('node:fs');
(async()=>{
const q=JSON.parse(fs.readFileSync(0,'utf8'));const b=Buffer.from(q.module,'base64');if(b.length>262144||b.readUInt32LE(0)!==0x6d736100||b.readUInt32LE(4)!==1)throw Error('format');
let i=8;function u(end=b.length){let n=0,s=0;for(let j=0;j<5;j++){if(i>=end)throw Error('leb');const x=b[i++];n+=(x&127)*2**s;if(!(x&128)){if(n>0xffffffff)throw Error('leb');return n}s+=7}throw Error('leb')}
function byte(end){if(i>=end)throw Error('section');return b[i++]}
function str(end){const n=u(end);if(i+n>end||n>128)throw Error('name');const v=new TextDecoder('utf-8',{fatal:true}).decode(b.subarray(i,i+n));i+=n;return v}
function types(end){const n=u(end);if(n>32)throw Error('type limit');const v=[];for(let j=0;j<n;j++){const x=byte(end);if(![0x7f,0x7e,0x7d,0x7c].includes(x))throw Error('unsupported value type');v.push(x)}return v}
const signatures=[],functions=[];let run=-1;
while(i<b.length){const id=b[i++],len=u(),end=i+len;if(end>b.length)throw Error('section');
 if(id===1){const count=u(end);if(count>1024)throw Error('type count');for(let j=0;j<count;j++){if(byte(end)!==0x60)throw Error('type');signatures.push([types(end),types(end)])}}
 if(id===2){const count=u(end);if(count>1)throw Error('import count');for(let j=0;j<count;j++){const mod=str(end),name=str(end),kind=byte(end);if(kind!==0||mod!=='nv'||name!=='player_count'||!q.permissions?.includes('health.player_count'))throw Error('capability denied');const type=u(end);if(JSON.stringify(signatures[type])!=='[[],[127]]')throw Error('capability ABI');functions.push(type)}}
 if(id===3){const count=u(end);if(count>4096)throw Error('function limit');for(let j=0;j<count;j++)functions.push(u(end))}
 if(id===5){const count=u(end);if(count>1)throw Error('memory');for(let j=0;j<count;j++){const flag=u(end),min=u(end);if(flag!==1)throw Error('bounded memory required');const max=u(end);if(min>max||max>64)throw Error('memory cap')}}
 if(id===4){const count=u(end);if(count>1)throw Error('table');for(let j=0;j<count;j++){if(byte(end)!==0x70||u(end)!==1)throw Error('bounded table');const min=u(end),max=u(end);if(min>max||max>1024)throw Error('table cap')}}
 if(id===7){const count=u(end);if(count>64)throw Error('exports');for(let j=0;j<count;j++){const name=str(end),kind=byte(end),idx=u(end);if(name==='run'){if(kind!==0)throw Error('ABI');run=idx}}}
 if(id===8)throw Error('start function forbidden');i=end
}
if(run<0||JSON.stringify(signatures[functions[run]])!=='[[127],[127]]')throw Error('run ABI');
const m=await WebAssembly.compile(b);const imports=WebAssembly.Module.imports(m);for(const x of imports)if(x.kind!=='function'||x.module!=='nv'||x.name!=='player_count'||!q.permissions?.includes('health.player_count'))throw Error('capability denied');if(q.validate){process.stdout.write('{"result":0}');return}const v=await WebAssembly.instantiate(m,{nv:{player_count:()=>Number.isInteger(q.players)?q.players:-1}});const result=v.exports.run(q.state|0);if(!Number.isInteger(result)||result< -2147483648||result>2147483647)throw Error('ABI result');process.stdout.write(JSON.stringify({result}));
})().catch(()=>process.exitCode=1);
