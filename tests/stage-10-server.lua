local events, replies, timers={}, {}, {}
local sessions={[7]={serial=1,identity=string.rep('a',40),epoch=1},[8]={serial=2,identity=string.rep('b',40),epoch=1}}
local frozen, coords, buckets, health={},{[7]={x=1,y=2,z=3},[8]={x=4,y=5,z=6}},{[7]=0,[8]=0},{[7]=100,[8]=100}
local now=1000;local deny=false;local deferred;local delay=false;local thread
function GetConvarInt()return 12345 end
function GetConvar()return string.rep('a',43)end
exports={nodeveyr_bridge={AdminSession=function(_,src)return sessions[src]end}}
function GetGameTimer()return now end
function GetPlayerPed(s)return tonumber(s)end
function DoesEntityExist(p)return p==7 or p==8 end
function GetPlayerRoutingBucket(s)return buckets[tonumber(s)]end
function GetEntityRoutingBucket(s)return buckets[s]end
function GetEntityCoords(p)return coords[p]end
function GetVehiclePedIsIn()return 0 end
function SetEntityCoords(p,x,y,z)coords[p]={x=x,y=y,z=z}end
function IsEntityPositionFrozen(p)return frozen[p]==true end
function FreezeEntityPosition(p,v)frozen[p]=v end
function GetEntityHealth(p)return health[p]end
function GetEntityMaxHealth()return 200 end
function SetEntityHealth(p,v)health[p]=v end
function RegisterNetEvent(n,f)events[n]=f end
function AddEventHandler(n,f)events[n]=f end
function TriggerClientEvent(n,s,c,q,r)if n=='nodeveyr:admin:response'then replies[#replies+1]=r end end
function SetTimeout(ms,f)timers[#timers+1]=f end
function CreateThread(f)thread=coroutine.create(f)end
function Wait()coroutine.yield()end
function GetCurrentResourceName()return 'nodeveyr_admin'end
local encoded,decoded;json={encode=function(v)encoded=v;return 'fixture'end,decode=function()return decoded end}
function PerformHttpRequest(url,cb,method,body,headers)
 assert(url=='http://127.0.0.1:12345/v1/bridge/admin');assert(headers.Authorization=='Bearer '..string.rep('a',43));local q=encoded;assert(q.source==7 and q.identity==sessions[7].identity)
 local r={status='authorized',id='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',targetSource=8,targetSerial=2,capabilities={gameplay=true}}
 if q.op=='receipt'then r={status='recorded'}elseif deny then r={status='denied'}end
 local done=function()decoded=r;cb(200,'fixture')end;if delay then deferred=done;delay=false else done()end
end
dofile('game/nodeveyr_admin/server.lua');source=7;events['nodeveyr:admin:open'](1);assert(replies[#replies].status=='authorized')
local seq=0;local function req(op,target)now=now+300;seq=seq+1;events['nodeveyr:admin:request'](1,seq,op,target,{reason='fixture',confirm=true})end
req('freeze','target');assert(frozen[8] and replies[#replies].status=='observed');req('unfreeze','target');assert(not frozen[8]);req('bring','target');assert(coords[8].x==1);req('bring_return','target');assert(coords[8].x==4);req('teleport','target');assert(coords[7].x==4);events['nodeveyr:admin:close'](1);assert(coords[7].x==1)
now=now+1000;events['nodeveyr:admin:open'](1);seq=0;buckets[8]=2;req('freeze','target');assert(not frozen[8] and replies[#replies].status=='rejected');buckets[8]=0;deny=true;req('freeze','target');assert(not frozen[8]);deny=false;req('heal','target');assert(health[8]==200)
delay=true;req('freeze','target');sessions[7]={serial=3,identity=string.rep('c',40),epoch=1};deferred();assert(not frozen[8]);print('server native fixture: lease, return, cross-bucket rejection, denial, heal and stale actor PASS')
