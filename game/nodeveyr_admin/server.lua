-- Never accept actor identities, native arguments, or Panel credentials from NUI.
local port=GetConvarInt('nodeveyr_bridge_port',0)
local secret=GetConvar('nodeveyr_bridge_credential','')
if port<1 or port>65535 or #secret~=43 or secret:find('[^%w_%-]') then return end
local endpoint=('http://127.0.0.1:%d/v1/bridge/admin'):format(port)
local headers={['Content-Type']='application/json',Authorization='Bearer '..secret}
local contexts,leases,openedAt={},{},{}
local function safe(fn,...)
    if type(fn)~='function' then return nil end
    local ok,v=pcall(fn,...);if ok then return v end
end
local function session(src)
    return safe(function() return exports.nodeveyr_bridge:AdminSession(src) end)
end
local function same(src,s)
    local n=session(src);return n and s and n.serial==s.serial and n.identity==s.identity and n.epoch==s.epoch
end
local function vector(v)
    if not v then return nil end
    local ok,x,y,z=pcall(function()return v.x,v.y,v.z end)
    if not ok or type(x)~='number' or type(y)~='number' or type(z)~='number' or x~=x or y~=y or z~=z or math.abs(x)>10000 or math.abs(y)>10000 or z < -500 or z > 2500 then return nil end
    return {x=x,y=y,z=z}
end
local function ped(src)
    local p=safe(GetPlayerPed,tostring(src));return p and p~=0 and safe(DoesEntityExist,p)==true and p or nil
end
local function actorBucket(src) local n=safe(GetPlayerRoutingBucket,tostring(src));return type(n)=='number' and n>=0 and n or nil end
local function position(p) return p and vector(safe(GetEntityCoords,p)) end
local function near(a,b) return a and b and (a.x-b.x)^2+(a.y-b.y)^2+(a.z-b.z)^2<9 end
local function occupied(p) local v=safe(GetVehiclePedIsIn,p,false);return type(v)=='number' and v~=0 and v or nil end
local function hasLease(src,kind,target) for _,v in pairs(leases) do if v.actor==src and v.kind==kind and (not target or v.target==target) then return true end end return false end
local function restore(id)
    local e=leases[id];if not e then return false end;leases[id]=nil
    if e.kind=='client' then if same(e.actor,e.actorSession) then TriggerClientEvent('nodeveyr:admin:localStop',e.actor,id) end;return true end
    if not same(e.target,e.targetSession) or ped(e.target)~=e.ped or actorBucket(e.target)~=e.bucket then return false end
    if e.kind=='freeze' then if safe(IsEntityPositionFrozen,e.ped)==true then safe(FreezeEntityPosition,e.ped,false);return safe(IsEntityPositionFrozen,e.ped)==false end
    elseif e.kind=='return' or e.kind=='bring' then if occupied(e.ped) then return false end;safe(SetEntityCoords,e.ped,e.pos.x,e.pos.y,e.pos.z,false,false,false,false);return near(position(e.ped),e.pos)==true
    elseif e.kind=='vehicle' then if occupied(e.ped)~=e.vehicle or safe(DoesEntityExist,e.vehicle)~=true or safe(NetworkGetEntityOwner,e.vehicle)~=e.target or safe(NetworkGetNetworkIdFromEntity,e.vehicle)~=e.net then return false end;if safe(GetVehicleDoorLockStatus,e.vehicle)==e.applied then safe(SetVehicleDoorsLocked,e.vehicle,e.before);return safe(GetVehicleDoorLockStatus,e.vehicle)==e.before end end
    return false
end
local function release(src)
    local ids={};for id,l in pairs(leases) do if l.actor==src or l.target==src then ids[#ids+1]=id end end
    for _,id in ipairs(ids) do restore(id) end
end
local function send(src,context,seq,data) TriggerClientEvent('nodeveyr:admin:response',src,context,seq,data) end
local function authority(src,s,op,target,args,done)
    local finished=false
    local function finish(value) if finished then return end;finished=true;done(value) end
    SetTimeout(1800,function()finish(nil)end)
    PerformHttpRequest(endpoint,function(status,body)
        if status~=200 or type(body)~='string' or #body>1048576 then finish(nil);return end
        local ok,value=pcall(json.decode,body);finish(ok and type(value)=='table' and value or nil)
    end,'POST',json.encode({source=src,serial=s.serial,identity=s.identity,epoch=s.epoch,op=op,target=target,args=next(args) and args or nil}),headers,{followLocation=false})
end
local function close(src,c)
    if contexts[src]~=c then return end;contexts[src]=nil;release(src)
    if same(src,c.session) then authority(src,c.session,'close',nil,{},function()end) end
end
local function apply(src,c,op,args,res)
    if op=='world_set' then return NVGameplay and NVGameplay.world(args) or 'rejected' end
    if op=='revive_all' then
        if not NVGameplay or type(res.targets)~='table' or #res.targets>128 or not NVGameplay.medical() then return 'rejected' end
        local dispatched,unknown=0,false
        for _,v in ipairs(res.targets) do local s=session(v.source);if s and s.epoch==c.session.epoch and s.serial==v.serial and same(src,c.session) then local r=NVGameplay.revive(v.source);if r=='dispatched' then dispatched=dispatched+1 elseif r=='unknown' then unknown=true end end end
        return unknown and 'unknown' or dispatched>0 and 'dispatched' or 'rejected'
    end
    local p=ped(src);local bucket=actorBucket(src)
    if not p or not bucket or type(GetVehiclePedIsIn)~='function' then return 'rejected' end
    local target=tonumber(res.targetSource) or src;local targetSession=session(target);local tp=ped(target)
    if not targetSession or not tp or targetSession.epoch~=c.session.epoch or (res.targetSerial and targetSession.serial~=res.targetSerial) or actorBucket(target)~=bucket or safe(GetEntityRoutingBucket,tp)~=bucket or safe(GetEntityRoutingBucket,p)~=bucket then return 'rejected' end
    local id=res.id;if type(id)~='string' or #id~=36 then return 'rejected' end
    if op=='return' or op=='unfreeze' or op=='bring_return' then
        for key,l in pairs(leases) do if l.actor==src and l.kind==(op=='return' and 'return' or op=='bring_return' and 'bring' or 'freeze') and (op=='return' or l.target==target) then return restore(key) and 'observed' or 'unknown' end end
        return 'rejected'
    end
    local count=0;for _,l in pairs(leases) do count=count+1;if l.target==target and (l.kind=='freeze' or l.kind=='vehicle') then return 'rejected' end end;if count>=32 then return 'rejected' end
    local lease={actor=src,actorSession=c.session,target=target,targetSession=targetSession,ped=tp,bucket=bucket,expires=GetGameTimer()+15000}
    if op=='bring' then
        if target==src or occupied(p) or occupied(tp) or hasLease(src,'bring',target) then return 'rejected' end
        local before,destination=position(tp),position(p);if not before or not destination or type(SetEntityCoords)~='function' then return 'rejected' end
        lease.kind='bring';lease.pos=before;lease.expires=GetGameTimer()+30000;leases[id]=lease
        safe(SetEntityCoords,tp,destination.x,destination.y,destination.z,false,false,false,false);return near(position(tp),destination) and 'observed' or 'unknown'
    elseif op=='teleport' then
        if target==src or occupied(p) or occupied(tp) or hasLease(src,'return') then return 'rejected' end
        local before,destination=position(p),position(tp);if not before or not destination or type(SetEntityCoords)~='function' then return 'rejected' end
        lease.kind='return';lease.target=src;lease.targetSession=c.session;lease.ped=p;lease.pos=before;lease.expires=GetGameTimer()+30000;leases[id]=lease
        safe(SetEntityCoords,p,destination.x,destination.y,destination.z,false,false,false,false);return near(position(p),destination) and 'observed' or 'unknown'
    elseif op=='freeze' then
        if target==src or occupied(tp) or safe(IsEntityPositionFrozen,tp)~=false or type(FreezeEntityPosition)~='function' then return 'rejected' end
        lease.kind='freeze';leases[id]=lease;safe(FreezeEntityPosition,tp,true);return safe(IsEntityPositionFrozen,tp)==true and 'observed' or 'unknown'
    elseif op=='revive' then
        return NVGameplay and NVGameplay.revive(target) or 'rejected'
    elseif op=='heal' then
        local health=safe(GetEntityHealth,tp);local max=safe(GetEntityMaxHealth,tp)
        if type(health)~='number' or health<=0 or type(max)~='number' or max<health or max>1000 or type(SetEntityHealth)~='function' then return 'rejected' end
        safe(SetEntityHealth,tp,max);return safe(GetEntityHealth,tp)==max and 'observed' or 'unknown'
    elseif op=='vehicle_lock' or op=='vehicle_unlock' then
        local v=occupied(p);local before=v and safe(GetVehicleDoorLockStatus,v);local net=v and safe(NetworkGetNetworkIdFromEntity,v)
        if not v or not net or net<=0 or safe(NetworkGetEntityOwner,v)~=src or safe(GetEntityRoutingBucket,v)~=bucket or type(before)~='number' or before<0 or before>10 or type(SetVehicleDoorsLocked)~='function' then return 'rejected' end
        lease.kind='vehicle';lease.target=src;lease.targetSession=c.session;lease.ped=p;lease.vehicle=v;lease.net=net;lease.before=before;lease.applied=op=='vehicle_lock' and 2 or 1;leases[id]=lease
        safe(SetVehicleDoorsLocked,v,lease.applied);return safe(GetVehicleDoorLockStatus,v)==lease.applied and 'observed' or 'unknown'
    elseif op=='spectate' or op=='noclip' then
        if occupied(p) or hasLease(src,'client') or (op=='spectate' and target==src) then return 'rejected' end
        lease.kind='client';leases[id]=lease;TriggerClientEvent('nodeveyr:admin:localEffect',src,id,op,target,15000);return 'dispatched'
    end
    return 'rejected'
end
local native={teleport=true,bring=true,bring_return=true,['return']=true,freeze=true,unfreeze=true,heal=true,revive=true,revive_all=true,world_set=true,spectate=true,noclip=true,vehicle_lock=true,vehicle_unlock=true}
local allowed={check=true,pair=true,roster=true,resources=true,status=true,world_detail=true,profile=true,moderate=true,note=true,duty=true,cases=true,case_detail=true,case_claim=true,case_close=true,staff_chat=true,announcements=true,announce=true,staff_status=true,['resource.start']=true,['resource.stop']=true,['resource.restart']=true,['resource.refresh']=true}
for k in pairs(native) do allowed[k]=true end
RegisterNetEvent('nodeveyr:admin:open',function(context)
    local src=tonumber(source);if not src or type(context)~='number' or context<1 or context>2147483647 or context%1~=0 then return end
    local s=session(src);if not s then send(src,context,0,{status='unavailable'});return end
    local now=GetGameTimer();if openedAt[src] and now-openedAt[src]<800 then return end;openedAt[src]=now
    local count=0;for _ in pairs(contexts)do count=count+1 end;if count>=128 and not contexts[src] then send(src,context,0,{status='busy'});return end
    local old=contexts[src];if old then if context<=old.id then return end;close(src,old) end
    local c={id=context,session=s,lastSeq=0,last=GetGameTimer()-500,busy=false,checked=GetGameTimer()};contexts[src]=c
    authority(src,s,'check',nil,{},function(r)if contexts[src]~=c or not same(src,s) then return end;if r and r.capabilities and NVGameplay then for k,v in pairs(NVGameplay.capabilities()) do r.capabilities[k]=v end end;c.authorized=r and r.status=='authorized' or false;c.checked=GetGameTimer();send(src,context,0,r or {status='pair_required'})end)
end)
RegisterNetEvent('nodeveyr:admin:close',function(context)local src=tonumber(source);local c=src and contexts[src];if c and c.id==context then close(src,c) end end)
RegisterNetEvent('nodeveyr:admin:cancel',function(context,seq)local src=tonumber(source);local c=src and contexts[src];if c and c.id==context and c.lastSeq==seq then close(src,c) end end)
RegisterNetEvent('nodeveyr:admin:request',function(context,seq,op,target,args)
    local src=tonumber(source);local c=src and contexts[src]
    if not c or c.id~=context or not same(src,c.session) or type(seq)~='number' or seq%1~=0 or seq<=c.lastSeq or seq>2147483647 then return end
    if type(op)~='string' or not allowed[op] or type(args)~='table' or (target~=nil and (type(target)~='string' or #target>128)) then send(src,context,seq,{status='rejected'});return end
    local ok,payload=pcall(json.encode,args);if not ok or #payload>4096 then send(src,context,seq,{status='rejected'});return end
    c.lastSeq=seq;if c.busy or GetGameTimer()-c.last<200 or (not c.authorized and op~='pair' and op~='check') then send(src,context,seq,{status='rejected'});return end
    c.last=GetGameTimer();c.busy=true
    authority(src,c.session,op,target,args,function(r)
        if contexts[src]~=c or not same(src,c.session) then return end;c.busy=false
        if not r then send(src,context,seq,{status='denied_or_unavailable'});if op=='check' then close(src,c) end;return end
        if r.capabilities and NVGameplay then for k,v in pairs(NVGameplay.capabilities()) do r.capabilities[k]=v end end
        if op=='pair' or op=='check' then c.authorized=r.status=='paired' or r.status=='authorized';c.checked=GetGameTimer() end
        if native[op] and r.status=='authorized' then
            c.busy=true;local state=apply(src,c,op,args,r);authority(src,c.session,'receipt',nil,{id=r.id,state=state},function(ack)if contexts[src]==c then c.busy=false;send(src,context,seq,{status=ack and state or 'unknown',id=r.id})end end)
        else send(src,context,seq,r) end
    end)
end)
AddEventHandler('playerDropped',function()local src=tonumber(source);if src then openedAt[src]=nil;if contexts[src] then close(src,contexts[src]) end;release(src) end end)
AddEventHandler('onResourceStop',function(name)if name==GetCurrentResourceName() or name=='nodeveyr_bridge' then if NVGameplay then NVGameplay.clear() end;local ids={};for src in pairs(contexts)do ids[#ids+1]=src end;for _,src in ipairs(ids)do close(src,contexts[src]);TriggerClientEvent('nodeveyr:admin:forceClose',src) end end end)
CreateThread(function()while true do Wait(1000);local now=GetGameTimer();for id,l in pairs(leases) do if now>=l.expires or not same(l.actor,l.actorSession) or not same(l.target,l.targetSession) or actorBucket(l.actor)~=l.bucket or actorBucket(l.target)~=l.bucket then restore(id) end end;for src,c in pairs(contexts) do if not same(src,c.session) or now-c.checked>(c.authorized and 7000 or 120000) then close(src,c);TriggerClientEvent('nodeveyr:admin:forceClose',src) elseif c.authorized and now-c.checked>=2500 and not c.busy then c.checked=now;authority(src,c.session,'check',nil,{},function(r)if contexts[src]~=c then return end;if r and r.capabilities and NVGameplay then for k,v in pairs(NVGameplay.capabilities()) do r.capabilities[k]=v end end;if not r or r.status~='authorized' then close(src,c);TriggerClientEvent('nodeveyr:admin:forceClose',src) elseif not r.capabilities or not r.capabilities.gameplay then release(src);TriggerClientEvent('nodeveyr:admin:capabilities',src,r.capabilities) else TriggerClientEvent('nodeveyr:admin:capabilities',src,r.capabilities) end end)end end end end)

if NVGameplay then CreateThread(function()while true do Wait(2000);NVGameplay.tick()end end) end
