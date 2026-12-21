-- Local simulation of the actual Bridge program. No FXServer client, license or network required.
-- Run from project root: lua5.4 tests/stage-04-bridge.lua
local handlers, threads, snapshots = {}, {}, {}
local clock, playerSource, playerSerial = 100, '7', 1
local frameworkSchema, frameworkChoice, frameworkResource, frameworkVersion = nil, "auto", nil, nil
local worldSchema,worldFlags,worldCommitAllow=nil,{},true
local resources = {mapmanager='started', fixture='started', dependent='stopped'}
local commands, kicks, warnings = {}, {}, {}
local admissionAllow, admissionStatus, admissionCallback, admissionTimers = true, 200, nil, {}
local deferAdmission = false
SetTimeout = function(_,fn) admissionTimers[#admissionTimers+1]=fn end
TriggerClientEvent = function(event,target,data) warnings[#warnings+1]={event,target,data} end
local encoded, decoded, replyAction, pendingCallback, maintenanceReply
local dropImmediately = true
local deferStop = false
local currentIdentity = string.rep('a',40)
GetConvarInt = function() return 12345 end
GetConvar = function(key, default) if key=='nodeveyr_bridge_credential' then return string.rep('a',43) end if key=='nodeveyr_framework' then return frameworkChoice end return worldFlags[key] or default end
GetGameTimer = function() return clock end
GetPlayers = function() return playerSource and {playerSource} or {} end
GetPlayerName = function() return 'Synthetic Alpha' end
GetPlayerIdentifierByType = function() return 'license:' .. currentIdentity end
GetNumResources = function() return frameworkResource and 4 or 3 end
GetResourceByFindIndex = function(i) return ({'mapmanager','fixture','dependent',frameworkResource})[i+1] end
GetResourceState = function(name) return resources[name] or 'missing' end
GetResourcePath = function(name) return '/fixture/resources/'..name end
GetNumResourceMetadata = function(name, key) return name == 'dependent' and key == 'dependency' and 1 or 0 end
GetResourceMetadata = function(name,key) if key=='version' then return frameworkVersion end return 'fixture' end
AddEventHandler = function(name, fn) handlers[name] = fn end
CreateThread = function(fn) threads[#threads+1] = coroutine.create(fn) end
Wait = function() coroutine.yield() end
local function dropped()
    source=tonumber(playerSource); playerSource=nil; handlers.playerDropped(); source=nil
end
DropPlayer = function(value)
    kicks[#kicks+1] = value
    if dropImmediately then dropped() end
end
StopResource = function(name) commands[#commands+1]='stop:'..name; resources[name]=deferStop and 'stopping' or 'stopped'; handlers.onResourceStop(name); return true end
StartResource = function(name) commands[#commands+1]='start:'..name; resources[name]='started'; handlers.onResourceStart(name); return true end
ExecuteCommand = function(cmd) commands[#commands+1]=cmd end
json = {encode=function(data) encoded=data; return 'encoded' end, decode=function() return decoded end}
PerformHttpRequest = function(url, callback)
    local frame = encoded
    if url:match('/world%-commit$') then decoded={allow=worldCommitAllow};callback(200,'response')
    elseif url:match('/admission$') then
        decoded={allow=admissionAllow}; if deferAdmission then admissionCallback=callback else callback(admissionStatus,'response') end
    elseif url:match('/hello$') then
        decoded={version=1,capability='operations.v1',boot='fixture',lease='lease',ack=0,maintenance=maintenanceReply,frameworkSchema=frameworkSchema,worldSchema=worldSchema}
        callback(200,'response')
    else
        snapshots[#snapshots+1]=frame
        decoded={version=1,boot='fixture',lease='lease',ack=frame.sequence,action=replyAction,maintenance=maintenanceReply}
        replyAction=nil
        if pendingCallback == true then pendingCallback=callback else callback(200,'response') end
    end
end
assert(loadfile('internal/fxserver/bridge/server.lua'))()
local thread = assert(threads[1])
local function tick()
    clock=clock+1000
    local ok,err=coroutine.resume(thread); assert(ok,err)
end
local function command(id,effect,fields)
    local a={id=id,effect=effect,expires=os.time()+8}
    for k,v in pairs(fields or {}) do a[k]=v end
    replyAction=a
end
local function last() return snapshots[#snapshots] end
local function resource(name)
    for _,r in ipairs(last().resources) do if r.name==name then return r end end
end
local function expect(id,state)
    local result=last().result
    assert(result and result.id==id and result.state==state, 'expected '..id..' '..state)
end

tick(); tick() -- hello, roster
assert(last().sessions[1].source==7 and last().sessions[1].serial==1)
-- A stale source ID has been replaced before delivery. No native action may target it.
dropped(); playerSource='7'; source=7; handlers.playerJoining(); source=nil
command('stale','player.kick',{source=7,serial=1}); tick(); tick(); expect('stale','rejected'); assert(#kicks==0)
local serial=last().sessions[1].serial; assert(serial>1)
command('kick','player.kick',{source=7,serial=serial}); tick(); tick(); expect('kick','confirmed'); assert(#kicks==1)
-- A delayed response must not apply a kick after the freshness window.
playerSource='7'; source=7; handlers.playerJoining(); source=nil; tick()
serial=last().sessions[1].serial
command('late','player.kick',{source=7,serial=serial}); pendingCallback=true; tick(); clock=clock+3000
local callback=pendingCallback; pendingCallback=nil; callback(200,'response'); tick(); expect('late','unknown'); assert(#kicks==1)
-- A source with a changed observed license cannot inherit a queued action even if lifecycle events were missed.
serial=last().sessions[1].serial; currentIdentity=string.rep('b',40)
command('changed-identity','player.kick',{source=7,serial=serial}); tick(); tick(); expect('changed-identity','rejected'); assert(#kicks==1)
assert(last().sessions[1].serial>serial)
-- Protected, dependent and stale resources all fail before the native call.
command('protected','resource.stop',{target='mapmanager',serial=resource('mapmanager').serial}); tick(); tick(); expect('protected','rejected')
resources.dependent='started'; handlers.onResourceStart('dependent'); tick()
command('dependent','resource.stop',{target='fixture',serial=resource('fixture').serial}); tick(); tick(); expect('dependent','rejected'); assert(#commands==0)
resources.dependent='stopped'; handlers.onResourceStop('dependent'); tick()
local old=resource('fixture').serial; handlers.onResourceStart('fixture')
command('stale-resource','resource.stop',{target='fixture',serial=old}); tick(); tick(); expect('stale-resource','rejected'); assert(#commands==0)
command('stop','resource.stop',{target='fixture',serial=resource('fixture').serial}); tick(); tick(); expect('stop','confirmed'); assert(resources.fixture=='stopped')
command('start','resource.start',{target='fixture',serial=resource('fixture').serial}); tick(); tick(); expect('start','confirmed'); assert(resources.fixture=='started')
command('restart','resource.restart',{target='fixture',serial=resource('fixture').serial}); tick(); tick(); tick(); expect('restart','confirmed'); assert(resources.fixture=='started')
deferStop=true
command('async-restart','resource.restart',{target='fixture',serial=resource('fixture').serial}); tick(); tick(); assert(resources.fixture=='stopping' and last().result==nil)
deferStop=false; resources.fixture='stopped'; handlers.onResourceStop('fixture'); tick(); assert(resources.fixture=='started' and last().result==nil); tick(); expect('async-restart','confirmed')
command('refresh','resource.refresh'); tick(); tick(); expect('refresh','unknown'); assert(commands[#commands]=='refresh')
print('PASS: Lua source reuse, kick, delayed response, protected/dependent/stale resource, stop/start/restart, refresh receipt semantics')

-- New maintenance protocol: observe actual connecting events, acknowledge a
-- gate only after receiving it, cancel new connections, and reopen on release.
local function connect(src)
 local outcome={deferred=false,completed=false};source=src;handlers.playerConnecting('fixture',function(reason) outcome.reason=reason end,{defer=function() outcome.deferred=true end,done=function(reason) outcome.completed=true;outcome.reason=reason end});source=nil
 local c=threads[#threads];if outcome.deferred then local ok,err=coroutine.resume(c);assert(ok,err);ok,err=coroutine.resume(c);assert(ok,err) end
 return outcome
end
local join=connect(101);assert(join.completed and not join.reason)
tick(); assert(last().pendingAdmissions==1)
maintenanceReply=string.rep('m',43); tick(); tick(); assert(last().maintenanceAck==maintenanceReply)
local denied=false; CancelEvent=function() denied=true end
source=102; handlers.playerConnecting('fixture',function(reason) assert(reason:find('maintenance')) end,{}); source=nil
assert(denied); tick(); assert(last().pendingAdmissions==1)
source=101; handlers.playerDropped(); source=nil; tick(); assert(last().pendingAdmissions==0)
maintenanceReply=nil; tick(); tick(); assert(last().maintenanceAck=='')
local reopened=connect(103);assert(reopened.completed and not reopened.reason)
tick(); assert(last().pendingAdmissions==1)
source=103; handlers.playerDropped(); source=nil
print('PASS: maintenance acknowledgement, pending admission, denied new admission, drain and reopening')

-- Stage 7: a warning is notification dispatch, not acknowledged receipt.
local serial=last().sessions[1].serial
command('warn','player.warn',{source=7,serial=serial,reason='Synthetic warning'}); tick();tick();expect('warn','notified');assert(#warnings==1 and warnings[1][2]==7)
command('wrong-warn','player.warn',{source=7,serial=serial-1,reason='Synthetic warning'});tick();tick();expect('wrong-warn','rejected');assert(#warnings==1)
admissionAllow=false;local blocked=connect(104);assert(blocked.completed and blocked.reason)
admissionAllow=true;admissionStatus=503;local outage=connect(105);assert(outage.completed and outage.reason)
admissionStatus=200;deferAdmission=true;local delayed=connect(106);assert(not delayed.completed);admissionTimers[#admissionTimers]();assert(delayed.completed and delayed.reason);decoded={allow=true};admissionCallback(200,'response');assert(delayed.reason);deferAdmission=false
print('PASS: Stage 7 bounded admission, denied/outage/timeout, stale warning and dispatched warning receipt')

-- Stage 9 optional discovery: old Core does not negotiate it; reload creates a new lease.
tick(); assert(last().framework==nil)
frameworkSchema=1;frameworkResource='es_extended';resources.es_extended='started';frameworkVersion='1.2.3'
-- Reinitialize the resource in the fixture, preserving the existing native stubs.
assert(loadfile('internal/fxserver/bridge/server.lua'))()
thread=threads[#threads];tick();tick();assert(last().framework.schema==1 and last().framework.selection=='auto');assert(last().framework.versions.esx=='1.2.3')
frameworkChoice='qbox';frameworkVersion='unsafe\ntext';tick();assert(last().framework.selection=='qbox' and last().framework.versions==nil)
frameworkChoice='unrecognized';tick();assert(last().framework.selection=='invalid')
print('PASS: Stage 9 negotiated discovery, old Core compatibility, bounded version metadata and selection')

-- Stage 9 optional world/adapter fixture; no real player or provider is used.
worldSchema=1;frameworkChoice='qbcore';frameworkResource='qb-core';resources['qb-core']='started';frameworkVersion='1.2.3'
worldFlags={nodeveyr_adapter_version='1.2.3',nodeveyr_world_read='1',nodeveyr_character_read='1',nodeveyr_inventory_read='1',nodeveyr_economy_read='1',nodeveyr_duty_write='1'}
local pdata={source=7,citizenid='fixture-character',job={name='police',onduty=false},items={{name='water',amount=2}},money={cash=100}}
local dutyCalls=0;local player={PlayerData=pdata,Functions={SetJobDuty=function(on) dutyCalls=dutyCalls+1;pdata.job.onduty=on end}}
exports={['qb-core']={GetCoreObject=function() return {Functions={GetPlayer=function() return player end}} end}}
GetPlayerPing=function() return 42 end;GetPlayerPed=function()return 10 end;DoesEntityExist=function() return true end
GetEntityCoords=function() return {x=120,y=240,z=20} end;GetPlayerRoutingBucket=function()return 3 end
GetVehiclePedIsIn=function()return 11 end;GetEntityModel=function()return 42 end;NetworkGetNetworkIdFromEntity=function()return 9 end;NetworkGetEntityOwner=function()return 7 end
local invoker='qb-core';GetInvokingResource=function()return invoker end
assert(loadfile('internal/fxserver/bridge/server.lua'))();thread=threads[#threads];tick();tick()
local function wr() assert(last().world and last().world.rows and last().world.rows[1]);return last().world.rows[1] end
assert(wr().position.x==120 and wr().vehicle.networkId==9 and wr().ping==42)
assert(wr().character.character=='fixture-character' and wr().character.inventory.total==1 and wr().character.balances.cash==100)
local function duty(id,expected,desired) local r=wr();command(id,'framework.duty',{source=r.source,serial=r.serial,characterSerial=r.character.characterSerial,resourceSerial=r.character.resourceSerial,job='police',expectedDuty=expected,duty=desired}) end
worldCommitAllow=false;duty('duty-denied','off','on');tick();tick();expect('duty-denied','rejected');assert(dutyCalls==0)
worldCommitAllow=true;duty('duty-allowed','off','on');tick();tick();expect('duty-allowed','confirmed');assert(dutyCalls==1 and pdata.job.onduty)
local prior=wr().character.characterSerial;pdata.citizenid='fixture-new-character';tick();assert(wr().character.characterSerial~=prior)
invoker='fixture';handlers['QBCore:Server:OnMoneyChange'](7,'cash',10,'add');tick();assert(last().world.events==nil)
invoker='qb-core';pdata.money.cash=130;handlers['QBCore:Server:OnMoneyChange'](7,'cash',30,'add');tick();assert(last().world.events[1].amount==30);tick();assert(last().world.events==nil)
worldFlags.nodeveyr_adapter_version='wrong';tick();assert(wr().character==nil)
worldFlags.nodeveyr_world_read='0';tick();assert(wr().position==nil and wr().vehicle==nil and wr().ping==42)
print('PASS: Stage 9 bounded world observation, QB adapter, character reuse, commit denial, reversible duty, source-attributed money event and privacy opt-out')
-- ESX and Qbox native exports and custom SDK fixture (read-only by default).
worldFlags.nodeveyr_adapter_version='1.2.3';worldFlags.nodeveyr_world_read='1';worldFlags.nodeveyr_duty_write='0'
frameworkChoice='esx';frameworkResource='es_extended';resources.es_extended='started'
local esxPlayer={getIdentifier=function()return 'esx-fixture' end,getJob=function()return {name='mechanic'} end,getInventory=function()return {{name='bread',count=3}} end,getAccounts=function()return {{name='bank',money=500}} end}
exports.es_extended={getSharedObject=function()return {GetPlayerFromId=function()return esxPlayer end}end};tick()
assert(wr().character.authority=='esx' and wr().character.inventory.items[1].count==3 and wr().character.balances.bank==500 and not wr().character.dutyWritable)
frameworkChoice='qbox';frameworkResource='qbx_core';resources.qbx_core='started';resources.ox_inventory='started'
exports.qbx_core={GetPlayer=function()return player end};exports.ox_inventory={GetInventoryItems=function()return {{name='water',count=4}} end};tick()
assert(wr().character.authority=='qbox' and wr().character.inventory.items[1].count==4 and not wr().character.dutyWritable)
frameworkChoice='custom';frameworkResource='fixture_adapter';resources.fixture_adapter='started';worldFlags.nodeveyr_adapter_resource='fixture_adapter'
exports.fixture_adapter={NodeVeyrReadV1=function(_,src)assert(src==7);return {schema=1,character='custom-fixture',job={name='driver'},items={{name='water',count=1}},balances={cash=2}} end};tick()
assert(wr().character.authority=='custom' and wr().character.job=='driver' and not wr().character.dutyWritable)
frameworkChoice='standalone';tick();assert(wr().character==nil and wr().position~=nil)
print('PASS: Stage 9 ESX/Qbox/custom getter fixtures, standalone isolation')
