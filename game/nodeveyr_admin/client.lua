local context,seq=0,0
local opened=false
local statusReceived=false
local pending={}
local effect
local function stopEffect()
    local e=effect;effect=nil;if not e then return end
    if e.op=='spectate' then pcall(NetworkSetInSpectatorMode,false,e.targetPed or e.ped) end
    if e.op=='noclip' and DoesEntityExist(e.ped) and PlayerPedId()==e.ped then pcall(SetEntityCollision,e.ped,not e.collisionDisabled,true);pcall(FreezeEntityPosition,e.ped,e.frozen);if e.pos then pcall(SetEntityCoordsNoOffset,e.ped,e.pos.x,e.pos.y,e.pos.z,false,false,false) end end
end
local function close(notify)
    if not opened then stopEffect();return end
    opened=false;stopEffect();SetNuiFocus(false,false);SetNuiFocusKeepInput(false);SendNUIMessage({type='close'})
    for id,cb in pairs(pending) do pending[id]=nil;cb({status='cancelled'}) end
    if notify then TriggerServerEvent('nodeveyr:admin:close',context) end
end
local function open()
    if opened then close(true);return end
    if IsNuiFocused() or IsEntityDead(PlayerPedId()) then return end
    context=context+1;seq=0;opened=true;statusReceived=false;SetNuiFocus(true,true);SetNuiFocusKeepInput(false);SendNUIMessage({type='open',context=context});TriggerServerEvent('nodeveyr:admin:open',context)
    local c=context;SetTimeout(3000,function()if opened and context==c and not statusReceived then SendNUIMessage({type='status',data={status='pair_required'}}) end end)
end
RegisterCommand('nodeveyr',open,false)
RegisterKeyMapping('nodeveyr','NodeVeyr administration','keyboard','F10')
RegisterNUICallback('close',function(_,cb)cb({status='closed'});close(true)end)
RegisterNUICallback('request',function(data,cb)
    if not opened or type(data)~='table' or data.context~=context or type(data.op)~='string' or #data.op>32 then cb({status='rejected'});return end
    if next(pending) then cb({status='busy'});return end
    seq=seq+1;local id,c=seq,context;pending[id]=cb
    TriggerServerEvent('nodeveyr:admin:request',context,id,data.op,data.target,data.args or {})
    SetTimeout(4500,function()local callback=pending[id];if opened and context==c and callback then pending[id]=nil;callback({status='timeout_unknown'});TriggerServerEvent('nodeveyr:admin:cancel',c,id);close(false) end end)
end)
RegisterNetEvent('nodeveyr:admin:response',function(c,id,data)
    if not opened or context~=c or type(data)~='table' then return end
    if id==0 then statusReceived=true;SendNUIMessage({type='status',data=data});return end
    local cb=pending[id];if cb then pending[id]=nil;cb(data) end
end)
RegisterNetEvent('nodeveyr:admin:forceClose',function()close(false)end)
RegisterNetEvent('nodeveyr:admin:capabilities',function(caps)if opened then if not caps or not caps.gameplay then stopEffect() end;SendNUIMessage({type='capabilities',data=caps})end end)
RegisterNetEvent('nodeveyr:admin:localStop',function(id)if effect and effect.id==id then stopEffect()end end)
RegisterNetEvent('nodeveyr:admin:localEffect',function(id,op,target,ttl)
    if not opened or type(id)~='string' or type(ttl)~='number' or ttl<1 or ttl>15000 then return end
    stopEffect();local p=PlayerPedId();if IsEntityDead(p) or IsPedInAnyVehicle(p,false) then return end
    if op=='spectate' then local player=GetPlayerFromServerId(target);if player<0 then return end;local tp=GetPlayerPed(player);if tp==0 or not DoesEntityExist(tp) then return end;NetworkSetInSpectatorMode(true,tp);effect={id=id,op=op,ped=p,targetPed=tp,untilAt=GetGameTimer()+ttl}
    elseif op=='noclip' and type(GetEntityCollisionDisabled)=='function' and type(IsEntityPositionFrozen)=='function' then
        local disabled=GetEntityCollisionDisabled(p);local frozen=IsEntityPositionFrozen(p);if type(disabled)~='boolean' or type(frozen)~='boolean' then return end
        effect={id=id,op=op,ped=p,collisionDisabled=disabled,frozen=frozen,pos=GetEntityCoords(p),untilAt=GetGameTimer()+ttl};SetEntityCollision(p,false,false);FreezeEntityPosition(p,true)
        -- Release the cursor for movement; reopening/closing or timeout restores state.
        SetNuiFocus(false,false);SetNuiFocusKeepInput(false);SendNUIMessage({type='movement'})
    end
end)
AddEventHandler('onClientResourceStop',function(name)if name==GetCurrentResourceName() or name=='nodeveyr_bridge' then close(false)end end)
CreateThread(function()while true do
    if effect and effect.op=='noclip' then Wait(0);local e=effect;local p=PlayerPedId();if p==e.ped and not IsEntityDead(p) and GetGameTimer()<e.untilAt then local pos=GetEntityCoords(p);local heading=math.rad(GetGameplayCamRot(2).z);local dt=math.min(GetFrameTime(),0.05)*6;local dx,dy,dz=0,0,0;if IsControlPressed(0,32) then dx=dx-math.sin(heading)*dt;dy=dy+math.cos(heading)*dt end;if IsControlPressed(0,33) then dx=dx+math.sin(heading)*dt;dy=dy-math.cos(heading)*dt end;if IsControlPressed(0,22) then dz=dt end;if IsControlPressed(0,36) then dz=-dt end;local x,y,z=pos.x+dx,pos.y+dy,pos.z+dz;if math.abs(x)<10000 and math.abs(y)<10000 and z>-500 and z<2500 then SetEntityCoordsNoOffset(p,x,y,z,false,false,false) end else stopEffect();close(true)end
    else Wait(opened and 250 or 1000);if effect and (GetGameTimer()>=effect.untilAt or IsEntityDead(PlayerPedId()) or PlayerPedId()~=effect.ped) then stopEffect()end;if opened and (IsEntityDead(PlayerPedId()) or not IsNuiFocused()) then close(true) end end
end end)
