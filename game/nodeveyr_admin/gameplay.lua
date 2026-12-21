-- Server-only typed adapters. No arbitrary event/export names from clients.
NVGameplay={}
local G=NVGameplay
local types={EXTRASUNNY=true,CLEAR=true,NEUTRAL=true,SMOG=true,FOGGY=true,OVERCAST=true,CLOUDS=true,CLEARING=true,RAIN=true,THUNDER=true,SNOW=true,BLIZZARD=true,SNOWLIGHT=true,XMAS=true,HALLOWEEN=true}
local function safe(fn,...) if type(fn)~='function' then return nil end;local ok,v=pcall(fn,...);if ok then return v end end
local function active(n) return GetResourceState(n)=='started' end
local function pinned(n,key) local v=GetConvar(key,'');return v~='' and active(n) and GetResourceMetadata(n,'version',0)==v end
local medical={esx={core='es_extended',resource='esx_ambulancejob'},qbcore={core='qb-core',resource='qb-ambulancejob'},qbox={core='qbx_core',resource='qbx_medical'}}
function G.medical()
    if GetConvar('nodeveyr_revive_write','0')~='1' then return nil end
    local mode=GetConvar('nodeveyr_framework','auto');local count=0;local detected
    for k,m in pairs(medical) do if active(m.core) then count=count+1;detected=k end end
    if count>1 then return nil end
    if mode=='auto' then mode=detected or 'standalone' end
    if mode=='standalone' then if count==0 and not active('esx_ambulancejob') and not active('qb-ambulancejob') and not active('qbx_medical') then return mode end;return nil end
    if mode=='custom' then local n=GetConvar('nodeveyr_adapter_resource','');if n~='' and pinned(n,'nodeveyr_medical_version') then return mode,n end;return nil end
    local m=medical[mode];if m and detected==mode and pinned(m.core,'nodeveyr_adapter_version') and pinned(m.resource,'nodeveyr_medical_version') then return mode,m.resource end
end
function G.revive(target)
    local mode,resource=G.medical();if not mode then return 'rejected' end
    if mode=='standalone' then local p=safe(GetPlayerPed,tostring(target));if not p or p==0 or safe(DoesEntityExist,p)~=true then return 'rejected' end;local hp=safe(GetEntityHealth,p);if type(hp)~='number' or hp>0 then return 'rejected' end;TriggerClientEvent('nodeveyr:admin:revive',target);return 'dispatched' end
    if mode=='esx' then TriggerClientEvent('esx_ambulancejob:revive',target);return 'dispatched' end
    if mode=='qbcore' then TriggerClientEvent('hospital:client:Revive',target);return 'dispatched' end
    local ok,result=pcall(function() if mode=='qbox' then exports.qbx_medical:Revive(target);return true end;return exports[resource]:NodeVeyrRevive(target) end)
    return ok and result==true and 'dispatched' or 'unknown'
end
local state=nil;local started=0;local changed=0
local conflicts={'qb-weathersync','vSync','vsync','cd_easytime','Renewed-Weathersync','qbx_weathersync','esx_weathersync','weathersync'}
local function worldMode()
    local mode=GetConvar('nodeveyr_weather_authority','off');if mode~='standalone' and mode~='qb-weathersync' then return nil end
    for _,n in ipairs(conflicts) do if active(n) and n~=mode then return nil end end
    if mode=='qb-weathersync' and not pinned(mode,'nodeveyr_weather_version') then return nil end
    return mode
end
local function integer(v,max) return type(v)=='number' and v>=0 and v<=max and v%1==0 end
local function valid(a) return type(a)=='table' and integer(a.hour,23) and integer(a.minute,59) and types[a.weather]==true and type(a.freezeTime)=='boolean' and type(a.freezeWeather)=='boolean' and type(a.blackout)=='boolean' end
local function clear() if state then state=nil;TriggerClientEvent('nodeveyr:admin:world',-1,false) end end
local function projection(now)
    local elapsed=math.max(0,now-started);local minute=(state.hour*60+state.minute+(state.freezeTime and 0 or math.floor(elapsed/2000)))%1440
    return {hour=math.floor(minute/60),minute=minute%60,weather=state.weather,blackout=state.blackout,freezeTime=state.freezeTime,freezeWeather=state.freezeWeather}
end
function G.world(args)
    local mode=worldMode();if not mode or not valid(args) then return 'rejected' end
    if mode=='qb-weathersync' then
        clear();local ok,result=pcall(function() local w=exports['qb-weathersync'];if w:setTime(args.hour,args.minute)~=true then return false end;if w:setWeather(args.weather)~=true then return false end;w:setTimeFreeze(args.freezeTime);w:setDynamicWeather(not args.freezeWeather);w:setBlackout(args.blackout);return w:getTimeFreezeState()==args.freezeTime and w:getDynamicWeather()==not args.freezeWeather and w:getBlackoutState()==args.blackout and w:getWeatherState()==args.weather end)
        -- A multi-step provider update can partially apply. Never label that rejected or confirmed.
        return ok and result==true and 'dispatched' or 'unknown'
    end
    state={hour=args.hour,minute=args.minute,weather=args.weather,freezeTime=args.freezeTime,freezeWeather=args.freezeWeather,blackout=args.blackout};started=GetGameTimer();changed=started;TriggerClientEvent('nodeveyr:admin:world',-1,projection(started));return 'dispatched'
end
function G.capabilities() return {revival=G.medical()~=nil,worldControl=worldMode()~=nil,weatherAuthority=worldMode() or 'off'} end
local sequence={'CLEAR','CLOUDS','OVERCAST','RAIN','CLEARING','EXTRASUNNY'}
function G.tick()
    if not state then return end
    if worldMode()~='standalone' then clear();return end
    local now=GetGameTimer();if not state.freezeWeather and now-changed>=600000 then local i=0;for k,v in ipairs(sequence) do if v==state.weather then i=k end end;state.weather=sequence[i%#sequence+1];changed=now end
    TriggerClientEvent('nodeveyr:admin:world',-1,projection(now))
end
function G.clear() clear() end
