-- Client-local effects are delivered only from the server. No client acknowledgment is proof.
local world,lastWeather,received=nil,nil,0
local types={EXTRASUNNY=true,CLEAR=true,NEUTRAL=true,SMOG=true,FOGGY=true,OVERCAST=true,CLOUDS=true,CLEARING=true,RAIN=true,THUNDER=true,SNOW=true,BLIZZARD=true,SNOWLIGHT=true,XMAS=true,HALLOWEEN=true}
local function clear()
    if not world then return end;world=nil;lastWeather=nil
    pcall(NetworkClearClockTimeOverride);pcall(ClearOverrideWeather);pcall(ClearWeatherTypePersist);pcall(SetArtificialLightsState,false)
end
RegisterNetEvent('nodeveyr:admin:revive',function()
    if source~=65535 then return end
    local p=PlayerPedId();if not DoesEntityExist(p) or not IsEntityDead(p) then return end
    local pos=GetEntityCoords(p);NetworkResurrectLocalPlayer(pos.x,pos.y,pos.z,GetEntityHeading(p),true,false);local current=PlayerPedId();SetEntityHealth(current,GetEntityMaxHealth(current));ClearPedTasksImmediately(current)
end)
RegisterNetEvent('nodeveyr:admin:world',function(s)
    if source~=65535 then return end
    if s==false then clear();return end
    if type(s)~='table' or not types[s.weather] or type(s.hour)~='number' or s.hour%1~=0 or s.hour<0 or s.hour>23 or type(s.minute)~='number' or s.minute%1~=0 or s.minute<0 or s.minute>59 or type(s.blackout)~='boolean' then return end
    world=s;received=GetGameTimer();NetworkOverrideClockTime(s.hour,s.minute,0)
    if lastWeather~=s.weather then SetWeatherTypeOvertimePersist(s.weather,10.0);lastWeather=s.weather end
    SetArtificialLightsState(s.blackout)
end)
CreateThread(function()while true do Wait(1000);if world and GetGameTimer()-received>7000 then clear() end end end)
AddEventHandler('onClientResourceStop',function(n)if n==GetCurrentResourceName() or n=='nodeveyr_bridge' then clear()end end)
