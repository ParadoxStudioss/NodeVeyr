local handlers={};local revived,clock,weather,blackout,cleared=0,0,'',false,0;local dead=true;local now=1000;local thread
function RegisterNetEvent(n,f)handlers[n]=f end
function AddEventHandler(n,f)handlers[n]=f end
function PlayerPedId()return 1 end
function DoesEntityExist()return true end
function IsEntityDead()return dead end
function GetEntityCoords()return {x=1,y=2,z=3}end
function GetEntityHeading()return 90 end
function NetworkResurrectLocalPlayer()revived=revived+1;dead=false end
function SetEntityHealth()end
function GetEntityMaxHealth()return 200 end
function ClearPedTasksImmediately()end
function NetworkOverrideClockTime(h,m)clock=h*60+m end
function SetWeatherTypeOvertimePersist(w)weather=w end
function SetArtificialLightsState(b)blackout=b end
function NetworkClearClockTimeOverride()cleared=cleared+1 end
function ClearOverrideWeather()end
function ClearWeatherTypePersist()end
function GetGameTimer()return now end
function GetCurrentResourceName()return 'nodeveyr_admin'end
function CreateThread(f)thread=coroutine.create(f)end
function Wait()coroutine.yield()end
dofile('game/nodeveyr_admin/gameplay-client.lua');source=1;handlers['nodeveyr:admin:revive']();assert(revived==0);source=65535;handlers['nodeveyr:admin:revive']();assert(revived==1);handlers['nodeveyr:admin:revive']();assert(revived==1)
local world={hour=9,minute=15,weather='RAIN',blackout=true};source=1;handlers['nodeveyr:admin:world'](world);assert(clock==0);source=65535;handlers['nodeveyr:admin:world'](world);assert(clock==555 and weather=='RAIN' and blackout);assert(coroutine.resume(thread));now=9000;assert(coroutine.resume(thread));assert(cleared==1 and not blackout);handlers['nodeveyr:admin:world'](world);handlers.onClientResourceStop('nodeveyr_bridge');assert(cleared==2 and not blackout)
print('world and revival client fixture: server-origin only, idempotent resurrection, watchdog and cleanup PASS')
