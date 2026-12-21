local settings,states,versions,events={},{},{},{}
local now=1000
function GetConvar(k,d)return settings[k] or d end
function GetResourceState(n)return states[n] or 'missing' end
function GetResourceMetadata(n,k,i)return versions[n] end
function GetGameTimer()return now end
function GetPlayerPed(s)return tonumber(s)end
function DoesEntityExist(p)return p==7 end
function GetEntityHealth()return 0 end
function TriggerClientEvent(n,s,data)events[#events+1]={n=n,s=s,data=data}end
local qb={}
function qb:setTime(h,m)self.hour=h;self.minute=m;return true end
function qb:setWeather(w)self.weather=w;return true end
function qb:setTimeFreeze(v)self.freeze=v end
function qb:setDynamicWeather(v)self.dynamic=v end
function qb:setBlackout(v)self.blackout=v end
function qb:getTimeFreezeState()return self.freeze end
function qb:getDynamicWeather()return self.dynamic end
function qb:getBlackoutState()return self.blackout end
function qb:getWeatherState()return self.weather end
local qbox,custom={},{}
function qbox:Revive(src) self.target=src end
function custom:NodeVeyrRevive(src)self.target=src;return true end
exports={['qb-weathersync']=qb,qbx_medical=qbox,custom_medical=custom}
dofile('game/nodeveyr_admin/gameplay.lua');local G=NVGameplay
assert(G.revive(7)=='rejected');settings.nodeveyr_revive_write='1';assert(G.revive(7)=='dispatched' and events[#events].n=='nodeveyr:admin:revive')
settings.nodeveyr_adapter_version='1';settings.nodeveyr_medical_version='2';states.es_extended='started';versions.es_extended='1';states.esx_ambulancejob='started';versions.esx_ambulancejob='2';assert(G.revive(7)=='dispatched' and events[#events].n=='esx_ambulancejob:revive');versions.esx_ambulancejob='3';assert(G.revive(7)=='rejected');states.es_extended=nil;states.esx_ambulancejob=nil
states['qb-core']='started';versions['qb-core']='1';states['qb-ambulancejob']='started';versions['qb-ambulancejob']='2';assert(G.revive(7)=='dispatched' and events[#events].n=='hospital:client:Revive');states.qbx_core='started';assert(G.revive(7)=='rejected');states['qb-core']=nil;states['qb-ambulancejob']=nil;versions.qbx_core='1';states.qbx_medical='started';versions.qbx_medical='2';assert(G.revive(7)=='dispatched' and qbox.target==7);states.qbx_core=nil;states.qbx_medical=nil
settings.nodeveyr_framework='custom';settings.nodeveyr_adapter_resource='custom_medical';states.custom_medical='started';versions.custom_medical='2';assert(G.revive(7)=='dispatched' and custom.target==7)
local world={hour=23,minute=59,weather='CLEAR',freezeTime=false,freezeWeather=true,blackout=true};assert(G.world(world)=='rejected');settings.nodeveyr_weather_authority='standalone';assert(G.world(world)=='dispatched');assert(events[#events].data.hour==23 and events[#events].data.blackout);now=now+2000;G.tick();assert(events[#events].data.hour==0 and events[#events].data.minute==0);world.freezeTime=true;world.freezeWeather=false;G.world(world);now=now+600000;G.tick();assert(events[#events].data.weather=='CLOUDS' and events[#events].data.hour==23);states['qb-weathersync']='started';G.tick();assert(events[#events].data==false);assert(G.world(world)=='rejected');settings.nodeveyr_weather_authority='qb-weathersync';settings.nodeveyr_weather_version='5';versions['qb-weathersync']='5';assert(G.world(world)=='dispatched' and qb.hour==23 and qb.dynamic==true);world.hour=24;assert(G.world(world)=='rejected');world.hour=1;states.vSync='started';assert(G.world(world)=='rejected');states.vSync=nil;qb.setWeather=function()error('fixture partial failure')end;assert(G.world(world)=='unknown')
print('revival and weather adapters: disabled, pinned, conflict, custom, rollover, freeze, transition, partial failure PASS')
