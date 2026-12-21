local callbacks,events,commands,timers,sent={},{},{},{},{}
local focus,dead,otherFocus=false,false,false
function RegisterCommand(n,f) commands[n]=f end
function RegisterKeyMapping() end
function RegisterNUICallback(n,f) callbacks[n]=f end
function RegisterNetEvent(n,f) events[n]=f end
function AddEventHandler(n,f) events[n]=f end
function SetNuiFocus(v) focus=v end
function SetNuiFocusKeepInput() end
function IsNuiFocused() return focus or otherFocus end
function IsEntityDead() return dead end
function PlayerPedId() return 1 end
function SendNUIMessage(m) sent[#sent+1]=m end
function TriggerServerEvent(...) sent[#sent+1]={...} end
function SetTimeout(ms,f) timers[#timers+1]={ms=ms,f=f} end
function CreateThread(f) end
function GetCurrentResourceName() return 'nodeveyr_admin' end
dofile('game/nodeveyr_admin/client.lua')
assert(not focus);otherFocus=true;commands.nodeveyr();assert(not focus);otherFocus=false
commands.nodeveyr();assert(focus);events['nodeveyr:admin:response'](1,0,{status='authorized'})
local results={};local function cb(r)results[#results+1]=r.status end
callbacks.request({context=1,op='roster'},cb);callbacks.request({context=1,op='roster'},cb);assert(results[1]=='busy')
events['nodeveyr:admin:response'](1,1,{status='ok'});events['nodeveyr:admin:response'](1,1,{status='again'});assert(#results==2 and results[2]=='ok')
callbacks.request({context=1,op='roster'},cb);timers[#timers].f();assert(not focus and results[3]=='timeout_unknown');events['nodeveyr:admin:response'](1,2,{status='late'});assert(#results==3)
commands.nodeveyr();assert(focus);callbacks.request({context=2,op='roster'},cb);events['nodeveyr:admin:forceClose']();assert(not focus and results[4]=='cancelled')
commands.nodeveyr();assert(focus);events.onClientResourceStop('nodeveyr_admin');assert(not focus)
dead=true;commands.nodeveyr();assert(not focus)
print('client focus, conflicting focus, callback replay, timeout, force close, resource stop PASS')
