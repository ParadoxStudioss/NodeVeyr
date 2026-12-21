local version = 1
local capability = 'operations.v1'
local port = GetConvarInt('nodeveyr_bridge_port', 0)
local credential = GetConvar('nodeveyr_bridge_credential', '')
if port < 1 or port > 65535 or #credential ~= 43 or credential:find('[^%w_%-]') then
    print('NodeVeyr Bridge has no valid local configuration')
    return
end

local endpoint = ('http://127.0.0.1:%d/v1/bridge'):format(port)
local headers = {['Content-Type'] = 'application/json', Authorization = 'Bearer ' .. credential}
local epoch = GetGameTimer()
local lease
local sequence = 1
local pending
local pendingMoneySequences={}
local inFlight = false
local delay = 0
local nextJoin = 0
local sessions = {}
local resourceVersions = {}
local nextResource = 0
local action
local result
-- A unique token is returned by the authenticated Core poll. It is only
-- acknowledged in a fresh observation after the admission gate is installed.
local maintenance = GetConvar('nodeveyr_maintenance_token', '')
if #maintenance ~= 43 or maintenance:find('[^%w_%-]') then maintenance = '' end
local pendingAdmissions = {}
local function pendingCount()
    local count = 0
    for _ in pairs(pendingAdmissions) do count = count + 1 end
    return count
end
local protected = {nodeveyr_bridge=true, nodeveyr_admin=true, monitor=true, mapmanager=true, chat=true, spawnmanager=true,
    ['basic-gamemode']=true, ['fivem-map-skater']=true, sessionmanager=true, hardcap=true,
    baseevents=true, rconlog=true, playernames=true}

local function validName(name)
    return type(name) == 'string' and #name <= 96 and name:match('^[%w_][%w_.%-]*$') ~= nil
end

local function invalidateResource(name)
    resourceVersions[name] = nil
end
AddEventHandler('onResourceStart', invalidateResource)
AddEventHandler('onResourceStop', invalidateResource)

local function inventory()
    local resources, present = {}, {}
    local count = GetNumResources()
    if count > 2048 then return nil end -- never present an incomplete dependency graph as complete
    for i = 0, count - 1 do
        local name = GetResourceByFindIndex(i)
        if not validName(name) or present[name] then return nil end
        present[name] = true
        local state = GetResourceState(name)
        if state ~= 'started' and state ~= 'starting' and state ~= 'stopped' and state ~= 'stopping' and state ~= 'uninitialized' then
            state = 'unknown'
        end
        local deps, constrained = {}, GetNumResourceMetadata(name, 'provide') > 0
        local depCount = GetNumResourceMetadata(name, 'dependency')
        if depCount > 64 then constrained = true end
        for j = 0, math.min(depCount, 64) - 1 do
            local dep = GetResourceMetadata(name, 'dependency', j)
            if validName(dep) then deps[#deps + 1] = dep else constrained = true end
        end
        table.sort(deps)
        local path = GetResourcePath(name) or ''
        local isProtected = protected[name] == true or path:find('system_resources', 1, true) ~= nil
        local signature = state .. '\0' .. table.concat(deps, '\0') .. tostring(constrained) .. '\0' .. path
        if name=='es_extended' or name=='qb-core' or name=='qbx_core' or name==GetConvar('nodeveyr_adapter_resource','') then
            local manifestVersion=GetResourceMetadata(name,'version',0)
            if type(manifestVersion)=='string' and #manifestVersion<=64 then signature=signature..'\0'..manifestVersion end
        end
        local version = resourceVersions[name]
        if not version or version.signature ~= signature then
            nextResource = nextResource + 1
            version = {signature=signature, serial=nextResource}
            resourceVersions[name] = version
        end
        resources[#resources + 1] = {name=name, serial=version.serial, state=state,
            dependencies=#deps > 0 and deps or nil, constraints=constrained, protected=isProtected}
    end
    for name in pairs(resourceVersions) do if not present[name] then resourceVersions[name] = nil end end
    return resources
end

-- Schema 1 reports detection only. Never infer player-data capabilities from a
-- resource name, version string or compatibility shim. No third-party export is
-- executed by this discovery poll; future adapter reads use separate scopes.
local function frameworkDiscovery(resources)
    local selection = GetConvar('nodeveyr_framework', 'auto')
    if selection ~= 'auto' and selection ~= 'standalone' and selection ~= 'esx' and selection ~= 'qbcore' and selection ~= 'qbox' and selection ~= 'custom' then
        selection = 'invalid'
    end
    local known = {es_extended='esx', ['qb-core']='qbcore', qbx_core='qbox'}
    local versions, count = {}, 0
    local custom = GetConvar('nodeveyr_adapter_resource', '')
    if lease and lease.worldSchema==1 and selection == 'custom' and validName(custom) and not known[custom] and not protected[custom] then known[custom] = 'custom' else custom = nil; if selection=='custom' then selection='invalid' end end
    for _, resource in ipairs(resources) do
        local id = known[resource.name]
        if id and resource.state == 'started' then
            local value = GetResourceMetadata(resource.name, 'version', 0)
            if type(value) == 'string' and #value <= 64 and value:match('^[%w][%w_.+%-]*$') then
                versions[id] = value; count = count + 1
            end
        end
    end
    return {schema=1, selection=selection, versions=count>0 and versions or nil, customResource=custom}
end

local function complete(id, state)
    result = {id=id, state=state}
    action = nil
end

local function playerIdentity(value)
    local license = GetPlayerIdentifierByType(tostring(value), 'license2') or ''
    if license == '' then license = GetPlayerIdentifierByType(tostring(value), 'license') or '' end
    local identity = license:match('^license2?:(%x+)$') or ''
    return #identity == 40 and identity:lower() or ''
end

-- Bounded deferral: a stale/failed moderation authority denies new admission,
-- not existing connected players. Each callback is fenced to its attempt.
AddEventHandler('playerConnecting', function(_, setKickReason, deferrals)
    if maintenance ~= '' then
        setKickReason('NodeVeyr scheduled maintenance. Please reconnect shortly.')
        CancelEvent(); return
    end
    local sid = tostring(source)
    if pendingCount() >= 256 and not pendingAdmissions[sid] then
        setKickReason('NodeVeyr admission queue is busy. Please reconnect shortly.'); CancelEvent(); return
    end
    local identity = playerIdentity(sid)
    local attempt = {}
    pendingAdmissions[sid] = attempt
    if identity == '' or not deferrals or not deferrals.defer or not deferrals.done then
        pendingAdmissions[sid] = nil
        setKickReason('NodeVeyr could not verify your game identity.'); CancelEvent(); return
    end
    deferrals.defer()
    CreateThread(function()
        Wait(0) -- FiveM requires a tick after defer before done/update.
        local finished = false
        local function finish(allow)
            if finished or pendingAdmissions[sid] ~= attempt then return end
            finished = true
            if not allow or maintenance ~= '' or playerIdentity(sid) ~= identity then
                pendingAdmissions[sid] = nil
                deferrals.done('NodeVeyr admission denied or unavailable. Please contact server staff.')
            else deferrals.done() end
        end
        SetTimeout(2500, function() finish(false) end)
        PerformHttpRequest(endpoint .. '/admission', function(status, body)
            local ok, response = pcall(json.decode, body or '')
            finish(status == 200 and ok and type(response) == 'table' and response.allow == true)
        end, 'POST', json.encode({identity=identity}), headers)
    end)
end)

local function currentPlayer(source, serial)
    if type(source) ~= 'number' or type(serial) ~= 'number' then return false end
    local session = sessions[source]
    if not session or session.serial ~= serial then return false end
    for _, value in ipairs(GetPlayers()) do
        if tonumber(value) == source then
            local observed = playerIdentity(value)
            -- The server-observed identity is an additional fence if a lifecycle event was missed.
            return session.identity == observed
        end
    end
    return false
end

-- Only the installed server-side admin resource may resolve the current session.
if type(exports)=='function' or (type(exports)=='table' and getmetatable(exports) and getmetatable(exports).__call) then
    exports('AdminSession',function(source)
        if GetInvokingResource()~='nodeveyr_admin' then return nil end
        local sid=tonumber(source);local s=sid and sessions[sid]
        if not s or s.identity=='' or not currentPlayer(sid,s.serial) then return nil end
        return {serial=s.serial,identity=s.identity,epoch=epoch}
    end)
end

local applyDuty
local function applyAction(a)
    if type(a) ~= 'table' or type(a.id) ~= 'string' or type(a.expires) ~= 'number' then return end
    if result and result.id == a.id or action and action.id == a.id then return end
    if result or action then return end
    if os.time() >= a.expires then complete(a.id, 'unknown'); return end
    if a.effect == 'framework.duty' then applyDuty(a); return end
    if a.effect == 'player.warn' then
        if not currentPlayer(a.source,a.serial) or type(a.reason)~='string' or #a.reason>1024 or #a.reason==0 then complete(a.id,'rejected'); return end
        local ok=pcall(TriggerClientEvent, 'chat:addMessage', a.source, {args={'NodeVeyr warning', a.reason}})
        complete(a.id,ok and 'notified' or 'unknown'); return
    end
    if a.effect == 'player.kick' then
        if not currentPlayer(a.source, a.serial) then complete(a.id, 'rejected'); return end
        local ok = pcall(DropPlayer, tostring(a.source), type(a.reason)=='string' and #a.reason>0 and a.reason or 'Disconnected by NodeVeyr administration.')
        if not ok then complete(a.id, 'unknown'); return end
        action = a
        return
    end
    if a.effect == 'resource.refresh' then
        resourceVersions = {} -- force new identities even for same-name resources after a refresh
        pcall(ExecuteCommand, 'refresh')
        -- The command API does not provide a success receipt. Observe the next inventory,
        -- but report UNKNOWN rather than pretending command dispatch proves success.
        complete(a.id, 'unknown')
        return
    end
    if a.effect ~= 'resource.start' and a.effect ~= 'resource.stop' and a.effect ~= 'resource.restart' then
        complete(a.id, 'rejected'); return
    end
    local resources = inventory()
    if not resources then complete(a.id, 'rejected'); return end
    local byName = {}
    for _, r in ipairs(resources) do byName[r.name] = r end
    local r = byName[a.target]
    if not r or r.serial ~= a.serial or r.protected or r.constraints then complete(a.id, 'rejected'); return end
    if a.effect == 'resource.start' then
        if r.state ~= 'stopped' and r.state ~= 'uninitialized' then complete(a.id, 'rejected'); return end
    elseif r.state ~= 'started' then complete(a.id, 'rejected'); return end
    if a.effect ~= 'resource.stop' then
        for _, dep in ipairs(r.dependencies or {}) do
            if not byName[dep] or byName[dep].state ~= 'started' then complete(a.id, 'rejected'); return end
        end
    end
    if a.effect ~= 'resource.start' then
        for _, item in ipairs(resources) do
            if item.state == 'started' then
                for _, dep in ipairs(item.dependencies or {}) do
                    if dep == a.target then complete(a.id, 'rejected'); return end
                end
            end
        end
    end
    local ok, applied
    a.resourcePath = GetResourcePath(a.target)
    if not a.resourcePath or a.resourcePath == '' then complete(a.id, 'rejected'); return end
    if a.effect == 'resource.start' then
        ok, applied = pcall(StartResource, a.target)
    else
        ok, applied = pcall(StopResource, a.target)
        if a.effect == 'resource.restart' then a.phase = 'waiting_for_stop' end
    end
    if not ok or not applied then complete(a.id, 'unknown'); return end
    action = a
end

local function observeAction()
    if not action then return end
    local a = action
    if os.time() >= a.expires then complete(a.id, 'unknown'); return end
    if a.effect == 'framework.duty' then return end -- confirmed by the next typed observation
    if a.effect == 'player.kick' then
        if not currentPlayer(a.source, a.serial) then complete(a.id, 'confirmed') end
    else
        if GetResourcePath(a.target) ~= a.resourcePath then complete(a.id, 'unknown'); return end
        local state = GetResourceState(a.target)
        if a.phase == 'waiting_for_stop' then
            if state == 'starting' or state == 'missing' then complete(a.id, 'unknown'); return end
            if state ~= 'stopped' then return end
            -- Restart has two native effects. Recheck manifest constraints and
            -- dependencies at the second effect, not merely at original admission.
            local resources = inventory()
            if not resources then complete(a.id, 'unknown'); return end
            local byName = {}
            for _, r in ipairs(resources) do byName[r.name] = r end
            local target = byName[a.target]
            if not target or target.protected or target.constraints then complete(a.id, 'unknown'); return end
            for _, dep in ipairs(target.dependencies or {}) do
                if not byName[dep] or byName[dep].state ~= 'started' then complete(a.id, 'unknown'); return end
            end
            local ok, applied = pcall(StartResource, a.target)
            if not ok or not applied then complete(a.id, 'unknown'); return end
            a.phase = 'waiting_for_start'
            return -- only a subsequent independent snapshot can confirm the start
        elseif a.effect == 'resource.stop' then
            if state == 'stopped' then complete(a.id, 'confirmed') end
        elseif state == 'started' then complete(a.id, 'confirmed') end
    end
end

local function join(player)
    if not player or player < 1 or player >= 65535 then return end
    nextJoin = nextJoin + 1
    sessions[player] = { serial = nextJoin, started = GetGameTimer(), identity = playerIdentity(player) }
end

for _, player in ipairs(GetPlayers()) do
    join(tonumber(player))
end

AddEventHandler('playerJoining', function(oldID)
    pendingAdmissions[tostring(oldID)] = nil
    pendingAdmissions[tostring(source)] = nil
    join(tonumber(source))
end)

AddEventHandler('playerDropped', function()
    local player = tonumber(source)
    pendingAdmissions[tostring(source)] = nil
    if player then sessions[player] = nil end
end)

local function roster()
    local players = {}
    local connected = {}
    for _, value in ipairs(GetPlayers()) do
        local player = tonumber(value)
        local session = player and sessions[player]
        if player and player >= 1 and player < 65535 then
            local identity = playerIdentity(value)
            if not session or session.identity ~= identity then
                join(player)
                session = sessions[player]
            end
        end
        if session then
            connected[player] = true
            session.seen = true
            players[#players + 1] = {
                source = player, serial = session.serial, joinedMs = session.started,
                name = (GetPlayerName(value) or ''):sub(1, 128),
                identity = session.identity
            }
        end
    end
    local now = GetGameTimer()
    for player, session in pairs(sessions) do
        if not connected[player] and (session.seen or now - session.started > 5000) then
            sessions[player] = nil
        end
    end
    return players
end


-- Stage 9 optional read-only observations. No client events, raw SQL, arbitrary
-- export names, or complete framework player objects enter the wire contract.
local function safeCall(fn, ...)
    if type(fn) ~= 'function' then return nil end
    local ok, value = pcall(fn, ...)
    if ok then return value end
end
local function scalar(v, limit)
    if type(v)=='string' and #v>0 and #v<=limit and not v:find('[%z\1-\31\127]') then return v end
end
local function finite(v, min, max)
    if type(v)=='number' and v==v and v>=min and v<=max then return v end
end
local function integer(v, min, max)
    local n=finite(v,min,max); if n and n%1==0 then return n end
end
local function exportPlayer(id, source, resource)
    return safeCall(function()
        if id=='esx' then
            local core=exports.es_extended:getSharedObject()
            return core.GetPlayerFromId(source)
        elseif id=='qbcore' then
            local core=exports['qb-core']:GetCoreObject({'Functions'})
            return core.Functions.GetPlayer(source)
        elseif id=='qbox' then return exports.qbx_core:GetPlayer(source)
        elseif id=='custom' then return exports[resource]:NodeVeyrReadV1(source) end
    end)
end
local function selectedFramework(discovery, resources)
    local known={es_extended='esx',['qb-core']='qbcore',qbx_core='qbox'}
    if discovery.customResource then known[discovery.customResource]='custom' end
    local choice=discovery.selection
    if choice=='standalone' or choice=='invalid' then return nil end
    local selected
    for _,r in ipairs(resources) do
        local id=known[r.name]
        if id and r.state=='started' and (choice=='auto' or choice==id) then
            if selected then return nil end
            selected={id=id,resource=r.name,serial=r.serial}
        end
    end
    return selected
end
local function items(raw)
    if type(raw)~='table' then return nil end
    local list={}; local n=0
    for _,item in pairs(raw) do
        if type(item)=='table' then
            local name=scalar(item.name,96)
            local count=integer(item.count or item.amount,0,1000000000)
            if name and count then
                n=n+1
                if n>64 then return nil end -- never call a truncated inventory complete
                list[#list+1]={name=name,count=count}
            end
        end
    end
    table.sort(list,function(a,b) return a.name<b.name end)
    return {items=#list>0 and list or nil,total=n}
end
local function balances(raw, esx)
    if type(raw)~='table' then return nil end
    local result={}; local n=0
    for key,value in pairs(raw) do
        local name,amount=key,value
        if esx then if type(value)=='table' then name,amount=value.name,value.money else name=nil end end
        if type(name)=='string' and (name=='money' or name=='cash' or name=='bank' or name=='black_money' or name=='crypto') then
            local valid=finite(amount,-1e12,1e12)
            if valid then result[name]=valid; n=n+1 end
        end
    end
    if n>0 then return result end
end
local characterTokens,nextCharacter={},0
local function characterRead(selected, source, serial, wantInventory, wantEconomy)
    if not currentPlayer(source,serial) or GetResourceState(selected.resource)~='started' then return nil end
    local player=exportPlayer(selected.id,source,selected.resource)
    if type(player)~='table' then return nil end
    local data, identifier, job, inventory, money, display
    if selected.id=='esx' then
        identifier=safeCall(player.getIdentifier)
        job=safeCall(player.getJob)
        if wantInventory then inventory=safeCall(player.getInventory) end
        if wantEconomy then money=balances(safeCall(player.getAccounts),true) end
    elseif selected.id=='custom' then
        if player.schema~=1 then return nil end
        identifier=player.character; job=player.job; display=player.label
        if wantInventory then inventory=player.items end
        if wantEconomy then money=balances(player.balances,false) end
    else
        data=player.PlayerData
        if type(data)~='table' or tonumber(data.source)~=source then return nil end
        identifier=data.citizenid; job=data.job
        if wantInventory then
            if selected.id=='qbcore' then inventory=data.items
            elseif GetResourceState('ox_inventory')=='started' then inventory=safeCall(function() return exports.ox_inventory:GetInventoryItems(source) end) end
        end
        if wantEconomy then money=balances(data.money,false) end
    end
    identifier=scalar(identifier,160)
    if not identifier then return nil end
    -- Verify the current character again, not just the connection ID. No effect
    -- follows from these reads; if the export changes mid-read, discard it.
    local again=exportPlayer(selected.id,source,selected.resource)
    local check
    if type(again)=='table' then
        if selected.id=='esx' then check=safeCall(again.getIdentifier)
        elseif selected.id=='custom' then check=again.character
        elseif type(again.PlayerData)=='table' then check=again.PlayerData.citizenid end
    end
    if identifier~=check or not currentPlayer(source,serial) or not resourceVersions[selected.resource] or resourceVersions[selected.resource].serial~=selected.serial or GetResourceState(selected.resource)~='started' then return nil end
    local previous=characterTokens[source]
    local signature=selected.resource..':'..selected.serial..':'..serial..':'..identifier
    if not previous or previous.signature~=signature then nextCharacter=nextCharacter+1;previous={signature=signature,serial=nextCharacter};characterTokens[source]=previous end
    local canDuty=GetConvar('nodeveyr_duty_write','0')=='1' and (selected.id=='qbox' or (selected.id=='qbcore' and type(player.Functions)=='table' and type(player.Functions.SetJobDuty)=='function'))
    return {authority=selected.id,resource=selected.resource,resourceSerial=selected.serial,character=identifier,characterSerial=previous.serial,dutyWritable=canDuty==true,
        label=scalar(display,96),job=type(job)=='table' and scalar(job.name,96) or nil,
        duty=type(job)=='table' and type(job.onduty)=='boolean' and (job.onduty and 'on' or 'off') or nil,
        inventory=items(inventory),balances=money}
end
applyDuty=function(a)
    if GetConvar('nodeveyr_duty_write','0')~='1' or GetConvar('nodeveyr_character_read','0')~='1' or not currentPlayer(a.source,a.serial) then complete(a.id,'rejected');return end
    if (a.duty~='on' and a.duty~='off') or (a.expectedDuty~='on' and a.expectedDuty~='off') or a.duty==a.expectedDuty then complete(a.id,'rejected');return end
    local function validate()
        local r=inventory(); if not r then return nil end
        local d=frameworkDiscovery(r); local selected=selectedFramework(d,r)
        if not selected or (selected.id~='qbcore' and selected.id~='qbox') or selected.serial~=a.resourceSerial or not d.versions or d.versions[selected.id]~=GetConvar('nodeveyr_adapter_version','') then return nil end
        local c=characterRead(selected,a.source,a.serial,false,false)
        if not c or not c.dutyWritable or c.characterSerial~=a.characterSerial or c.job~=a.job or c.duty~=a.expectedDuty then return nil end
        return selected,c
    end
    if not validate() then complete(a.id,'rejected');return end
    action=a; a.phase='authorizing'
    local sent=GetGameTimer()
    PerformHttpRequest(endpoint..'/world-commit',function(status,body)
        if action~=a then return end
        local ok,response=pcall(json.decode,body or '')
        if status~=200 or not ok or type(response)~='table' or response.allow~=true or GetGameTimer()-sent>1500 or os.time()>=a.expires or maintenance~='' then complete(a.id,'rejected');return end
        local selected,c=validate()
        if not selected then complete(a.id,'rejected');return end
        local success=pcall(function()
            if selected.id=='qbox' then exports.qbx_core:SetJobDuty(a.source,a.duty=='on')
            else
                local player=exportPlayer(selected.id,a.source,selected.resource)
                if type(player)~='table' or type(player.PlayerData)~='table' or player.PlayerData.citizenid~=c.character or type(player.PlayerData.job)~='table' or player.PlayerData.job.name~=a.job or player.PlayerData.job.onduty~=(a.expectedDuty=='on') or not currentPlayer(a.source,a.serial) then error('stale character') end
                player.Functions.SetJobDuty(a.duty=='on')
            end
        end)
        if not success then complete(a.id,'unknown');return end
        a.phase='observing'
    end,'POST',json.encode({id=a.id,boot=lease.boot,lease=lease.lease}),headers,{followLocation=false})
end

local moneyEvents,nextMoneyEvent,eventDropped={},0,0
local lastMoneyAuthority
local eventWindow,eventCount=0,0
local function moneyEvent(src,account,amount,operation,expected)
    if GetConvar('nodeveyr_character_read','0')~='1' or GetConvar('nodeveyr_economy_read','0')~='1' then return end
    local invoker=safeCall(GetInvokingResource)
    if not invoker or (expected=='esx' and invoker~='es_extended') or (expected=='qb' and invoker~='qb-core' and invoker~='qbx_core') then return end
    if account~='money' and account~='cash' and account~='bank' and account~='black_money' and account~='crypto' then return end
    if operation~='add' and operation~='remove' and operation~='set' then return end
    if not finite(amount,0,1e12) then return end
    local now=GetGameTimer();if now-eventWindow>=1000 then eventWindow=now;eventCount=0 end
    eventCount=eventCount+1;if eventCount>8 then eventDropped=math.min(eventDropped+1,2147483647);return end
    local source=tonumber(src);local session=source and sessions[source]
    if not session or not currentPlayer(source,session.serial) then return end
    local selected=lastMoneyAuthority
    if not selected or selected.resource~=invoker or not resourceVersions[invoker] or resourceVersions[invoker].serial~=selected.serial or GetResourceState(invoker)~='started' or GetResourceMetadata(invoker,'version',0)~=GetConvar('nodeveyr_adapter_version','') then return end
    local c=characterRead(selected,source,session.serial,false,false)
    if not c then return end
    nextMoneyEvent=nextMoneyEvent+1
    if #moneyEvents>=64 then table.remove(moneyEvents,1);eventDropped=math.min(eventDropped+1,2147483647) end
    moneyEvents[#moneyEvents+1]={sequence=nextMoneyEvent,source=source,serial=session.serial,characterSerial=c.characterSerial,resourceSerial=c.resourceSerial,authority=selected.id,account=account,operation=operation,amount=amount,localAt=now}
end
-- Local events only: do not register them as network events. The invoking
-- resource must be the configured authoritative framework, not the client.
AddEventHandler('QBCore:Server:OnMoneyChange',function(src,account,amount,operation) moneyEvent(src,account,amount,operation,'qb') end)
AddEventHandler('esx:addAccountMoney',function(src,account,amount) moneyEvent(src,account,amount,'add','esx') end)
AddEventHandler('esx:removeAccountMoney',function(src,account,amount) moneyEvent(src,account,amount,'remove','esx') end)
AddEventHandler('esx:setAccountMoney',function(src,account,amount) moneyEvent(src,account,amount,'set','esx') end)

local worldCursor=0
local function worldObservation(players, resources, discovery)
    local worldOn=GetConvar('nodeveyr_world_read','0')=='1'
    local characterOn=GetConvar('nodeveyr_character_read','0')=='1'
    local inventoryOn=characterOn and GetConvar('nodeveyr_inventory_read','0')=='1'
    local economyOn=characterOn and GetConvar('nodeveyr_economy_read','0')=='1'
    local selected=selectedFramework(discovery,resources)
    -- Explicit version pin is an operator opt-in, not certification. Never probe
    -- a new manifest version silently after framework updates.
    local version=selected and discovery.versions and discovery.versions[selected.id]
    local pinned=selected and version and GetConvar('nodeveyr_adapter_version','')==version
    lastMoneyAuthority=economyOn and pinned and selected or nil
    local sorted={};for _,p in ipairs(players) do sorted[#sorted+1]=p end
    table.sort(sorted,function(a,b) return a.source<b.source end)
    local rows={};local count=math.min(#sorted,32)
    -- Prioritize an in-flight duty action while keeping the observation bounded.
    if action and action.effect=='framework.duty' then
        for i,p in ipairs(sorted) do if p.source==action.source then worldCursor=i-1;break end end
    end
    local present={};for _,p in ipairs(sorted) do present[p.source]=true end
    for source in pairs(characterTokens) do if not present[source] then characterTokens[source]=nil end end
    if #sorted>0 then
        for i=1,count do
            local p=sorted[(worldCursor+i-1)%#sorted+1]
            local row={source=p.source,serial=p.serial,ping=integer(safeCall(GetPlayerPing,tostring(p.source)),0,60000)}
            if worldOn then
                local ped=safeCall(GetPlayerPed,tostring(p.source))
                if type(ped)=='number' and ped~=0 and safeCall(DoesEntityExist,ped)==true then
                    local pos=safeCall(GetEntityCoords,ped)
                    local ok,x,y,z=pcall(function() return pos.x,pos.y,pos.z end)
                    if ok and finite(x,-20000,20000) and finite(y,-20000,20000) and finite(z,-2000,20000) then
                        row.position={x=x,y=y,z=z,bucket=integer(safeCall(GetPlayerRoutingBucket,tostring(p.source)),0,2147483647)}
                    end
                    local vehicle=safeCall(GetVehiclePedIsIn,ped,false)
                    if type(vehicle)=='number' and vehicle~=0 and safeCall(DoesEntityExist,vehicle)==true then
                        local model=integer(safeCall(GetEntityModel,vehicle),-2147483648,4294967295)
                        local net=integer(safeCall(NetworkGetNetworkIdFromEntity,vehicle),1,2147483647)
                        if model and net then row.vehicle={model=model,networkId=net,owner=integer(safeCall(NetworkGetEntityOwner,vehicle),1,65534)} end
                    end
                end
            end
            if characterOn and pinned then row.character=characterRead(selected,p.source,p.serial,inventoryOn,economyOn) end
            if not row.character then characterTokens[p.source]=nil end
            if action and action.effect=='framework.duty' and action.phase=='observing' and action.source==p.source then
                local c=row.character
                if not c or c.characterSerial~=action.characterSerial or c.resourceSerial~=action.resourceSerial or c.job~=action.job then complete(action.id,'unknown')
                elseif c.duty==action.duty then complete(action.id,'confirmed') end
            end
            if currentPlayer(p.source,p.serial) then rows[#rows+1]=row end
        end
        worldCursor=(worldCursor+count)%#sorted
    else worldCursor=0 end
    if not economyOn or not pinned then moneyEvents={};eventDropped=0 end
    local events={}
    if economyOn and pinned then
        local accepted={};for _,r in ipairs(rows) do if r.character then accepted[r.source]=r end end
        local retained={};local now=GetGameTimer()
        for _,e in ipairs(moneyEvents) do
            if now-e.localAt<=60000 and present[e.source] then
                retained[#retained+1]=e
                local r=accepted[e.source]
                if r and r.serial==e.serial and r.character.characterSerial==e.characterSerial and r.character.resourceSerial==e.resourceSerial then
                    events[#events+1]={sequence=e.sequence,source=e.source,serial=e.serial,characterSerial=e.characterSerial,resourceSerial=e.resourceSerial,authority=e.authority,account=e.account,operation=e.operation,amount=e.amount}
                end
            else eventDropped=math.min(eventDropped+1,2147483647) end
        end
        moneyEvents=retained
    end
    return {schema=1,worldEnabled=worldOn,characterEnabled=characterOn,inventoryEnabled=inventoryOn,economyEnabled=economyOn,
        versionPinned=pinned==true,total=#sorted,rows=#rows>0 and rows or nil,events=#events>0 and events or nil,eventDropped=eventDropped}
end

local function request(kind, message)
    inFlight = true
    local sentAt = GetGameTimer()
    PerformHttpRequest(endpoint .. '/' .. kind, function(status, body)
        inFlight = false
        if status == 409 and kind == 'poll' then
            lease, sequence, pending, action, result = nil, 1, nil, nil, nil
            pendingMoneySequences={};moneyEvents={};lastMoneyAuthority=nil
        elseif status == 200 and type(body) == 'string' and #body <= 2048 then
            local ok, response = pcall(json.decode, body)
            if ok and type(response) == 'table' and response.version == version then
                if kind == 'hello' and response.capability == capability
                    and type(response.boot) == 'string' and type(response.lease) == 'string'
                    and type(response.ack) == 'number' then
                    maintenance = type(response.maintenance) == 'string' and response.maintenance or ''
                    lease, sequence = response, response.ack + 1
                    pending, delay, action, result = nil, 0, nil, nil
                    return
                elseif kind == 'poll' and response.boot == lease.boot and response.lease == lease.lease
                    and response.ack == sequence then
                    maintenance = type(response.maintenance) == 'string' and response.maintenance or ''
                    sequence, pending, delay = sequence + 1, nil, 0
                    local retained={};for _,e in ipairs(moneyEvents) do if not pendingMoneySequences[e.sequence] then retained[#retained+1]=e end end
                    moneyEvents=retained;pendingMoneySequences={}
                    -- An acknowledged result is no longer needed; the server persisted it.
                    result = nil
                    if response.action then
                        if GetGameTimer() - sentAt <= 2500 then applyAction(response.action)
                        else complete(response.action.id, 'unknown') end
                    end
                    return
                end
            end
        end
        delay = math.min(math.max(delay * 2, 1), 8)
    end, 'POST', message, headers, {followLocation = false})
end

CreateThread(function()
    while true do
        if not inFlight then
            if not lease then
                request('hello', json.encode({version = version, epoch = epoch, capability = capability}))
            else
                -- Retain the same observation until acknowledged. A retry never changes its payload.
                if not pending then
                    local sessions = roster()
                    local resources = inventory()
                    observeAction()
                    local discovery = resources and frameworkDiscovery(resources)
                    local world = resources and lease.worldSchema == 1 and worldObservation(sessions,resources,discovery) or nil
                    pendingMoneySequences={};if world and world.events then for _,e in ipairs(world.events) do pendingMoneySequences[e.sequence]=true end end
                    if resources then pending = json.encode({
                        version = version, boot = lease.boot, lease = lease.lease,
                        sequence = sequence, players = #sessions, sessions = #sessions > 0 and sessions or nil,
                        resources = #resources > 0 and resources or nil, result = result,
                        framework = lease.frameworkSchema == 1 and discovery or nil,
                        world = world,
                        maintenanceAck = maintenance, pendingAdmissions = pendingCount()
                    }) end
                end
                if pending then request('poll', pending) end
            end
        end
        Wait(1000 * (1 + delay))
    end
end)
