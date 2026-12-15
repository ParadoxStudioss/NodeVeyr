local version = 1
local capability = 'player.snapshot'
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
local inFlight = false
local delay = 0
local nextJoin = 0
local sessions = {}

local function join(player)
    if not player or player < 1 or player >= 65535 then return end
    nextJoin = nextJoin + 1
    sessions[player] = { serial = nextJoin, started = GetGameTimer() }
end

for _, player in ipairs(GetPlayers()) do
    join(tonumber(player))
end

AddEventHandler('playerJoining', function()
    join(tonumber(source))
end)

AddEventHandler('playerDropped', function()
    local player = tonumber(source)
    if player then sessions[player] = nil end
end)

local function roster()
    local players = {}
    local connected = {}
    for _, value in ipairs(GetPlayers()) do
        local player = tonumber(value)
        local session = player and sessions[player]
        if session then
            connected[player] = true
            session.seen = true
            local license = GetPlayerIdentifierByType(value, 'license2') or ''
            if license == '' then license = GetPlayerIdentifierByType(value, 'license') or '' end
            local identity = license:match('^license2?:(%x+)$') or ''
            players[#players + 1] = {
                source = player, serial = session.serial, joinedMs = session.started,
                name = (GetPlayerName(value) or ''):sub(1, 128),
                identity = #identity == 40 and identity:lower() or ''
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

local function request(kind, message)
    inFlight = true
    PerformHttpRequest(endpoint .. '/' .. kind, function(status, body)
        inFlight = false
        if status == 409 and kind == 'poll' then
            lease, sequence, pending = nil, 1, nil
        elseif status == 200 and type(body) == 'string' and #body <= 2048 then
            local ok, response = pcall(json.decode, body)
            if ok and type(response) == 'table' and response.version == version then
                if kind == 'hello' and response.capability == capability
                    and type(response.boot) == 'string' and type(response.lease) == 'string'
                    and type(response.ack) == 'number' then
                    lease, sequence = response, response.ack + 1
                    pending, delay = nil, 0
                    return
                elseif kind == 'poll' and response.boot == lease.boot and response.lease == lease.lease
                    and response.ack == sequence then
                    sequence, pending, delay = sequence + 1, nil, 0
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
                    pending = json.encode({
                        version = version, boot = lease.boot, lease = lease.lease,
                        sequence = sequence, players = #sessions, sessions = #sessions > 0 and sessions or nil
                    })
                end
                request('poll', pending)
            end
        end
        Wait(1000 * (1 + delay))
    end
end)
