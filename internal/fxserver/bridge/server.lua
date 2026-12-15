local version = 1
local capability = 'runtime.snapshot'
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
                pending = pending or json.encode({
                    version = version, boot = lease.boot, lease = lease.lease,
                    sequence = sequence, players = #GetPlayers()
                })
                request('poll', pending)
            end
        end
        Wait(1000 * (1 + delay))
    end
end)
