-- SDK sample for an isolated test resource only. Not a real framework or auto-installed.
-- A production adapter must resolve its own authoritative server-side character.
exports('NodeVeyrReadV1',function(source)
    if GetConvar('nodeveyr_sdk_fixture','0')~='1' or type(source)~='number' or not GetPlayerName(source) then return nil end
    return {schema=1,character='sdk-fixture-'..tostring(source),job={name='fixture'},items={},balances={}}
end)
