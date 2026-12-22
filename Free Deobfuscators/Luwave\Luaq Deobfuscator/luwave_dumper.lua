-- relua luwave dumper
local captured = {}
local debug_log = {}

local function makeProxy(name)
    return setmetatable({}, {
        __index = function(_, k)
            if k == "GetService" or k == "getService" then
                return function(self, svc)
                    debug_log[#debug_log+1] = "GetService(" .. tostring(svc) .. ")"
                    return makeProxy(tostring(svc))
                end
            end
            return makeProxy((name or "") .. "." .. tostring(k))
        end,
        __call = function()
            return makeProxy((name or "") .. "()")
        end,
        __newindex = function() end,
        __tostring = function() return name or "proxy" end
    })
end

local gameProxy = makeProxy("game")

local function hook_loadstring(orig)
    return function(src, chunkname)
        local len = type(src)=="string" and #src or 0
        debug_log[#debug_log+1] = "loadstring len=" .. len
        if type(src) == "string" and len > 20 then
            captured[#captured+1] = src
        end
        return function() return nil end, nil
    end
end

function dump_luwave(script)
    if type(script) ~= "string" then return "-- expected string" end

    local env = {}
    for k, v in pairs(_G) do env[k] = v end

    local orig_loadstring = loadstring or load
    local orig_getfenv = getfenv

    env.loadstring = hook_loadstring(orig_loadstring)
    env.load = env.loadstring
    env.game = gameProxy
    env.Game = gameProxy
    env.workspace = makeProxy("workspace")
    env.Workspace = env.workspace
    env._G = env
    env.getfenv = function() return env end

    local fn, err = orig_loadstring(script, "@lw")
    if not fn then return "-- compile error: " .. tostring(err) end

    -- Try setfenv, fall back to just running
    local setOk = pcall(setfenv, fn, env)
    if not setOk then
        debug_log[#debug_log+1] = "setfenv failed"
    end

    local ok, ret = pcall(fn)

    local out = {}
    out[#out+1] = "-- 6vms luwave/luaq dumper"
    out[#out+1] = "-- https://dsc.gg/6vms"
    out[#out+1] = ""
    if not ok then
        out[#out+1] = "-- runtime: " .. tostring(ret)
    end
    out[#out+1] = "-- debug: " .. table.concat(debug_log, " | ")
    out[#out+1] = ""
    if #captured == 0 then
        out[#out+1] = "-- no payload captured"
    else
        for i, c in ipairs(captured) do
            out[#out+1] = "-- payload " .. i .. " (" .. #c .. " chars)"
            out[#out+1] = c
        end
    end
    return table.concat(out, "\n")
end
