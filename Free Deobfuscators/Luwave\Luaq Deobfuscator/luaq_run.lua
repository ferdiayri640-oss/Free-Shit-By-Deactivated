-- relua LuaQ emulated runner
-- https://discord.gg/yt7dRnGYMQ
--
-- Uses roblox_mock.lua to run a LuaQ 2.5 / 2.7 / 2.8 / 2.8.1 (or any Roblox) script OUTSIDE Roblox:
-- the mocked DataModel satisfies the protector's engine guard, so stage-2
-- decrypts and the real payload executes under instrumentation. Returns the full
-- env-log of the payload in the relua envy-logger format.
--
-- Entry: luaq_emulate(src). Needs MOCK (roblox_mock) injected via set_mock().

local MOCK  -- module table from roblox_mock.lua

local EXFIL = {
  "discord%.com/api/webhooks","discordapp%.com/api/webhooks","canary%.discord","ptb%.discord",
  "api%.telegram","telegram%.org/bot","pastebin%.com/api","hastebin","requestbin","webhook%.site",
  "ngrok","trycloudflare","glot%.io","paste%.ee","0x0%.st","transfer%.sh","pipedream",
}
local function is_exfil(u) u=tostring(u):lower(); for _,p in ipairs(EXFIL) do if u:find(p) then return true end end return false end

-- flat envy-logger-style render: header + the full trace, no dedup, no sections.
local function host_of(u) return tostring(u):match("^%a+://([^/]+)") or tostring(u) end

local function flat_report(log, status, rerr, pending, guard)
  local out = {}
  out[#out+1] = "-- relua envy logger."
  out[#out+1] = "-- https://discord.gg/yt7dRnGYMQ"
  out[#out+1] = ""
  -- the protector never signalled the end of its guard phase: everything that
  -- ran is in the guard buffer, so show it rather than an empty report.
  if guard and not guard.done and #log == 0 and #guard.lines > 0 then
    out[#out+1] = "-- [no end-of-guard signal was seen; these lines include the protector's own probing]"
    for i = 1, #guard.lines do out[#out+1] = guard.lines[i] end
    out[#out+1] = ""
  end
  local CAP = 12000
  local exfil = false
  for i = 1, math.min(#log, CAP) do
    local l = log[i]
    if (l:find("HttpGet") or l:find("HttpPost") or l:find("GetAsync") or l:find("RequestAsync") or l:find("^request"))
       and is_exfil(l) then
      l = l .. "   -- [!] EXFIL/C2 SUSPECT"; exfil = true
    end
    out[#out+1] = l
  end
  if #log > CAP then out[#out+1] = "-- ... (" .. (#log - CAP) .. " more lines, truncated — full uncapped trace is in the .trace.log file)" end
  out[#out+1] = ""
  if status == "budget" then
    out[#out+1] = "-- [stopped on the step/time budget — behaviour captured up to this point]"
    out[#out+1] = "-- [reason: " .. (tostring(rerr):gsub("%[string.-%]:%d+: ", "")) .. "]"
  elseif status == "stream" then
    local ks
    for _, r in ipairs(pending or {}) do if r.url:find("/session/challenge", 1, true) then ks = r break end end
    ks = ks or (pending and pending[1])
    -- the key-server path carries the transport protocol revision (…/v4/… etc.);
    -- 2.7 builds speak v3, 2.8 builds speak v4. Report whatever this loader used.
    local proto = ks and ks.url:match("/(v%d+)/") or nil
    out[#out+1] = "-- [LuaQ 2.7/2.8.x stream build: the anti-tamper guard was passed, but the payload's"
    out[#out+1] = "--  chunk keys are held by a remote key server and were not available offline]"
    if ks then
      out[#out+1] = "-- key server : " .. ks.method .. " " .. ks.url
      if proto then out[#out+1] = "-- transport  : " .. proto end
      local okj, b = pcall(MOCK.json.decode, ks.body)
      if okj and type(b) == "table" then
        if b.buildId then out[#out+1] = "-- build id   : " .. tostring(b.buildId) end
        if b.capability then out[#out+1] = "-- capability : " .. tostring(b.capability) end
      end
      out[#out+1] = "-- re-run with --live to let the runner fetch keys from " .. host_of(ks.url) .. " only"
    else
      out[#out+1] = "-- the key server answered, but the loader rejected the reply (expired build,"
      out[#out+1] = "--  revoked capability, or a protocol change) — see the [live] lines below"
    end
    out[#out+1] = "-- loader error: " .. (tostring(rerr):gsub("%[string.-%]:%d+: ", ""))
  elseif status == "payload_error" then
    out[#out+1] = "-- [payload stopped on unmocked API: " .. (tostring(rerr):gsub("%[string.-%]", "[luaq]")) .. "]"
  end
  if exfil then out[#out+1] = "-- [!] contacts a webhook/paste endpoint — treat as a possible stealer." end
  -- machine-readable unanswered HTTP requests (consumed + stripped by runner.py)
  for _, r in ipairs(pending or {}) do
    local okj, line = pcall(MOCK.json.encode, r)
    if okj then out[#out+1] = "-- @@HTTP " .. line end
  end
  return table.concat(out, "\n")
end

function luaq_emulate(src)
  if type(src) ~= "string" then return "-- luaq_emulate: expected string" end
  if not MOCK then return "-- luaq_emulate: roblox mock not loaded" end
  local log = {}
  local env = MOCK.make_env(log)
  local fn, err = loadstring(src)
  if not fn then return "-- compile error: " .. tostring(err) end
  setfenv(fn, env)
  -- keep where it died: the streamed trace ends with the exact error + stack.
  -- On the patched runtime the handler is native: it also disarms the watchdog,
  -- which a Lua handler couldn't do without being interrupted itself.
  local handler = MOCK.native_handler or function(e)
    if MOCK.emit then MOCK.emit("-- [error] " .. tostring(e), "trace"); MOCK.emit(debug.traceback("", 2), "debug") end
    return e
  end
  local ok, rerr = xpcall(fn, handler)
  if ok and MOCK.emit then MOCK.emit("-- [finished: payload returned normally]", "trace") end
  local status
  if ok then status = "ok"
  elseif tostring(rerr):find("step budget") or tostring(rerr):find("time budget") or tostring(rerr):find("watchdog") then status = "budget"
  elseif tostring(rerr):find("Luaq stream", 1, true) then status = "stream"
  else status = "payload_error" end
  local guard
  if MOCK.guard_state then
    local done, why, lines = MOCK.guard_state()
    guard = { done = done, why = why, lines = lines or {} }
  end
  return flat_report(log, status, rerr, MOCK.http_pending and MOCK.http_pending() or {}, guard)
end

local function set_mock(m) MOCK = m end
return { emulate = luaq_emulate, set_mock = set_mock }
