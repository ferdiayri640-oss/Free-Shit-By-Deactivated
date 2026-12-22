-- relua LuaQ 2.5 / 2.7 / 2.8 / 2.8.1 front-end
-- https://discord.gg/yt7dRnGYMQ
--
-- Static container description + behavioural trace for scripts protected with
-- LuaQ Obfuscator v2.5 / v2.7 (obfuscator.cfd). This DESCRIBES the protected container
-- and traces how far the bootstrap runs; it does not decrypt the gated payload
-- (see the halt note the trace prints, and README_luaq.md for why).
--
-- Expects dump_string() from envy_logger.lua to already be defined.

local function count_substr(s, needle)
  local n, i = 0, 1
  while true do
    local a = s:find(needle, i, true)
    if not a then break end
    n = n + 1; i = a + #needle
  end
  return n
end

-- Scan the whole source for long-bracket frames whose body begins with a LUAQ
-- magic ("LUAQ" / "LUAQ!" / "LUAQ~"). The "~" variant is the 2.8 image tag.
-- Purely descriptive: records sizes and the magic tag, performs no decryption.
local function scan_frames(src)
  local frames = {}
  local pos = 1
  while true do
    local os_, oe, eqs = src:find("%[(=*)%[", pos)
    if not os_ then break end
    local close = "]" .. eqs .. "]"
    local bodyStart = oe + 1
    local bodyEnd = src:find(close, bodyStart, true)
    if not bodyEnd then break end
    local head = src:sub(bodyStart, bodyStart + 4)
    if head:sub(1,5) == "LUAQ!" then
      frames[#frames+1] = { bytes = bodyEnd - bodyStart, magic = "LUAQ!" }
    elseif head:sub(1,5) == "LUAQ~" then
      frames[#frames+1] = { bytes = bodyEnd - bodyStart, magic = "LUAQ~" }
    elseif head:sub(1,4) == "LUAQ" then
      frames[#frames+1] = { bytes = bodyEnd - bodyStart, magic = "LUAQ" }
    end
    pos = bodyEnd + #close
    if #frames > 400 then break end
  end
  return frames
end

function luaq_report(src)
  -- Primary path: run the payload under the mocked Roblox engine and return the
  -- full env-log in the relua envy-logger format (what the reference output is).
  if type(luaq_emulate) == "function" then
    local ok, rep = pcall(luaq_emulate, src)
    if ok and type(rep) == "string" and #rep > 0 then
      return rep
    end
  end

  -- Fallback: static container report + sandbox bootstrap trace.
  local out = {}
  local function w(s) out[#out+1] = s end
  local ver = src:match("Luaq Obfuscator v([%d%.]+)") or "?"
  w("-- relua LuaQ " .. ver .. " front-end")
  w("-- https://discord.gg/yt7dRnGYMQ")
  w("")
  local frames = scan_frames(src)
  local frameBytes = 0
  for _, f in ipairs(frames) do frameBytes = frameBytes + f.bytes end
  w("-- ==== LuaQ " .. ver .. " container (static) ====")
  w("-- signature      : LuaQ Obfuscator v" .. ver .. " (obfuscator.cfd)")
  w("-- source size    : " .. #src .. " bytes")
  w("-- LUAQ frames     : " .. #frames .. "  (" .. frameBytes .. " bytes of base93 image)")
  w("")
  w("-- ==== sandbox bootstrap trace ====")
  w("")
  local ok2, rep2 = pcall(dump_string, src)
  w(ok2 and rep2 or ("-- logger error: " .. tostring(rep2)))
  return table.concat(out, "\n")
end

return luaq_report
