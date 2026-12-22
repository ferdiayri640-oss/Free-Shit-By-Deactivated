
local ok, e = pcall(function()
local C = GETCUR()
local I = C.I
local g = I[9]
local regs = { g(0) }
local mC = regs[1]
regs[4](0, {})
local shadow = {}
for k, v in pairs(mC) do shadow[k] = v; local _=1 end
local mt = MTREG[mC]
print("mt", mt, mt and mt.__metatable)
if mt then for k, v in pairs(mt) do print(" mtfield", k, type(v)) end end
NOMT1 = function(t, k) TRACE[#TRACE+1] = {"rget", k}; if shadow[k] == nil then shadow[k] = MKSYM({"reg", k - 1}) end return shadow[k] end
NOMT2 = function(t, k, v) TRACE[#TRACE+1] = {"rset", k, ISSYM(v) and SYMEXPR(v) or {"k", v}}; shadow[k] = v end
local env = setmetatable({}, { __index = function(t, k) local s = MKSYM({"g", k}); TRACE[#TRACE+1] = {"genv", k}; return s end,
  __newindex = function(t, k, v) TRACE[#TRACE+1] = {"senv", k, ISSYM(v) and SYMEXPR(v) or {"k", v}} end })
local ups = setmetatable({}, { __index = function(t, i) return setmetatable({}, { __index = function(c, j) TRACE[#TRACE+1] = {"uget", i, j}; return MKSYM({"up", i}) end, __newindex = function(c, j, v) TRACE[#TRACE+1] = {"uset", i, ISSYM(v) and SYMEXPR(v) or {"k", v}} end }) end })
local mY = { false, false, env, ups, false }
mY[13] = true
mY[8], mY[9] = {}, 0
local pc = 1
for step = 1, 12 do
  FS[8], FS[9] = pc, true
  local r = { g(pc, true) }
  local cls, a, b, c, mj, mP, mw, mB = r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8]
  if mw then a, b, c = a - mB, b - mB, c - mB end
  FS[1], FS[2], FS[3], FS[4], FS[5], FS[6], FS[7], FS[8], FS[9] = pc, cls, a or 0, b or 0, c or 0, mw, 0, pc + 4, false
  TRACE = {}
  mY[6], mY[7] = pc + 4, 0
  local ok2, e2 = pcall(mj, mP, 1, mY)
  local out = { "PC", pc, "cls", cls, "->", tostring(mY[6]), "top", tostring(mY[7]), ok2 and "" or ("ERR " .. tostring(e2)) }
  print(table.concat(out, " "))
  for ti, t in ipairs(TRACE) do if ti > 40 then break end
    local l = {}
    for i = 1, #t do local x = t[i]; if type(x) == "table" and not ISSYM(x) and x[1] == nil and #x == 0 then end if type(x) == "table" and not ISSYM(x) and type(x[1]) == "table" then local q = {} for j = 1, #x do q[#q+1] = SERE(x[j]) end x = "[" .. table.concat(q, ", ") .. "]" end l[#l+1] = ISSYM(x) and SERE(SYMEXPR(x)) or (type(x) == "table" and (x[1] and type(x[1]) == "string" and SERE(x) or "{..}") or tostring(x)) end
    print("   ", table.concat(l, " "))
  end
  if not ok2 or cls == 11 then break end
  pc = mY[6]
end
end) if not ok then print('ERR', e) end
