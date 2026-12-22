-- symbolic tracing of opaque VM handlers
TRACE = {}
local SYMMT = {}
local SYMID = setmetatable({}, { __mode = "k" })
local nsym = 0
function MKSYM(e)
	local t = setmetatable({}, SYMMT)
	SYMID[t] = e
	return t
end
function ISSYM(v) return type(v) == "table" and SYMID[v] ~= nil end
function SYMEXPR(v) return SYMID[v] end
local function ev(...) TRACE[#TRACE + 1] = { ... }; if #TRACE > 3000 then error("TRACE_LIMIT", 0) end end
local function E(v)
	if ISSYM(v) then return SYMID[v] end
	return { "k", v }
end
CMPRES = {}      -- forced results for comparisons, consumed in order
CMPLOG = {}
local function cmp(op, a, b)
	local i = #CMPLOG + 1
	local r = CMPRES[i]
	if r == nil then r = true end
	CMPLOG[i] = { op, E(a), E(b), r }
	return r
end
local function bin(op) return function(a, b)
	nsym = nsym + 1
	local s = MKSYM({ "bin", op, E(a), E(b), nsym })
	ev("val", s)
	return s
end end
SYMMT.__index = function(t, k)
	nsym = nsym + 1
	local s = MKSYM({ "idx", E(t), E(k), nsym })
	ev("get", s)
	return s
end
SYMMT.__newindex = function(t, k, v) ev("set", E(t), E(k), E(v)) end
SYMMT.__call = function(f, ...)
	local n = select("#", ...)
	local args = {}
	for i = 1, n do args[i] = E((select(i, ...))) end
	nsym = nsym + 1
	local id = nsym
	ev("call", E(f), args, id)
	local outs = {}
	for i = 1, CALLRETS or 5 do outs[i] = MKSYM({ "ret", id, i }) end
	return unpack(outs, 1, CALLRETS or 5)
end
SYMMT.__add = bin("+"); SYMMT.__sub = bin("-"); SYMMT.__mul = bin("*"); SYMMT.__div = bin("/")
SYMMT.__mod = bin("%"); SYMMT.__pow = bin("^"); SYMMT.__concat = bin("..")
SYMMT.__idiv = bin("//")
SYMMT.__unm = function(a) nsym = nsym + 1; local s = MKSYM({ "un", "-", E(a), nsym }); ev("val", s); return s end
SYMMT.__len = function(a) nsym = nsym + 1; local s = MKSYM({ "un", "#", E(a), nsym }); ev("val", s); return s end
SYMMT.__eq = function(a, b) return cmp("==", a, b) end
SYMMT.__lt = function(a, b) return cmp("<", a, b) end
SYMMT.__le = function(a, b) return cmp("<=", a, b) end
SYMMT.__tostring = function(a) return "SYM" end
SYMMT.__iter = nil

-- serialize expression trees
function SERE(e)
	if e == nil then return "nil" end
	local t = e[1]
	if t == "k" then return "(k " .. SER(e[2]) .. ")" end
	local parts = { "(" .. t }
	for i = 2, #e do
		local x = e[i]
		if type(x) == "table" then
			if x[1] ~= nil and type(x[1]) == "string" then parts[#parts + 1] = SERE(x)
			else
				local l = {}
				for j = 1, #x do l[#l + 1] = SERE(x[j]) end
				parts[#parts + 1] = "[" .. table.concat(l, " ") .. "]"
			end
		elseif type(x) == "string" then parts[#parts + 1] = x
		else parts[#parts + 1] = tostring(x) end
	end
	return table.concat(parts, " ") .. ")"
end
