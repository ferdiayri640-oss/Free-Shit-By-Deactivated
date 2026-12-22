-- 7.6 Nyx oracle: decode blocks/constants/children on request (REPL-driven)
local function hex(s) return (s:gsub(".", function(c) return string.format("%02x", string.byte(c)) end)) end
function SER(v)
	local t = type(v)
	if t == "string" then return "s" .. hex(v)
	elseif t == "number" then
		if v ~= v then return "nnan" end
		if v == math.huge then return "ninf" elseif v == -math.huge then return "n-inf" end
		return "n" .. string.format("%.17g", v)
	elseif t == "boolean" then return "b" .. tostring(v)
	elseif t == "nil" then return "x"
	else return "?" .. t end
end
FS = { 0, 0, 0, 0, 0, 1, 0, 0, false }
FS_N = 7
local function frame() return unpack(FS, 1, FS_N) end
FRAME_SLOT = nil   -- index of constructor result whose [1] receives the frame closure
PROTOS = {}
PROTOID = {}
function __VD(Fl, Fx, Fk, Fw, Cx)
	VD_FX, VD_ENV, VD_FW, VD_CTORARG = Fx, Fk, Fw, Cx
	PROTOS[1] = Fl
	error("__VD_READY", 0)
end
local function inst(pid)
	local I
	if FRAME_SLOT then
		I = { VD_FX(PROTOS[pid], nil, true, VD_CTORARG) }
		if type(I[FRAME_SLOT]) == "table" then I[FRAME_SLOT][1] = frame end
	else
		I = { VD_FX(PROTOS[pid], frame) }
	end
	return I
end
local function setfs(fr)
	for i = 1, FS_N do FS[i] = fr[i] end
end
HANDLES = {}
local HID = {}
function HANDLE(v)
	local id = HID[v]
	if not id then
		HANDLES[#HANDLES + 1] = v
		id = #HANDLES
		HID[v] = id
	end
	return "h" .. id
end
PF = {}
function D_open(pid)
	local I = inst(pid)
	print("HDR", SER(I[4]), SER(I[5]), SER(I[6]), SER(I[8]), SER(I[10]), type(I[1]), type(I[3]))
	print("EOC")
end
local CUR = nil
-- v8 mode: fetch is Gt(pc, true); frame = tN, ta, tb, tP, tp, tU, tI, tl, tZ
V8 = false
FETCH_IDX = 9
local function step(Gt, pc, r, i)
	if V8 then
		local f = PF[i]
		if f then setfs(f) else FS[8], FS[9] = pc, true end
		local nr = { Gt(pc, true) }
		nr.pc = pc
		local b, c, d = nr[2], nr[3], nr[4]
		if nr[7] then b, c, d = b - nr[8], c - nr[8], d - nr[8] end
		nr.b, nr.c, nr.d = b, c, d
		FS[1], FS[2], FS[3], FS[4], FS[5], FS[6], FS[7], FS[8], FS[9] = pc, nr[1], b or 0, c or 0, d or 0, nr[7], 0, pc + 4, false
		return nr
	end
	FS[1] = pc
	local nr = { Gt(pc) }
	FS[2], FS[3], FS[4], FS[5] = nr[1], nr[2], nr[3], nr[4]
	return nr
end
local function walk(pid, path)
	-- reuse the live instance when the requested path extends (or equals) the cached one
	if CUR and CUR.pid == pid and #path >= #CUR.path then
		local okp = true
		for i = 1, #CUR.path do
			if CUR.path[i] ~= path[i] then okp = false break end
		end
		if okp then
			local Gt = CUR.I[FETCH_IDX]
			local r = CUR.r
			for i = #CUR.path + 1, #path do
				r = step(Gt, path[i], r, i)
			end
			CUR.path = { unpack(path) }
			CUR.r = r
			return CUR.I, r
		end
	end
	local I = inst(pid)
	local Gt = I[FETCH_IDX]
	local r
	if type(Gt) ~= "function" then return I, {} end
	for i = 1, #path do
		r = step(Gt, path[i], r, i)
	end
	CUR = { pid = pid, path = { unpack(path) }, I = I, r = r }
	return I, r
end
-- dump target block: returns of Gt and the slot accessor
function D_block(pid, path)
	local ok, err = pcall(function()
		local I, r = walk(pid, path)
		local out = { "BLK" }
		for i = 1, 4 do out[#out + 1] = SER(r[i]) end
		local X = r[5]
		if type(X) == "table" then
			out[#out + 1] = "T"
			local n = 0
			for k in pairs(X) do if type(k) == "number" and k > n then n = k end end
			for i = 1, n do out[#out + 1] = SER(X[i]) end
		elseif type(X) == "function" then
			out[#out + 1] = "F"
			local z = { pcall(X) }
			for i = 2, #z do out[#out + 1] = SER(z[i]) end
			out[#out + 1] = "|"
			for i = 1, 64 do
				local ok2, v = pcall(X, i)
				if not ok2 or v == nil then break end
				out[#out + 1] = SER(v)
			end
		else
			out[#out + 1] = "?" .. type(X)
		end
		print(table.concat(out, " "))
	end)
	if not ok then print("ERR " .. tostring(err):gsub("\n", " ")) end
	print("EOC")
end
-- constant k of target block with given frame (op, a, b, c, tt, tb)
function D_const(pid, path, keys, fr)
	local ok, err = pcall(function()
		local I, r = walk(pid, path)
		setfs(fr)
		local out = { "K" }
		for _, k in ipairs(keys) do
			local ok2, v = pcall(function() return I[1][k] end)
			out[#out + 1] = ok2 and SER(v) or "!"
		end
		print(table.concat(out, " "))
	end)
	if not ok then print("ERR " .. tostring(err):gsub("\n", " ")) end
	print("EOC")
end
function D_child(pid, path, keys, fr)
	local ok, err = pcall(function()
		local I, r = walk(pid, path)
		setfs(fr)
		local out = { "C" }
		for _, k in ipairs(keys) do
			local ok2, v = pcall(function() return I[3][k] end)
			if ok2 and v ~= nil then
				local desc, ups = v, nil
				if type(v) == "table" and v[1] ~= nil and type(v[2]) == "table" then desc, ups = v[1], v[2] end
				PROTOS[#PROTOS + 1] = desc
				local u = {}
				if ups then
					for i = 1, #ups do
						local e = ups[i]
						if type(e) == "table" then u[#u + 1] = tostring(e[1]) .. ":" .. tostring(e[2]) else u[#u + 1] = "?" end
					end
				end
				out[#out + 1] = tostring(#PROTOS) .. "=" .. (ups and table.concat(u, ";") or "-")
			else
				out[#out + 1] = "!" .. tostring(v):gsub(" ", "_")
			end
		end
		print(table.concat(out, " "))
	end)
	if not ok then print("ERR " .. tostring(err):gsub("\n", " ")) end
	print("EOC")
end

function __VDP(vals)
	VDP_VALS = vals
	error("__VDP_DONE", 0)
end
function D_prologue(pid)
	local ok, err = pcall(VD_FW, PROTOS[pid], VD_FX, nil, {}, 0, 6, true, VD_ENV)
	local out = { "P" }
	if VDP_VALS then
		for k, v in pairs(VDP_VALS) do
			if type(v) == "number" or type(v) == "boolean" or type(v) == "string" then
				out[#out + 1] = k .. "=" .. SER(v)
			end
		end
	else
		out[#out + 1] = "ERR=" .. tostring(err):gsub(" ", "_")
	end
	print(table.concat(out, " "))
	print("EOC")
end

function HEX(h) return (h:gsub("..", function(x) return string.char(tonumber(x, 16)) end)) end
function D_callf(name, args)
	local f = VDP_VALS and VDP_VALS[name]
	local out = { "R" }
	if type(f) == "function" then
		local r = { pcall(f, unpack(args)) }
		if r[1] then
			for i = 2, math.max(2, select("#", unpack(r))) do out[#out + 1] = SER(r[i]) end
		else
			out = { "E" }
		end
	elseif type(f) == "table" then
		out[#out + 1] = SER(f[args[1]])
	else
		out = { "E" }
	end
	print(table.concat(out, " "))
	print("EOC")
end
function D_slot(pid, path, fr, keys)
	local ok, err = pcall(function()
		local I, r = walk(pid, path)
		setfs(fr)
		local X = r[5]
		local out = { "S" }
		for _, k in ipairs(keys) do
			local ok2, v = pcall(X, k)
			out[#out + 1] = ok2 and SER(v) or "!"
		end
		print(table.concat(out, " "))
	end)
	if not ok then print("ERR " .. tostring(err):gsub("\n", " ")) end
	print("EOC")
end
function D_identify()
	local map = {}
	local G = __MOCKENV
	for _, lib in ipairs({ "string", "table", "math", "bit32", "coroutine", "utf8", "os", "debug" }) do
		if type(G[lib]) == "table" then
			for k, v in pairs(G[lib]) do if type(v) == "function" then map[v] = lib .. "." .. k end end
		end
	end
	for _, k in ipairs({ "pairs", "ipairs", "select", "unpack", "type", "typeof", "tostring", "tonumber", "error", "assert", "rawget", "rawset", "rawequal", "rawlen", "setmetatable", "getmetatable", "pcall", "xpcall", "next", "print", "newproxy", "getfenv", "setfenv" }) do
		if G[k] then map[G[k]] = map[G[k]] or k end
	end
	local out = { "I" }
	for k, v in pairs(VDP_VALS or {}) do
		if map[v] then out[#out + 1] = k .. "=" .. map[v] end
	end
	print(table.concat(out, " "))
	print("EOC")
end
function D_code(pid)
	local I = inst(pid)
	local C = I[2]
	local out = { "CODE" }
	if type(C) == "table" then
		for i = 1, #C do out[#out + 1] = SER(C[i]) end
	end
	print(table.concat(out, " "))
	print("EOC")
end

-- generic: all return values of the fetch, functions/tables referenced by index
local function serh(v)
	local t = type(v)
	if t == "function" or t == "table" or t == "userdata" then return HANDLE(v) end
	return SER(v)
end
local function serv(v)
	local t = type(v)
	if t == "table" then
		local parts = {}
		local n = 0
		for k in pairs(v) do if type(k) == "number" and k > n then n = k end end
		for i = 1, math.min(n, 64) do parts[#parts + 1] = serh(v[i]) end
		return "T{" .. table.concat(parts, ",") .. "}" .. HANDLE(v)
	end
	return serh(v)
end
function D_fetch(pid, path)
	local ok, err = pcall(function()
		local I, r = walk(pid, path)
		local out = { "R" }
		for i = 1, 10 do out[#out + 1] = serh(r[i]) end
		print(table.concat(out, " "))
	end)
	if not ok then print("ERR " .. tostring(err):gsub("\n", " ")) end
	print("EOC")
end
function D_ocall(pid, path, fr, which, args)
	local ok, err = pcall(function()
		local I, r = walk(pid, path)
		setfs(fr)
		local f = r[which]
		local a = {}
		for i, x in ipairs(args) do
			if type(x) == "string" and x:sub(1, 1) == "@" then a[i] = r[tonumber(x:sub(2))] else a[i] = x end
		end
		local res = { pcall(f, unpack(a, 1, NARGS or #args)) }
		local out = { "O" }
		if not res[1] then out = { "OERR", (tostring(res[2]):gsub(" ", "_")) } else
			for i = 2, math.max(2, #res) do out[#out + 1] = serv(res[i]) end
			for i = 1, (NARGS or #args) do
				if type(a[i]) == "table" and not HID[a[i]] then out[#out + 1] = "A" .. i .. "=" .. serv(a[i]) end
			end
		end
		print(table.concat(out, " "))
	end)
	if not ok then print("ERR " .. tostring(err):gsub("\n", " ")) end
	print("EOC")
end

function D_child8(pid, path, keys, fr)
	local ok, err = pcall(function()
		local I, r = walk(pid, path)
		setfs(fr)
		local out = { "C" }
		for _, k in ipairs(keys) do
			local ok2, v = pcall(function() return I[3][k] end)
			if ok2 and type(v) == "table" then
				local desc, b = v[1], v[2]
				local TG = setmetatable({}, { __index = function(t, i) return { "UP", i } end })
				local ok3, ups = pcall(b, nil, TG, nil, function(HO) return { "REG", HO } end)
				if not ok3 then
					out[#out + 1] = "!builder:" .. tostring(ups):gsub(" ", "_")
				else
					PROTOS[#PROTOS + 1] = desc
					local u = {}
					for i = 1, #ups do
						local e = ups[i]
						if type(e) == "table" and e[1] == "UP" then u[#u + 1] = "U:" .. tostring(e[2])
						elseif type(e) == "table" and e[1] == "REG" then u[#u + 1] = "R:" .. tostring(e[2])
						else u[#u + 1] = "?:" .. type(e) end
					end
					out[#out + 1] = tostring(#PROTOS) .. "=" .. (#u > 0 and table.concat(u, ";") or "-")
				end
			else
				out[#out + 1] = "!" .. tostring(v):gsub(" ", "_")
			end
		end
		print(table.concat(out, " "))
	end)
	if not ok then print("ERR " .. tostring(err):gsub("\n", " ")) end
	print("EOC")
end

-- ===== v8 history-driven session (instance state advances with every fetch and slot read)
local function rh(v)
	if type(v) == "table" and v.__h then return HANDLES[v.__h] end
	return v
end
local function setfs2(fr)
	for i = 1, FS_N do FS[i] = rh(fr[i]) end
end
function X_reset(pid)
	CUR = { pid = pid, I = inst(pid), r = {} }
	print("EOC")
end
function X_fetch(pc, fr)
	local ok, err = pcall(function()
		if fr then setfs2(fr) else FS[8], FS[9] = pc, true end
		local r = { CUR.I[FETCH_IDX](pc, true) }
		CUR.r = r
		local out = { "R" }
		for i = 1, 10 do out[#out + 1] = serh(r[i]) end
		print(table.concat(out, " "))
	end)
	if not ok then print("ERR " .. tostring(err):gsub("\n", " ")) end
	print("EOC")
end
local function deep(v)
	if type(v) ~= "table" then return rh(v) end
	if v.__h then return HANDLES[v.__h] end
	local t = {}
	for k, x in pairs(v) do t[k] = rh(x) end
	return t
end
function X_call(j, args, n, fr)
	local ok, err = pcall(function()
		setfs2(fr)
		local r = CUR.r
		local a = {}
		for i = 1, n do
			local x = args[i]
			if type(x) == "string" and x:sub(1, 1) == "@" then a[i] = r[tonumber(x:sub(2))] else a[i] = deep(x) end
		end
		local res = { pcall(r[j], unpack(a, 1, n)) }
		local out = { "O" }
		if not res[1] then out = { "OERR", (tostring(res[2]):gsub(" ", "_")) } else
			for i = 2, math.max(2, #res) do out[#out + 1] = serv(res[i]) end
			for i = 1, n do
				if type(a[i]) == "table" and not HID[a[i]] then out[#out + 1] = "A" .. i .. "=" .. serv(a[i]) end
			end
		end
		print(table.concat(out, " "))
	end)
	if not ok then print("ERR " .. tostring(err):gsub("\n", " ")) end
	print("EOC")
end
function X_const(k, fr)
	setfs2(fr)
	local ok2, v = pcall(function() return CUR.I[1][k] end)
	print("K " .. (ok2 and SER(v) or "!"))
	print("EOC")
end
function X_child(k, fr)
	local ok, err = pcall(function()
		setfs2(fr)
		local out = { "C" }
		local ok2, v = pcall(function() return CUR.I[3][k] end)
		if ok2 and type(v) == "table" and type(v[2]) == "table" then
			local desc = v[1]
			local pid2 = PROTOID[desc]
			if not pid2 then
				PROTOS[#PROTOS + 1] = desc
				pid2 = #PROTOS
				PROTOID[desc] = pid2
			end
			local u = {}
			for i = 1, #v[2] do
				local e = v[2][i]
				u[#u + 1] = "N" .. tostring(e[1]) .. ":" .. tostring(e[2])
			end
			out[#out + 1] = tostring(pid2) .. "=" .. (#u > 0 and table.concat(u, ";") or "N")
		elseif ok2 and type(v) == "table" then
			local desc, b = v[1], v[2]
			local TG = setmetatable({}, { __index = function(t, i) return { "UP", i } end })
			local ok3, ups = pcall(b, nil, TG, nil, function(HO) return { "REG", HO } end)
			if not ok3 then
				out[#out + 1] = "!builder:" .. tostring(ups):gsub(" ", "_")
			else
				local pid2 = PROTOID[desc]
				if not pid2 then
					PROTOS[#PROTOS + 1] = desc
					pid2 = #PROTOS
					PROTOID[desc] = pid2
				end
				local u = {}
				for i = 1, #ups do
					local e = ups[i]
					if type(e) == "table" and e[1] == "UP" then u[#u + 1] = "U:" .. tostring(e[2])
					elseif type(e) == "table" and e[1] == "REG" then u[#u + 1] = "R:" .. tostring(e[2])
					else u[#u + 1] = "?:" .. type(e) end
				end
				out[#out + 1] = tostring(pid2) .. "=" .. (#u > 0 and table.concat(u, ";") or "-")
			end
		else
			out[#out + 1] = "!" .. tostring(v):gsub(" ", "_")
		end
		print(table.concat(out, " "))
	end)
	if not ok then print("ERR " .. tostring(err):gsub("\n", " ")) end
	print("EOC")
end
function GETCUR() return CUR end
function D_callenv(name, args, n)
	local f = VDP_VALS and VDP_VALS[name]
	local a = {}
	for i = 1, n do
		if args[i] == "@ENV" then
			a[i] = setmetatable({}, { __index = function(t, k) return { __G = k } end })
		else a[i] = args[i] end
	end
	local ok, r = pcall(f, unpack(a, 1, n))
	if ok and type(r) == "function" then
		local nm
		for k, v in pairs(__MOCKENV) do if v == r and type(k) == "string" then nm = k break end end
		if not nm then
			for k, lib in pairs(__MOCKENV) do
				if type(lib) == "table" and type(k) == "string" and k ~= "_G" and k ~= "shared" then
					for j, v in pairs(lib) do if v == r and type(j) == "string" then nm = k .. "." .. j break end end
				end
				if nm then break end
			end
		end
		if nm then print("G " .. SER(nm)) print("EOC") return end
		local key = "__pred_" .. tostring(#(PREDS or {}) + 1)
		PREDS = PREDS or {}
		PREDS[#PREDS + 1] = r
		VDP_VALS[key] = r
		print("U " .. key) print("EOC") return
	end
	if ok and type(r) == "table" and r.__G ~= nil then print("G " .. SER(r.__G))
	elseif ok then print("V " .. SER(r))
	else print("E") end
	print("EOC")
end
-- index an upvalue table; functions come back as builtin names or as new helper names
function D_idxfn(name, key)
	local t = VDP_VALS and VDP_VALS[name]
	local ok, v = pcall(function() return t[key] end)
	if not ok then print("E") print("EOC") return end
	if type(v) == "function" then
		local G = __MOCKENV
		local nm
		for _, lib in ipairs({ "string", "table", "math", "bit32", "coroutine", "utf8", "os", "debug", "buffer" }) do
			if type(G[lib]) == "table" then
				for k, f in pairs(G[lib]) do if f == v then nm = lib .. "." .. k end end
			end
			if nm then break end
		end
		if not nm then
			for k, f in pairs(G) do if f == v and type(k) == "string" then nm = k break end end
		end
		local key2 = "__fn_" .. name .. "_" .. tostring(key):gsub("[^%w_]", "_")
		VDP_VALS[key2] = v
		print("F " .. key2 .. " " .. (nm or "-"))
	elseif type(v) == "table" then
		local key2 = "__tb_" .. name .. "_" .. tostring(key):gsub("[^%w_]", "_")
		VDP_VALS[key2] = v
		print("T " .. key2)
	else
		print("V " .. SER(v))
	end
	print("EOC")
end
function D_isopaque(pid)
	local ok, r = pcall(VD_FX, PROTOS[pid], false, false, VD_CTORARG)
	print("Q " .. tostring(ok and r and true or false))
	print("EOC")
end
