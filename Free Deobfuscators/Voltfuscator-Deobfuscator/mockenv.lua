-- Roblox-like sandbox environment so Voltfuscator's environment checks pass
local rawtypeof = typeof
local E = {}
for k, v in pairs(_G) do E[k] = v end

local function typed(tname, props, extra)
	local p = newproxy(true)
	local mt = getmetatable(p)
	mt.__type = tname
	mt.__index = function(_, k)
		local v = props[k]
		if v ~= nil then return v end
		if extra then return extra(k) end
		return nil
	end
	mt.__newindex = function(_, k, v) props[k] = v end
	mt.__tostring = function() return tostring(props.Name or tname) end
	return p, props
end

-- minimal JSON
local function jencode(v)
	local t = type(v)
	if t == "nil" then return "null" end
	if t == "boolean" then return tostring(v) end
	if t == "number" then return string.format("%.14g", v) end
	if t == "string" then return '"' .. v:gsub('[%c"\\]', function(c) return string.format("\\u%04x", c:byte()) end) .. '"' end
	if t == "table" then
		if #v > 0 or next(v) == nil then
			local out = {}
			for i = 1, #v do out[i] = jencode(v[i]) end
			return "[" .. table.concat(out, ",") .. "]"
		end
		local out = {}
		for k, x in pairs(v) do table.insert(out, jencode(tostring(k)) .. ":" .. jencode(x)) end
		return "{" .. table.concat(out, ",") .. "}"
	end
	return "null"
end
local function jdecode(s)
	local i = 1
	local function ws() while s:sub(i, i):match("%s") do i += 1 end end
	local val
	function val()
		ws()
		local c = s:sub(i, i)
		if c == "[" then
			i += 1; local r = {}; ws()
			if s:sub(i, i) == "]" then i += 1 return r end
			while true do table.insert(r, val()); ws(); local d = s:sub(i, i); i += 1; if d == "]" then return r end end
		elseif c == "{" then
			i += 1; local r = {}; ws()
			if s:sub(i, i) == "}" then i += 1 return r end
			while true do local k = val(); ws(); i += 1; r[k] = val(); ws(); local d = s:sub(i, i); i += 1; if d == "}" then return r end end
		elseif c == '"' then
			local j = i + 1; local out = {}
			while true do
				local ch = s:sub(j, j)
				if ch == '"' then break end
				if ch == "\\" then
					local n = s:sub(j + 1, j + 1)
					if n == "u" then table.insert(out, string.char(tonumber(s:sub(j + 2, j + 5), 16) % 256)); j += 6
					else table.insert(out, ({n = "\n", t = "\t", r = "\r"})[n] or n); j += 2 end
				else table.insert(out, ch); j += 1 end
			end
			i = j + 1
			return table.concat(out)
		elseif s:sub(i, i + 3) == "true" then i += 4 return true
		elseif s:sub(i, i + 4) == "false" then i += 5 return false
		elseif s:sub(i, i + 3) == "null" then i += 4 return nil
		else
			local num = s:match("^-?[%d%.eE+-]+", i); i += #num; return tonumber(num)
		end
	end
	return val()
end

local Signal = function()
	local p = typed("RBXScriptSignal", {})
	local props = {}
	return typed("RBXScriptSignal", {
		Connect = function() return typed("RBXScriptConnection", { Disconnect = function() end }) end,
		Wait = function() return nil end,
		Once = function() return typed("RBXScriptConnection", { Disconnect = function() end }) end,
	})
end

local mkinst
local services = {}
function mkinst(class, parent, name)
	local children = {}
	local obj, props
	props = {
		ClassName = class, Name = name or class, Parent = parent,
		IsA = function(_, c) return c == class or c == "Instance" or (class == "DataModel" and c == "ServiceProvider") end,
		GetChildren = function() return children end,
		GetDescendants = function() return children end,
		FindFirstChild = function(_, n) for _, c in ipairs(children) do if c.Name == n then return c end end return nil end,
		FindFirstChildOfClass = function(_, n) return nil end,
		FindFirstChildWhichIsA = function(_, n) return nil end,
		WaitForChild = function(_, n) local c = mkinst("Folder", obj, n) table.insert(children, c) return c end,
		Destroy = function() end,
		Clone = function() return mkinst(class, nil, name) end,
		GetPropertyChangedSignal = function() return Signal() end,
		GetAttribute = function() return nil end,
		SetAttribute = function() end,
		IsDescendantOf = function() return true end,
	}
	obj = typed("Instance", props, function(k)
		if k:match("^[A-Z]") then
			if k:match("Changed$") or k:match("Added$") or k:match("Removing$") or k:match("Began$") or k:match("Ended$") then
				local s = Signal(); props[k] = s; return s
			end
		end
		return nil
	end)
	return obj, props
end

local game, gprops = mkinst("DataModel", nil, "Game")
local workspace = mkinst("Workspace", game, "Workspace")
local function svc(name)
	if name == "Workspace" then return workspace end
	if services[name] then return services[name] end
	local s, sp = mkinst(name, game, name)
	services[name] = s
	if name == "HttpService" then
		sp.JSONEncode = function(_, v) return jencode(v) end
		sp.JSONDecode = function(_, v) return jdecode(v) end
		sp.GenerateGUID = function() return "{00000000-0000-0000-0000-000000000000}" end
		sp.HttpEnabled = true
	elseif name == "UserInputService" then
		sp.KeyboardEnabled, sp.MouseEnabled, sp.TouchEnabled, sp.GamepadEnabled = true, true, false, false
	elseif name == "Players" then
		local lp, lpp = mkinst("Player", s, "Player1")
		lpp.UserId, lpp.DisplayName, lpp.AccountAge = 1, "Player1", 100
		local ch = mkinst("Model", workspace, "Player1")
		lpp.Character = ch
		sp.LocalPlayer = lp
		sp.GetPlayers = function() return { lp } end
	elseif name == "RunService" then
		sp.IsStudio = function() return false end
		sp.IsClient = function() return true end
		sp.IsServer = function() return false end
	end
	return s
end
gprops.GetService = function(_, name) return svc(name) end
gprops.FindService = function(_, name) return svc(name) end
gprops.PlaceId, gprops.GameId, gprops.PlaceVersion, gprops.CreatorId = 0, 0, 1, 0
gprops.JobId = "11111111-2222-3333-4444-555555555555"
gprops.HttpGet = function() return "" end
gprops.HttpGetAsync = function() return "" end
gprops.IsLoaded = function() return true end
gprops.Loaded = Signal()

local function vec3(x, y, z)
	x, y, z = x or 0, y or 0, z or 0
	return (typed("Vector3", { X = x, Y = y, Z = z, Magnitude = math.sqrt(x * x + y * y + z * z) }))
end
local function udim(s, o) return (typed("UDim", { Scale = s or 0, Offset = o or 0 })) end
local function udim2(xs, xo, ys, yo) return (typed("UDim2", { X = udim(xs, xo), Y = udim(ys, yo) })) end

E.game, E.Game, E.workspace, E.Workspace = game, game, workspace, workspace
E.Instance = { new = function(c, parent) return (mkinst(c, parent)) end }
E.Vector3 = { new = vec3, zero = vec3(0, 0, 0), one = vec3(1, 1, 1) }
E.Vector2 = { new = function(x, y) return (typed("Vector2", { X = x or 0, Y = y or 0 })) end }
E.UDim = { new = udim }
E.UDim2 = { new = udim2, fromOffset = function(x, y) return udim2(0, x, 0, y) end, fromScale = function(x, y) return udim2(x, 0, y, 0) end }
E.Color3 = { new = function(r, g, b) return (typed("Color3", { R = r or 0, G = g or 0, B = b or 0 })) end,
	fromRGB = function(r, g, b) return (typed("Color3", { R = (r or 0) / 255, G = (g or 0) / 255, B = (b or 0) / 255 })) end }
E.CFrame = { new = function() return (typed("CFrame", {})) end }
E.Enum = setmetatable({}, { __index = function(_, k) return setmetatable({}, { __index = function(_, j) return k .. "." .. j end }) end })
E.task = { wait = function(t) return t or 0 end, spawn = function(f, ...) return coroutine.create(f) end, defer = function(f, ...) end, delay = function() end }
E.wait = function(t) return t or 0, 0 end
E.spawn = function() end
E.delay = function() end
E.tick = os.clock
E.time = os.clock
E.elapsedTime = os.clock
local genv = {}
E.getgenv = function() return genv end
E.getrenv = function() return E end
E.getreg = function() return {} end
E.identifyexecutor = function() return "Sandbox", "1.0" end
E.typeof = function(v)
	if type(v) == "userdata" then
		local mt = getmetatable(v)
		if type(mt) == "table" and type(rawget(mt, "__type")) == "string" then return mt.__type end
	end
	return rawtypeof(v)
end
E._G = E
E.shared = {}
E.debug = debug
__MOCKENV = E
