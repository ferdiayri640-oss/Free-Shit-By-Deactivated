local function hex(s) return (s:gsub(".", function(c) return string.format("%02x", string.byte(c)) end)) end
local function ser(v)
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
function __VH(first, NA, HA, decode, params)
	local out = {}
	for i = 1, #HA do table.insert(out, "H " .. i .. " " .. ser(HA[i])) end
	local known = {}
	local G = __MOCKENV
	for _, n in ipairs({"select","getmetatable","setmetatable","newproxy","unpack","rawget","rawset","rawequal","type","typeof","pcall","error","tostring","tonumber","next","pairs","ipairs","getfenv","setfenv"}) do
		if G[n] ~= nil then known[G[n]] = n end
	end
	if table.unpack then known[table.unpack] = known[table.unpack] or "unpack" end
	known[G] = "ENV"
	for k, v in pairs(params) do
		table.insert(out, "P " .. k .. " " .. (known[v] or ("?" .. type(v))))
	end
	local seen = {}
	local queue = {}
	local function visit(X, yt)
		if seen[X] then
			if seen[X] ~= yt then table.insert(out, "W ytconflict " .. X) end
			return
		end
		seen[X] = yt
		table.insert(queue, X)
	end
	local function entry(idx)
		local X, yt = decode(HA[idx], 0)
		table.insert(out, "E " .. idx .. " " .. X)
		visit(X, yt)
	end
	entry(MAIN)
	local qi = 1
	local function leafof(X)
		local lo, hi = 1, #RANGES
		while lo <= hi do
			local mid = (lo + hi) // 2
			local r = RANGES[mid]
			if X < r[1] then hi = mid - 1 elseif X >= r[2] then lo = mid + 1 else return r[3] end
		end
		return nil
	end
	if RANGES then
		table.sort(RANGES, function(a, b) return a[1] < b[1] end)
	end
	while qi <= #queue do
		local X = queue[qi]; qi += 1
		local yt = seen[X]
		local b, li
		if RANGES then
			li = leafof(X)
			b = li and BLK[li]
			table.insert(out, "B " .. X .. " " .. string.format("%.17g", yt) .. " " .. tostring(li))
		else
			b = BLK[X]
			table.insert(out, "B " .. X .. " " .. string.format("%.17g", yt))
		end
		if not b then
			table.insert(out, "W noblock " .. X)
		else
			for _, i in ipairs(b.s) do
				local Y, yt2 = decode(HA[i], yt)
				table.insert(out, "S " .. X .. " " .. i .. " " .. Y)
				visit(Y, yt2)
			end
			for _, i in ipairs(b.e) do entry(i) end
			for _, k in ipairs(b.k) do
				local ok, v
				if k[3] then
					local wt = params["__WR_" .. k[3]]
					ok, v = pcall(function() return wt[k[4]](k[5], k[2], yt) end)
				else
					ok, v = pcall(NA, k[1], k[2], yt)
				end
				table.insert(out, "K " .. X .. " " .. k[1] .. " " .. k[2] .. " " .. (ok and ser(v) or ("!err" .. tostring(v):gsub(" ", "_"))))
			end
		end
	end
	print(table.concat(out, "\n"))
	error("__VOLT_DONE", 0)
end
