import os
"""Run a protected script in the sandbox and capture loadstring/load payloads."""
import sys, subprocess, os
from harness import lua_long, LUAU

HOOK = r'''
local CAPTURED = 0
local function cap(kind, s, name)
	if type(s) == "string" then
		CAPTURED += 1
		local fn = string.format("%s.%d.lua", __OUTPREFIX, CAPTURED)
		print("CAPTURE", kind, #s, fn)
		__WRITE(fn, s)
	end
end
local rl = loadstring
local function logcall(kind, ...)
	local t = {}
	for i = 1, select("#", ...) do
		local v = select(i, ...)
		if type(v) == "table" then
			local parts = {}
			for k, x in pairs(v) do if type(x) ~= "table" then table.insert(parts, tostring(k) .. "=" .. tostring(x)) end end
			t[#t + 1] = "{" .. table.concat(parts, ", ") .. "}"
		else
			t[#t + 1] = tostring(v)
		end
	end
	print("NET " .. kind .. " " .. table.concat(t, " | "))
end
local G = __MOCKENV
local gmt = getmetatable(G.game)
local oldidx = gmt.__index
gmt.__index = function(s, k)
	if k == "HttpGet" or k == "HttpGetAsync" or k == "HttpPost" or k == "HttpPostAsync" then
		return function(_, ...) logcall("game:" .. k, ...) return "" end
	end
	return oldidx(s, k)
end
local function req(t) logcall("request", t) return { StatusCode = 200, Body = "", Success = true, Headers = {} } end
G.request, G.http_request = req, req
G.syn = { request = req }
G.http = { request = req }
G.fluxus = { request = req }
G.warn = function(...) logcall("warn", ...) end
G.setclipboard = function(...) logcall("setclipboard", ...) end
local function stubload(kind, s, name)
	cap(kind, s, name)
	if __EXEC_PAYLOAD then return rl(s, name) end
	local f, e = rl(s, name)
	if not f then return nil, e end
	return function(...) print("PAYLOAD_CALLED " .. kind) return nil end
end
__MOCKENV.loadstring = function(s, name) return stubload("loadstring", s, name) end
__MOCKENV.load = function(s, name, ...) return stubload("load", s, name) end
'''

def run(path, outprefix, timeout=40):
    src = open(path, "rb").read()
    mock = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "mockenv.lua")).read()
    out = mock + "\n__OUTPREFIX = %r\n" % outprefix
    import re as _re
    m = _re.search(rb"game\.PlaceId\s*~=\s*(\d+)", src[:3000])
    if m:
        out += "do local mt = getmetatable(__MOCKENV.game) local old = mt.__index mt.__index = function(s, k) if k == 'PlaceId' then return %s end return old(s, k) end end\n" % m.group(1).decode()
    # luau has no io; emit payload as hex lines on stdout
    out += r'''
function __WRITE(fn, s)
	print("BEGINFILE " .. fn)
	local i = 1
	while i <= #s do
		local chunk = s:sub(i, i + 3999)
		print("HEX " .. (chunk:gsub(".", function(c) return string.format("%02x", string.byte(c)) end)))
		i += 4000
	end
	print("ENDFILE")
end
''' + HOOK
    body = out.encode() + b"\nlocal SRC = " + lua_long(src) + b"\n"
    body += b"local f, e = loadstring(SRC, '=target') if not f then print('LOADERR', e) return end\nsetfenv(f, __MOCKENV)\n"
    body += b"local ok, err = pcall(f)\nprint('END', ok, err)\n"
    hp = "/tmp/dynrun_%d.lua" % os.getpid()
    open(hp, "wb").write(body)
    try:
        r = subprocess.run([LUAU, hp], capture_output=True, timeout=timeout)
        stdout, stderr = r.stdout, r.stderr
    except subprocess.TimeoutExpired as e:
        stdout, stderr = e.stdout or b"", (e.stderr or b"") + b"\nTIMEOUT"
    files = []
    cur, buf = None, []
    log = []
    for line in stdout.decode("latin1").splitlines():
        if line.startswith("BEGINFILE "):
            cur, buf = line[10:], []
        elif line.startswith("HEX ") and cur:
            buf.append(bytes.fromhex(line[4:]))
        elif line == "ENDFILE" and cur:
            open(cur, "wb").write(b"".join(buf))
            files.append(cur)
            cur = None
        else:
            log.append(line)
    return files, log, stderr.decode("latin1")

if __name__ == "__main__":
    files, log, err = run(sys.argv[1], sys.argv[2])
    print("\n".join(log[-10:])); print(err[-800:]); print(files)
