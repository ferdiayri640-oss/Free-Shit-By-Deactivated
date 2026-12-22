-- relua Roblox environment emulator
-- https://discord.gg/yt7dRnGYMQ
--
-- A faithful-enough mock of the Roblox datatypes + DataModel so that scripts
-- which gate themselves behind an engine-identity guard (LuaQ 2.5 / 2.7 / 2.8 / 2.8.1, etc.) will
-- run OUTSIDE Roblox under instrumentation. The guard's detectors are mostly
-- internal-consistency checks (a clone matches its parent, a transform
-- round-trips), so correct self-consistent implementations satisfy them without
-- reproducing Roblox's exact numbers.
--
-- make_env(log) -> env table (real primitives + mocked datatypes + sink hooks).
-- The hooks append human-readable lines to `log`; they DO NOT perform real HTTP,
-- clipboard or file side effects.

local real_typeof   = typeof
local real_setmeta  = setmetatable
local real_getmeta  = getmetatable

-- per-run context (one env runs at a time): universal proxy + loop budget + log
local CTX = {
  proxy = function() return nil end,
  budget = function() end,
  add = function() end,
  log = function() end,
  name = function(_, h) return tostring(h or "v") end,
  render = function(v) return tostring(v) end,
  guard_done = false,
  guard_end = nil,      -- which signal ended the guard phase (for the report)
  guard_lines = {},     -- lines seen before the guard ended (fallback report)
  -- HTTP replay (LuaQ 2.7 stream loaders fetch their chunk keys from a server).
  -- responses[method.." "..url.."\n"..body] = { code=, body= } supplied by the
  -- runner; anything not answered is queued in `pending` for the runner to see.
  http_responses = {},
  http_pending = {},
  http_seen = {},
  clock = nil,
}

-- relua bridge (patched luau runtime): streamed trace channels + a synchronous
-- host RPC used for --live key-server traffic. nil on a stock luau binary, in
-- which case everything falls back to the old buffered / replay behaviour.
local BRIDGE, OPTS = nil, {}
local function emit(line, chan) if BRIDGE then BRIDGE.emit(line, chan or "trace") end end
local function host_of(u) return (tostring(u):match("^%a+://([^/]+)") or ""):lower() end

-- Optional Roblox API dump (real classes + enums), injected via set_api().
-- When present, the mock gains real IsA hierarchy, service recognition,
-- event/method awareness, typed property defaults, and real Enum values.
local API = { enums = nil, classes = nil }
local function api_isa(className, target)
  if target == "Instance" or className == target then return true end
  if not API.classes then return false end
  local n = className
  while n do
    if n == target then return true end
    local c = API.classes[n]; n = c and c.s
  end
  return false
end
-- returns "event" | "function" | "property", and for a property its type code
local function api_member(className, k)
  if not API.classes then return nil end
  local n = className
  while n do
    local c = API.classes[n]; if not c then return nil end
    if c.ev and c.ev[k] then return "event" end
    if c.fn and c.fn[k] then return "function" end
    if c.pr and c.pr[k] then return "property", c.pr[k] end
    n = c.s
  end
  return nil
end
local function api_is_service(className)
  local c = API.classes and API.classes[className]
  return c and c.svc == 1 or false
end
local sqrt, acos, cos, sin, abs = math.sqrt, math.acos, math.cos, math.sin, math.abs

----------------------------------------------------------------------
-- SHA-256 (hex) for EncodingService / crypt
----------------------------------------------------------------------
-- patched-luau natives (nil on a stock binary): sha256 + watchdog
local RB = (type(__relua)=="table") and __relua or nil
local NATIVE_SHA = RB and type(RB.sha256)=="function" and RB.sha256 or nil
local _HASH = (function()
  local band,bor,bxor,bnot = bit32.band,bit32.bor,bit32.bxor,bit32.bnot
  local rrot,rsh,lsh = bit32.rrotate,bit32.rshift,bit32.lshift
  local K={0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2}
  local function be32(n) return string.char(band(rsh(n,24),255),band(rsh(n,16),255),band(rsh(n,8),255),band(n,255)) end
  local function sha(msg)
    msg=tostring(msg)
    local h0,h1,h2,h3=0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a
    local h4,h5,h6,h7=0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    local bitlen=#msg*8
    msg=msg.."\128"
    while (#msg%64)~=56 do msg=msg.."\0" end
    msg=msg..be32(math.floor(bitlen/4294967296))..be32(bitlen%4294967296)
    local w={}
    for chunk=1,#msg,64 do
      for i=0,15 do local a,b,c,d=string.byte(msg,chunk+i*4,chunk+i*4+3); w[i]=bor(lsh(a,24),lsh(b,16),lsh(c,8),d) end
      for i=16,63 do local v15,v2=w[i-15],w[i-2]
        local s0=bxor(rrot(v15,7),rrot(v15,18),rsh(v15,3)); local s1=bxor(rrot(v2,17),rrot(v2,19),rsh(v2,10))
        w[i]=band(w[i-16]+s0+w[i-7]+s1,0xffffffff) end
      local a,b,c,d,e,f,g,h=h0,h1,h2,h3,h4,h5,h6,h7
      for i=0,63 do
        local S1=bxor(rrot(e,6),rrot(e,11),rrot(e,25)); local ch=bxor(band(e,f),band(bnot(e),g))
        local t1=band(h+S1+ch+K[i+1]+w[i],0xffffffff)
        local S0=bxor(rrot(a,2),rrot(a,13),rrot(a,22)); local maj=bxor(band(a,b),band(a,c),band(b,c))
        local t2=band(S0+maj,0xffffffff)
        h=g;g=f;f=e;e=band(d+t1,0xffffffff);d=c;c=b;b=a;a=band(t1+t2,0xffffffff)
      end
      h0=band(h0+a,0xffffffff);h1=band(h1+b,0xffffffff);h2=band(h2+c,0xffffffff);h3=band(h3+d,0xffffffff)
      h4=band(h4+e,0xffffffff);h5=band(h5+f,0xffffffff);h6=band(h6+g,0xffffffff);h7=band(h7+h,0xffffffff)
    end
    return be32(h0)..be32(h1)..be32(h2)..be32(h3)..be32(h4)..be32(h5)..be32(h6)..be32(h7)
  end
  -- LuaQ 2.8 refuses to run without a native-looking digest and then pushes
  -- every chunk MAC through it; the pure-Lua digest above (~1us/byte) was the
  -- bulk of the runtime, so prefer the bridge's C implementation when present.
  if NATIVE_SHA then local lua_sha = sha; sha = function(msg) return NATIVE_SHA(tostring(msg)) end end
  local function tohex(s) return (s:gsub(".",function(c) return string.format("%02x",string.byte(c)) end)) end
  local function hmac(key,msg)
    key=tostring(key); msg=tostring(msg)
    if #key>64 then key=sha(key) end
    key=key..string.rep("\0",64-#key)
    local o,i={},{}
    for n=1,64 do local b=string.byte(key,n); o[n]=string.char(bxor(b,0x5c)); i[n]=string.char(bxor(b,0x36)) end
    return sha(table.concat(o)..sha(table.concat(i)..msg))
  end
  return { sha=sha, tohex=tohex, sha_hex=function(m) return tohex(sha(m)) end,
           hmac=hmac, hmac_hex=function(k,m) return tohex(hmac(k,m)) end }
end)()

----------------------------------------------------------------------
-- Vector3
----------------------------------------------------------------------
local Vector3 = {}
local V3mt = { __robloxType = "Vector3" }
local function v3(x,y,z) return real_setmeta({x=x or 0,y=y or 0,z=z or 0}, V3mt) end
V3mt.__index = function(self, k)
  if k=="X" then return self.x elseif k=="Y" then return self.y elseif k=="Z" then return self.z
  elseif k=="Magnitude" then return sqrt(self.x*self.x+self.y*self.y+self.z*self.z)
  elseif k=="Unit" then local m=sqrt(self.x*self.x+self.y*self.y+self.z*self.z); if m==0 then m=1 end return v3(self.x/m,self.y/m,self.z/m)
  elseif k=="Dot" then return function(a,b) return a.x*b.x+a.y*b.y+a.z*b.z end
  elseif k=="Cross" then return function(a,b) return v3(a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x) end
  elseif k=="Lerp" then return function(a,b,t) return v3(a.x+(b.x-a.x)*t,a.y+(b.y-a.y)*t,a.z+(b.z-a.z)*t) end
  end
  return nil
end
V3mt.__add = function(a,b) return v3(a.x+b.x,a.y+b.y,a.z+b.z) end
V3mt.__sub = function(a,b) return v3(a.x-b.x,a.y-b.y,a.z-b.z) end
V3mt.__mul = function(a,b) if type(b)=="number" then return v3(a.x*b,a.y*b,a.z*b) elseif type(a)=="number" then return v3(b.x*a,b.y*a,b.z*a) else return v3(a.x*b.x,a.y*b.y,a.z*b.z) end end
V3mt.__div = function(a,b) if type(b)=="number" then return v3(a.x/b,a.y/b,a.z/b) else return v3(a.x/b.x,a.y/b.y,a.z/b.z) end end
V3mt.__unm = function(a) return v3(-a.x,-a.y,-a.z) end
V3mt.__eq  = function(a,b) return a.x==b.x and a.y==b.y and a.z==b.z end
V3mt.__tostring = function(a) return string.format("%g, %g, %g",a.x,a.y,a.z) end
Vector3.new = function(x,y,z) return v3(x,y,z) end
Vector3.zero = v3(0,0,0); Vector3.one = v3(1,1,1)
Vector3.xAxis=v3(1,0,0); Vector3.yAxis=v3(0,1,0); Vector3.zAxis=v3(0,0,1)

----------------------------------------------------------------------
-- Vector2
----------------------------------------------------------------------
local V2mt = { __robloxType = "Vector2" }
local function v2(x,y) return real_setmeta({x=x or 0,y=y or 0}, V2mt) end
V2mt.__index = function(self,k)
  if k=="X" then return self.x elseif k=="Y" then return self.y
  elseif k=="Magnitude" then return sqrt(self.x*self.x+self.y*self.y)
  elseif k=="Unit" then local m=sqrt(self.x*self.x+self.y*self.y); if m==0 then m=1 end return v2(self.x/m,self.y/m) end
  return nil
end
V2mt.__add=function(a,b) return v2(a.x+b.x,a.y+b.y) end
V2mt.__sub=function(a,b) return v2(a.x-b.x,a.y-b.y) end
V2mt.__eq =function(a,b) return a.x==b.x and a.y==b.y end
local Vector2 = { new=function(x,y) return v2(x,y) end, zero=v2(0,0), one=v2(1,1) }

----------------------------------------------------------------------
-- CFrame (position + 3x3 rotation, row-major)
----------------------------------------------------------------------
local CFrame = {}
local CFmt = { __robloxType = "CFrame" }
local function cframe(pos, R)
  return real_setmeta({ p = pos or v3(0,0,0), R = R or {1,0,0, 0,1,0, 0,0,1} }, CFmt)
end
local function matmulvec(R, x,y,z)   -- R * [x,y,z]
  return R[1]*x+R[2]*y+R[3]*z, R[4]*x+R[5]*y+R[6]*z, R[7]*x+R[8]*y+R[9]*z
end
local function matTmulvec(R, x,y,z)  -- R^T * [x,y,z]
  return R[1]*x+R[4]*y+R[7]*z, R[2]*x+R[5]*y+R[8]*z, R[3]*x+R[6]*y+R[9]*z
end
CFmt.__index = function(self, k)
  if k=="Position" or k=="p" then return self.p
  elseif k=="X" then return self.p.x elseif k=="Y" then return self.p.y elseif k=="Z" then return self.p.z
  elseif k=="PointToWorldSpace" then return function(_, pt) local x,y,z=matmulvec(self.R,pt.x,pt.y,pt.z); return v3(x+self.p.x,y+self.p.y,z+self.p.z) end
  elseif k=="PointToObjectSpace" then return function(_, pt) local dx,dy,dz=pt.x-self.p.x,pt.y-self.p.y,pt.z-self.p.z; local x,y,z=matTmulvec(self.R,dx,dy,dz); return v3(x,y,z) end
  elseif k=="VectorToWorldSpace" then return function(_, vv) local x,y,z=matmulvec(self.R,vv.x,vv.y,vv.z); return v3(x,y,z) end
  elseif k=="VectorToObjectSpace" then return function(_, vv) local x,y,z=matTmulvec(self.R,vv.x,vv.y,vv.z); return v3(x,y,z) end
  elseif k=="Inverse" then return function(_) local R=self.R; local iR={R[1],R[4],R[7],R[2],R[5],R[8],R[3],R[6],R[9]}; local px,py,pz=matTmulvec(self.R,-self.p.x,-self.p.y,-self.p.z); return cframe(v3(px,py,pz),iR) end
  elseif k=="ToAxisAngle" then return function(_)
      local R=self.R
      local tr=R[1]+R[5]+R[9]
      local c=(tr-1)/2; if c>1 then c=1 elseif c<-1 then c=-1 end
      local angle=acos(c)
      local s=sin(angle)
      local ax,ay,az
      if abs(s)<1e-9 then ax,ay,az=1,0,0 else
        ax=(R[8]-R[6])/(2*s); ay=(R[3]-R[7])/(2*s); az=(R[4]-R[2])/(2*s)
      end
      return v3(ax,ay,az), angle
    end
  elseif k=="GetComponents" or k=="components" then return function(_) local R=self.R; return self.p.x,self.p.y,self.p.z,R[1],R[2],R[3],R[4],R[5],R[6],R[7],R[8],R[9] end
  elseif k=="LookVector" then return v3(-self.R[3],-self.R[6],-self.R[9])
  elseif k=="RightVector" then return v3(self.R[1],self.R[4],self.R[7])
  elseif k=="UpVector" then return v3(self.R[2],self.R[5],self.R[8])
  end
  return nil
end
CFmt.__add = function(a,b) return cframe(v3(a.p.x+b.x,a.p.y+b.y,a.p.z+b.z), a.R) end
CFmt.__sub = function(a,b) return cframe(v3(a.p.x-b.x,a.p.y-b.y,a.p.z-b.z), a.R) end
CFmt.__mul = function(a,b)
  if real_getmeta(b)==CFmt then
    local A,B=a.R,b.R; local C={}
    for r=0,2 do for col=0,2 do local s=0; for k=0,2 do s=s+A[r*3+k+1]*B[k*3+col+1] end C[r*3+col+1]=s end end
    local bx,by,bz=matmulvec(a.R,b.p.x,b.p.y,b.p.z)
    return cframe(v3(a.p.x+bx,a.p.y+by,a.p.z+bz),C)
  else -- CFrame * Vector3 -> Vector3 (world point)
    local x,y,z=matmulvec(a.R,b.x,b.y,b.z); return v3(x+a.p.x,y+a.p.y,z+a.p.z)
  end
end
CFmt.__eq = function(a,b)
  if a.p.x~=b.p.x or a.p.y~=b.p.y or a.p.z~=b.p.z then return false end
  for i=1,9 do if a.R[i]~=b.R[i] then return false end end
  return true
end
CFmt.__tostring = function(a) return string.format("%g, %g, %g",a.p.x,a.p.y,a.p.z) end
CFrame.new = function(x,y,z) if type(x)=="table" then return cframe(x) end return cframe(v3(x or 0,y or 0,z or 0)) end
CFrame.identity = cframe()
CFrame.fromAxisAngle = function(axis, theta)
  local m = sqrt(axis.x*axis.x+axis.y*axis.y+axis.z*axis.z); if m==0 then m=1 end
  local ux,uy,uz = axis.x/m, axis.y/m, axis.z/m
  local c,s = cos(theta), sin(theta); local t=1-c
  local R = {
    t*ux*ux+c,    t*ux*uy-s*uz, t*ux*uz+s*uy,
    t*ux*uy+s*uz, t*uy*uy+c,    t*uy*uz-s*ux,
    t*ux*uz-s*uy, t*uy*uz+s*ux, t*uz*uz+c,
  }
  return cframe(v3(0,0,0), R)
end
CFrame.Angles = function(rx,ry,rz)
  local cf = CFrame.fromAxisAngle(v3(1,0,0),rx) * CFrame.fromAxisAngle(v3(0,1,0),ry) * CFrame.fromAxisAngle(v3(0,0,1),rz)
  return cf
end
CFrame.fromEulerAnglesXYZ = CFrame.Angles
CFrame.lookAt = function(pos, target) return cframe(pos) end

----------------------------------------------------------------------
-- UDim / UDim2
----------------------------------------------------------------------
local UDimMt = { __robloxType="UDim" }
local function udim(s,o) return real_setmeta({Scale=s or 0,Offset=o or 0},UDimMt) end
UDimMt.__index = function(self,k) if k=="Scale" then return rawget(self,"Scale") elseif k=="Offset" then return rawget(self,"Offset") end return nil end
UDimMt.__eq = function(a,b) return a.Scale==b.Scale and a.Offset==b.Offset end
local UDim = { new=function(s,o) return udim(s,o) end }

local UDim2mt = { __robloxType="UDim2" }
local function udim2(sx,ox,sy,oy) return real_setmeta({X=udim(sx,ox),Y=udim(sy,oy)}, UDim2mt) end
UDim2mt.__index = function(self,k)
  if k=="X" then return rawget(self,"X") elseif k=="Y" then return rawget(self,"Y")
  elseif k=="Width" then return rawget(self,"X") elseif k=="Height" then return rawget(self,"Y") end
  return nil
end
UDim2mt.__eq = function(a,b) return a.X.Scale==b.X.Scale and a.X.Offset==b.X.Offset and a.Y.Scale==b.Y.Scale and a.Y.Offset==b.Y.Offset end
UDim2mt.__add = function(a,b) return udim2(a.X.Scale+b.X.Scale,a.X.Offset+b.X.Offset,a.Y.Scale+b.Y.Scale,a.Y.Offset+b.Y.Offset) end
UDim2mt.__tostring = function(a) return string.format("{%g, %d},{%g, %d}",a.X.Scale,a.X.Offset,a.Y.Scale,a.Y.Offset) end
local UDim2 = {
  new=function(sx,ox,sy,oy) return udim2(sx,ox,sy,oy) end,
  fromScale=function(sx,sy) return udim2(sx,0,sy,0) end,
  fromOffset=function(ox,oy) return udim2(0,ox,0,oy) end,
}

----------------------------------------------------------------------
-- Color3 / BrickColor / misc value types
----------------------------------------------------------------------
local C3mt={__robloxType="Color3"}
local function color3(r,g,b) return real_setmeta({R=r or 0,G=g or 0,B=b or 0},C3mt) end
C3mt.__index=function(self,k) if k=="R" then return rawget(self,"R") elseif k=="G" then return rawget(self,"G") elseif k=="B" then return rawget(self,"B") end return nil end
C3mt.__eq=function(a,b) return a.R==b.R and a.G==b.G and a.B==b.B end
local Color3={ new=function(r,g,b) return color3(r,g,b) end, fromRGB=function(r,g,b) return color3((r or 0)/255,(g or 0)/255,(b or 0)/255) end }

local function simpleValue(name) local mt={__robloxType=name,__index=function() return function() end end}; return real_setmeta({new=function(...) return real_setmeta({},mt) end},{__index=function() return function(...) return real_setmeta({},mt) end end}) end

----------------------------------------------------------------------
-- Random (deterministic, clone-consistent)
----------------------------------------------------------------------
local RandMt = { __robloxType="Random" }
local band,bxor,lsh,rsh = bit32.band,bit32.bxor,bit32.lshift,bit32.rshift
local function rnd_next(st)
  local x=st.s0; local y=st.s1
  st.s0=y
  x=bxor(x, band(lsh(x,13),0xffffffff))
  x=bxor(x, rsh(x,17))
  x=bxor(x, bxor(y, rsh(y,26)))
  st.s1=band(x,0xffffffff)
  return band(st.s0 + st.s1, 0xffffffff)
end
local function makeRandom(seed)
  seed = tonumber(seed) or 0
  local s0 = band(math.floor(abs(seed)) + 0x9e3779b9, 0xffffffff)
  local s1 = band(math.floor(abs(seed))*2654435761 + 1, 0xffffffff)
  if s0==0 and s1==0 then s0=1 end
  local st = { s0=s0, s1=s1 }
  local obj
  obj = real_setmeta({ _st=st }, {
    __robloxType="Random",
    __index = function(_, k)
      if k=="NextInteger" then return function(_, a,b) a=a or 0; b=b or 1; local r=rnd_next(st); return a + (r % (b-a+1)) end
      elseif k=="NextNumber" then return function(_, a,b) local r=rnd_next(st)/4294967296; if a and b then return a+(b-a)*r end return r end
      elseif k=="Clone" then return function(_) local c=makeRandom(0); c._st.s0=st.s0; c._st.s1=st.s1; return c end
      elseif k=="NextUnitVector" then return function(_) return v3(0,1,0) end
      elseif k=="Shuffle" then return function(_, t) return t end end
      return nil
    end,
  })
  return obj
end
local Random = { new = function(seed) return makeRandom(seed) end }

----------------------------------------------------------------------
-- Enum
----------------------------------------------------------------------
local EnumItemMt = { __robloxType="EnumItem" }
local function enumItem(enum, name, value)
  return real_setmeta({ Name=name, Value=value, EnumType=enum }, EnumItemMt)
end
local EnumMt = { __robloxType="Enum" }
local enumRegistry = {}
local function makeEnum(name)
  if enumRegistry[name] then return enumRegistry[name] end
  local items, byName, byValue = {}, {}, {}
  local counter = 0
  local enum
  -- resolve or mint an item; real values come from the API dump when present
  local function getItem(k)
    local it = byName[k]
    if not it then
      local v = API.enums and API.enums[name] and API.enums[name][k]
      if v == nil then v = counter end
      if v >= counter then counter = v + 1 end
      it = enumItem(enum, k, v)
      byName[k]=it; byValue[v]=it; items[#items+1]=it
    end
    return it
  end
  enum = real_setmeta({ _name=name }, {
    __robloxType="Enum",
    __index = function(_, k)
      if k=="GetEnumItems" then
        if API.enums and API.enums[name] then for nm in pairs(API.enums[name]) do getItem(nm) end end
        return function() local r={} for _,it in ipairs(items) do r[#r+1]=it end return r end
      end
      if k=="FromName" then return function(_, n) return getItem(tostring(n)) end end
      if k=="FromValue" then return function(_, v)
        if byValue[v] then return byValue[v] end
        if API.enums and API.enums[name] then for nm,val in pairs(API.enums[name]) do if val==v then return getItem(nm) end end end
        return byValue[v]
      end end
      return getItem(tostring(k))
    end,
    __tostring = function() return "Enum."..name end,
  })
  enumRegistry[name] = enum
  return enum
end
local Enum = real_setmeta({}, {
  __robloxType="Enum",
  __index = function(_, k) return makeEnum(tostring(k)) end,
})

----------------------------------------------------------------------
-- Path2DControlPoint
----------------------------------------------------------------------
local P2DCPmt = { __robloxType="Path2DControlPoint" }
local function path2dcp(pos, left, right)
  return real_setmeta({ Position=pos or udim2(0,0,0,0), LeftTangent=left or udim2(0,0,0,0), RightTangent=right or udim2(0,0,0,0) }, P2DCPmt)
end
P2DCPmt.__index = function(self, k) return rawget(self, k) end
P2DCPmt.__eq = function(a,b) return a.Position==b.Position and a.LeftTangent==b.LeftTangent and a.RightTangent==b.RightTangent end
local Path2DControlPoint = { new = function(pos,left,right) return path2dcp(pos,left,right) end }

----------------------------------------------------------------------
-- FloatCurveKey (LuaQ 2.7 guard)
----------------------------------------------------------------------
local FCKmt = { __robloxType="FloatCurveKey" }
FCKmt.__index = function(self, k) return rawget(self, "_"..tostring(k)) end
FCKmt.__eq = function(a,b) return a._Time==b._Time and a._Value==b._Value and a._Interpolation==b._Interpolation end
FCKmt.__tostring = function(a) return string.format("%g, %g", a._Time, a._Value) end
local function isEnumItem(v) return type(v)=="table" and real_getmeta(v)==EnumItemMt end
local FloatCurveKey = {
  new = function(t, v, interp)
    if type(t)~="number" or type(v)~="number" then error("invalid argument to FloatCurveKey.new", 2) end
    if interp==nil then interp = Enum.KeyInterpolationMode.Linear
    elseif not isEnumItem(interp) then error("invalid argument #3 to 'new' (EnumItem expected)", 2) end
    return real_setmeta({ _Time=t, _Value=v, _Interpolation=interp, _LeftTangent=0, _RightTangent=0 }, FCKmt)
  end,
}

----------------------------------------------------------------------
-- InstanceHandle (LuaQ 2.7 guard): one handle per instance, :Get() returns it
----------------------------------------------------------------------
local IHmt = { __robloxType="InstanceHandle" }
local handleCache = real_setmeta({}, { __mode="k" })
IHmt.__index = function(self, k)
  if k=="Get" then return function(h) return rawget(h, "_inst") end end
  return nil
end
IHmt.__eq = function(a,b) return rawget(a,"_inst")==rawget(b,"_inst") end
IHmt.__tostring = function() return "InstanceHandle" end
local InstanceHandle = {
  new = function(inst)
    if type(inst)~="table" then error("invalid argument #1 to 'new' (Instance expected)", 2) end
    local h = handleCache[inst]
    if not h then h = real_setmeta({ _inst=inst }, IHmt); handleCache[inst] = h end
    return h
  end,
}

----------------------------------------------------------------------
-- Instance tree
----------------------------------------------------------------------
local InstMt = { __robloxType="Instance" }

-- minimal JSON for HttpService (2.7 loaders JSON-encode their key-server requests)
local JSON = {}
do
  local esc = { ['"']='\\"', ['\\']='\\\\', ['\b']='\\b', ['\f']='\\f', ['\n']='\\n', ['\r']='\\r', ['\t']='\\t' }
  local function enc(v, seen)
    local t = type(v)
    if t=="nil" then return "null" end
    if t=="boolean" then return tostring(v) end
    if t=="number" then if v~=v or v==math.huge or v==-math.huge then return "null" end
      if v==math.floor(v) and abs(v)<2^53 then return string.format("%d", v) end return string.format("%.17g", v) end
    if t=="string" then return '"'..v:gsub('[%c"\\]', function(c) return esc[c] or string.format("\\u%04x", c:byte()) end)..'"' end
    if t=="table" then
      seen = seen or {}; if seen[v] then error("cyclic table", 0) end; seen[v]=true
      local n = #v; local parts = {}
      if n>0 or next(v)==nil then
        for i=1,n do parts[i]=enc(v[i], seen) end
        seen[v]=nil; return "["..table.concat(parts, ",").."]"
      end
      local keys = {}
      for k in pairs(v) do keys[#keys+1]=tostring(k) end
      table.sort(keys)
      for _,k in ipairs(keys) do local x=v[k]; if x==nil then x=v[tonumber(k)] end parts[#parts+1]=enc(k)..":"..enc(x, seen) end
      seen[v]=nil; return "{"..table.concat(parts, ",").."}"
    end
    return '"'..tostring(v)..'"'
  end
  JSON.encode = function(v) return enc(v) end
  JSON.decode = function(s)
    s = tostring(s); local i = 1
    local function ws() i = s:find("[^ \t\r\n]", i) or #s+1 end
    local val
    local function str()
      i = i + 1; local out = {}
      while true do
        local c = s:sub(i,i)
        if c=="" then error("unterminated string", 0) end
        if c=='"' then i = i + 1; break end
        if c=="\\" then
          local e = s:sub(i+1,i+1)
          local m = { b="\b", f="\f", n="\n", r="\r", t="\t" }
          if e=="u" then out[#out+1] = utf8.char(tonumber(s:sub(i+2,i+5),16)); i = i + 6
          else out[#out+1] = m[e] or e; i = i + 2 end
        else out[#out+1] = c; i = i + 1 end
      end
      return table.concat(out)
    end
    val = function()
      ws(); local c = s:sub(i,i)
      if c=="{" then i=i+1; local r={}; ws(); if s:sub(i,i)=="}" then i=i+1 return r end
        while true do ws(); local k=str(); ws(); i=i+1; r[k]=val(); ws(); local d=s:sub(i,i); i=i+1; if d=="}" then return r end end
      elseif c=="[" then i=i+1; local r={}; ws(); if s:sub(i,i)=="]" then i=i+1 return r end
        while true do r[#r+1]=val(); ws(); local d=s:sub(i,i); i=i+1; if d=="]" then return r end end
      elseif c=='"' then return str()
      elseif s:sub(i,i+3)=="true" then i=i+4 return true
      elseif s:sub(i,i+4)=="false" then i=i+5 return false
      elseif s:sub(i,i+3)=="null" then i=i+4 return nil
      else local n = s:match("^-?%d+%.?%d*[eE]?[-+]?%d*", i); if not n or n=="" then error("bad json", 0) end i=i+#n return tonumber(n) end
    end
    return val()
  end
end

local function classMethods(self, cn)
  if cn=="HttpService" then
    local guid = 0
    return {
      JSONEncode=function(_, v) return JSON.encode(v) end,
      JSONDecode=function(_, s) return JSON.decode(s) end,
      GenerateGUID=function(_, braces) guid=guid+1; local g=string.format("%08x-0000-4000-8000-%012x", guid, guid); return braces==false and g or "{"..g.."}" end,
      UrlEncode=function(_, s) return (tostring(s):gsub("[^%w%-_%.~]", function(c) return string.format("%%%02X", c:byte()) end)) end,
    }
  end
  -- FloatCurve-specific (keys sorted by time, linear/constant evaluation)
  if cn=="FloatCurve" then
    local function keys() if not rawget(self,"_keys") then rawset(self,"_keys",{}) end return rawget(self,"_keys") end
    local function sortk(t) table.sort(t, function(a,b) return a._Time < b._Time end) end
    return {
      SetKeys=function(_, ks) local c={} for i,k in ipairs(ks) do c[i]=k end sortk(c); rawset(self,"_keys",c); return #c end,
      GetKeys=function(_) local c={} for i,k in ipairs(keys()) do c[i]=k end return c end,
      GetKeyAtIndex=function(_, i) return keys()[i] end,
      GetKeyIndicesAtTime=function(_, t) local ks=keys(); for i=1,#ks do if ks[i]._Time>=t then return i-1, i end end return #ks, nil end,
      InsertKey=function(_, k) local ks=keys(); ks[#ks+1]=k; sortk(ks); for i,x in ipairs(ks) do if x==k then return i end end return #ks end,
      RemoveKeyAtIndex=function(_, i, n) local ks=keys(); for _=1,(n or 1) do table.remove(ks, i) end return #ks end,
      GetValueAtTime=function(_, t)
        local ks=keys(); if #ks==0 then return nil end
        if t<=ks[1]._Time then return ks[1]._Value end
        if t>=ks[#ks]._Time then return ks[#ks]._Value end
        for i=1,#ks-1 do
          local a,b=ks[i],ks[i+1]
          if t>=a._Time and t<=b._Time then
            if t==b._Time then return b._Value end
            if a._Interpolation and a._Interpolation.Name=="Constant" then return a._Value end
            local f=(t-a._Time)/(b._Time-a._Time)
            return a._Value+(b._Value-a._Value)*f
          end
        end
        return ks[#ks]._Value
      end,
    }, { Length=function() return #keys() end }
  end
  -- Path2D-specific
  if cn=="Path2D" then
    local t = {
      SetControlPoints=function(_, pts) local c={} for i,p in ipairs(pts) do c[i]=p end rawset(self,"_cps",c) end,
      GetControlPoints=function(_) local c={} for i,p in ipairs(rawget(self,"_cps") or {}) do c[i]=p end return c end,
      GetControlPoint=function(_, i) return (rawget(self,"_cps") or {})[i] end,
      GetMaxControlPoints=function(_) return 50 end,
      UpdateControlPoint=function(_, i, cp) rawset(self,"_cps",rawget(self,"_cps") or {}); rawget(self,"_cps")[i]=cp end,
      InsertControlPoint=function(_, i, cp) rawset(self,"_cps",rawget(self,"_cps") or {}); table.insert(rawget(self,"_cps"),i,cp) end,
      RemoveControlPoint=function(_, i) rawset(self,"_cps",rawget(self,"_cps") or {}); table.remove(rawget(self,"_cps"),i) end,
      GetLength=function(_) return 100 end,
      GetPositionOnCurve=function(_, t) return udim2(0,0,0,0) end,
      GetTangentOnCurve=function(_, t) return v2(1,0) end,
      GetPositionOnCurveArcLength=function(_, t) return udim2(0,0,0,0) end,
      GetTangentOnCurveArcLength=function(_, t) return v2(1,0) end,
      GetBoundingRect=function(_) return real_setmeta({Min=v2(0,0),Max=v2(1,1),Width=1,Height=1},{__robloxType="Rect",__index=function(s,k) return rawget(s,k) end}) end,
    }
    return t
  end
  return nil
end

-- child names that must NOT resolve to a proxy (loader probes for optional remotes)
local NIL_CHILDREN = { LuaqSeal=true }

-- guard phase -> payload phase. 2.5/2.7 end their engine probe by destroying a
-- ScreenGui; 2.8.1 has no ScreenGui probe at all (FloatCurve only), so that
-- signal never fired and every payload line was silently dropped. A stream
-- build cannot open its key-server session before the guard has passed, so the
-- first handshake request is an equally reliable end-of-guard signal.
local function end_guard(reason)
  if CTX.guard_done then return end
  CTX.guard_done = true
  CTX.guard_end = reason
  CTX.add("-- [guard passed: " .. reason .. "]")
end

local makeInstance
-- Roblox semantics: the clone is unparented, and any property that references an
-- instance inside the cloned subtree (ObjectValue.Value, Weld.Part0, ...) is
-- remapped to the corresponding copy.
local function cloneInstance(root)
  local map = {}
  local function copy(src)
    local c = makeInstance(src.ClassName)
    map[src] = c
    for k,v in pairs(src._attrs) do c._attrs[k]=v end
    if rawget(src,"_cps") then local n={} for i,p in ipairs(rawget(src,"_cps")) do n[i]=p end rawset(c,"_cps",n) end
    if rawget(src,"_keys") then local n={} for i,p in ipairs(rawget(src,"_keys")) do n[i]=p end rawset(c,"_keys",n) end
    for _,ch in ipairs(src._children) do local cc=copy(ch); cc._props.Parent=c; c._children[#c._children+1]=cc end
    return c
  end
  local top = copy(root)
  local function props(src)
    local c = map[src]
    for k,v in pairs(src._props) do
      if k~="Parent" then c._props[k] = (type(v)=="table" and map[v]) or v end
    end
    for _,ch in ipairs(src._children) do props(ch) end
  end
  props(root)
  return top
end

makeInstance = function(className)
  local self = { ClassName=tostring(className), _props={}, _attrs={}, _children={} }
  local function vn() return CTX.name(self, self.ClassName) end
  -- log a method call as  var.Method(var, args...)   (envy-logger dot-form)
  local function logc(mname, ...)
    local parts = { vn() }
    local n = select("#", ...)
    for i=1, math.min(n, 8) do parts[#parts+1] = CTX.render((select(i, ...))) end
    CTX.log(vn().."."..mname.."("..table.concat(parts, ", ")..")")
  end
  local methods = {
    GetService=nil,
    IsA=function(_, c) return api_isa(self.ClassName, tostring(c)) end,
    Clone=function(_) logc("Clone"); return cloneInstance(self) end,
    Destroy=function(_)
      -- the guard's final act is destroying its probe ScreenGui; use that as the
      -- "guard finished" signal so everything after it is payload-only.
      if self.ClassName=="ScreenGui" and not CTX.guard_done then
        end_guard("probe ScreenGui destroyed")
      else
        logc("Destroy")
      end
      local p=self._props.Parent
      if p and type(p)=="table" and rawget(p,"_children") then for i,ch in ipairs(p._children) do if ch==self then table.remove(p._children,i) break end end end
      self._props.Parent=nil
      local function rec(o) for _,ch in ipairs(o._children) do ch._props.Parent=nil; rec(ch) end o._children={} end
      rec(self)
    end,
    FindFirstChild=function(_, ...)
      local n=(select(1,...))
      for _,ch in ipairs(self._children) do if (ch._props.Name or ch.Name)==n then logc("FindFirstChild", ...); return ch end end
      -- LuaQ 2.7 asks for a server "seal" remote; outside a sealed game it is absent
      -- and the loader uses its local key path. Answer nil (and keep it out of the trace).
      if NIL_CHILDREN[n] then return nil end
      logc("FindFirstChild", ...)
      return CTX.proxy(vn()..".FindFirstChild_ret")
    end,
    FindFirstChildOfClass=function(_, ...) logc("FindFirstChildOfClass", ...); local c=(select(1,...)); for _,ch in ipairs(self._children) do if ch.ClassName==c then return ch end end return CTX.proxy(vn()..".FindFirstChildOfClass_ret") end,
    FindFirstChildWhichIsA=function(_, ...) logc("FindFirstChildWhichIsA", ...); local c=(select(1,...)); for _,ch in ipairs(self._children) do if ch.ClassName==c then return ch end end return CTX.proxy(vn()..".FindFirstChildWhichIsA_ret") end,
    FindFirstAncestor=function(_, ...) logc("FindFirstAncestor", ...); return CTX.proxy(vn()..".FindFirstAncestor_ret") end,
    WaitForChild=function(_, ...) logc("WaitForChild", ...); local n=(select(1,...)); for _,ch in ipairs(self._children) do if (ch._props.Name or ch.Name)==n then return ch end end return CTX.proxy(vn()..".WaitForChild_ret") end,
    GetChildren=function(_) logc("GetChildren"); local r={} for i,ch in ipairs(self._children) do r[i]=ch end return r end,
    GetDescendants=function(_) logc("GetDescendants"); local r={}; local function rec(o) for _,ch in ipairs(o._children) do r[#r+1]=ch; rec(ch) end end rec(self); return r end,
    SetAttribute=function(_, name, val)
      local t=type(val)
      if t=="function" or t=="thread" then error("bad attribute value",0) end
      self._attrs[name]=val
      logc("SetAttribute", name, val)
    end,
    GetAttribute=function(_, name) return self._attrs[name] end,
    GetAttributes=function(_) local r={} for k,v in pairs(self._attrs) do r[k]=v end return r end,
    Connect=function() return { Disconnect=function() end, Connected=true } end,
    GetPropertyChangedSignal=function(_, ...) return CTX.proxy(vn()..".GetPropertyChangedSignal_ret") end,
    GetAttributeChangedSignal=function(_, ...) return CTX.proxy(vn()..".GetAttributeChangedSignal_ret") end,
  }
  local cm, getters = classMethods(self, className)
  if cm then for k,v in pairs(cm) do methods[k]=v end end

  return real_setmeta(self, {
    __robloxType="Instance",
    __index = function(_, k)
      if methods[k]~=nil then return methods[k] end
      if getters and getters[k] then return getters[k]() end
      if k=="ClassName" then return self.ClassName end
      if k=="Name" then return self._props.Name~=nil and self._props.Name or self.ClassName end
      if k=="Parent" then return self._props.Parent end
      if self._props[k]~=nil then return self._props[k] end
      -- API-backed defaults for an UNSET known property (truthiness/arithmetic)
      local kind, tc = api_member(self.ClassName, k)
      if kind=="property" then
        if tc=="b" then return false
        elseif tc=="n" then return 0
        elseif tc=="s" then return "" end
      end
      -- events, methods, unknown, DataType/Enum/Class props -> universal proxy,
      -- pathed by this instance's var name so `players1.LocalPlayer.WaitForChild(...)` reads naturally.
      return CTX.proxy(CTX.name(self, self.ClassName).."."..tostring(k))
    end,
    __newindex = function(_, k, v)
      if k=="Parent" then
        local old=self._props.Parent
        if old and type(old)=="table" and rawget(old,"_children") then for i,ch in ipairs(old._children) do if ch==self then table.remove(old._children,i) break end end end
        self._props.Parent=v
        -- only track real instances as parents; proxies have no real _children
        if v and type(v)=="table" and rawget(v,"_children") then v._children[#v._children+1]=self end
      else
        self._props[k]=v
      end
      CTX.log(CTX.name(self, self.ClassName).."."..tostring(k).." = "..CTX.render(v))
    end,
    __tostring = function() return self._props.Name or self.ClassName end,
  })
end

----------------------------------------------------------------------
-- make_env
----------------------------------------------------------------------
local function make_env(log)
  log = log or {}
  CTX.guard_done = false
  CTX.guard_end = nil
  CTX.guard_lines = {}
  CTX.http_pending = {}
  CTX.http_seen = {}
  CTX.key_host = nil
  -- logging is gated on guard_done: the anti-tamper guard's own engine probing
  -- is suppressed, so the trace shows ONLY the real payload's logic.
  -- with the bridge, every line is also flushed to disk immediately (trace
  -- channel), and the guard's own probing goes to a separate "guard" channel
  -- when requested instead of being thrown away.
  -- guard-phase lines are always streamed to the guard channel and buffered, so
  -- if a future build changes its end-of-guard signal again the report can
  -- still show what ran instead of "nothing reached the trace".
  local GUARD_KEEP = 4000
  local function add(s)
    if CTX.guard_done then log[#log+1]=s; emit(s, "trace")
    else
      emit(s, "guard")
      local g = CTX.guard_lines
      if #g < GUARD_KEEP then g[#g+1] = s end
    end
  end
  -- stop the emulation. With the patched runtime this arms the C watchdog, which
  -- re-raises at every call/loop edge so a payload pcall() can't swallow it.
  local function stop(msg)
    if RB and type(RB.abort)=="function" then RB.abort(msg) end
    error(msg, 0)
  end

  -- loop budget: stop runaway main loops (while true do wait() end) after a cap
  local steps = 0
  local STEP_CAP = tonumber(OPTS.steps) or 4000
  local last_wait
  -- wall-clock budget for the whole emulation. A 2.7/2.8 stream build decrypts and
  -- runs its stage-2 VM as a tight compute loop that can blow past the parent
  -- deadline WITHOUT ever calling wait(), so the step counter never trips and the
  -- parent has to kill the process — which loses the trace ("nothing reached the
  -- trace"). tick() checks os.clock() cheaply on the hot proxy path (once every
  -- few thousand ops) and stops GRACEFULLY just before the parent deadline, so
  -- flat_report still returns everything captured up to that point. Disabled when
  -- OPTS.emu_secs is unset, so non-bridged/legacy callers are unaffected.
  local EMU_SECS = tonumber(OPTS.emu_secs)
  local EMU_DEADLINE = EMU_SECS and (os.clock() + EMU_SECS) or nil
  local tickn = 0
  -- the C watchdog enforces the same deadline even inside pure-compute loops
  -- that never touch a mocked API (the case the Lua check below can't see)
  if EMU_SECS and RB and type(RB.deadline)=="function" then RB.deadline(EMU_SECS) end
  local function tick()
    if not EMU_DEADLINE then return end
    tickn = tickn + 1
    if tickn >= 4096 then
      tickn = 0
      if os.clock() >= EMU_DEADLINE then
        stop("relua: time budget exceeded (emulation ran ~"..tostring(EMU_SECS).."s) — behaviour captured up to here")
      end
    end
  end
  -- A main loop (while true do task.wait() end) calls wait() back-to-back. LuaQ
  -- 2.8 also calls task.wait() from its cooperative-yield helper, once every
  -- 16ms of decrypt work; counting those at full weight burned the whole budget
  -- during key/chunk processing. Waits spaced >10ms apart count a quarter.
  local function budget()
    local now = os.clock()
    steps = steps + ((last_wait == nil or now - last_wait < 0.01) and 1 or 0.25)
    last_wait = now
    if steps > STEP_CAP then stop("relua: step budget exceeded (payload main loop) — behaviour captured up to here") end
    tick()
  end

  -- variable naming + value rendering, so the trace reads like reconstructed logic
  local proxyPath = real_setmeta({}, { __mode="k" })
  local varmap    = real_setmeta({}, { __mode="k" })
  local varcount  = {}
  local function nameFor(obj, hint)
    if varmap[obj] then return varmap[obj] end
    hint = tostring(hint or "v"):gsub("[^%w]",""):lower()
    if hint=="" then hint="v" end
    if #hint>12 then hint=hint:sub(1,12) end
    varcount[hint] = (varcount[hint] or 0) + 1
    local n = hint..varcount[hint]
    varmap[obj] = n
    return n
  end
  -- datatypes whose VALUES print as the bare type name (matching envy-logger)
  local BARE = { Vector3=1,Vector2=1,Color3=1,UDim2=1,UDim=1,CFrame=1,Path2DControlPoint=1,
                 BrickColor=1,Ray=1,Rect=1,Region3=1,NumberRange=1 }
  local function render(v)
    local t = type(v)
    if t=="string" then local s=v; if #s>400 then s=s:sub(1,400).."..." end return string.format("%q", s) end
    if t=="number" or t=="boolean" then return tostring(v) end
    if t=="nil" then return "nil" end
    if t=="function" then return tostring(v) end        -- "function: 0x...."
    if t=="table" then
      if varmap[v] then return varmap[v] end
      if proxyPath[v] then return proxyPath[v] end
      local mt = real_getmeta(v)
      local rt = (type(mt)=="table") and mt.__robloxType
      if rt=="EnumItem" then return tostring(v.EnumType or "Enum").."."..tostring(v.Name) end
      if rt=="Enum" then return tostring(v) end
      if rt=="Instance" then return varmap[v] or v.ClassName or "Instance" end
      if rt then return rt end                           -- bare datatype name
      return "{...}"
    end
    return tostring(v)
  end

  -- universal proxy: callable, indexable, connectable, iterable-as-empty.
  -- Logs the payload's calls / property sets / event connections.
  local HTTP_HINT = { HttpGet=1,HttpGetAsync=1,HttpPost=1,HttpPostAsync=1,GetAsync=1,PostAsync=1,RequestAsync=1,request=1,Teleport=1 }
  local proxyCache = {}
  local function universalProxy(path)
    if proxyCache[path] then return proxyCache[path] end
    local tail = tostring(path):match("[^%.:]+$") or path
    local p = {}
    proxyCache[path] = p
    proxyPath[p] = path
    return real_setmeta(p, {
      __robloxType = "Instance",
      __index = function(_, k)
        tick()
        local ks = tostring(k)
        if ks=="Wait" or ks=="wait" then return function() budget(); return 0 end end
        if ks=="Disconnect" or ks=="disconnect" then return function() end end
        return universalProxy(path.."."..ks)
      end,
      __newindex = function(_, k, v) add(path.."."..tostring(k).." = "..render(v)) end,
      __call = function(_, ...)
        tick()
        local n = select("#", ...)
        local parts = {}
        for i=1, math.min(n, 8) do parts[i] = render((select(i, ...))) end
        if n > 8 then parts[#parts+1] = "..." end
        add(path.."("..table.concat(parts, ", ")..")"..(HTTP_HINT[tail] and "   -- network" or ""))
        return universalProxy(path.."_ret")
      end,
      __tostring = function() return tail end,
      __concat = function(a,b) return tostring(a)..tostring(b) end,
      __len = function() return 0 end,
      __eq = function() return false end,
      __add = function() return universalProxy(path) end,
      __sub = function() return universalProxy(path) end,
      __mul = function() return universalProxy(path) end,
      __div = function() return universalProxy(path) end,
    })
  end
  CTX.proxy = universalProxy
  CTX.budget = budget
  CTX.tick = tick
  CTX.add = add
  CTX.log = add
  CTX.name = nameFor
  CTX.render = render

  local env = {}
  for k,v in pairs(_G) do if k~="__relua" then env[k]=v end end

  -- datatypes. Known value types stay REAL (the guard does math on them) but
  -- their constructors log `Type.new(...)` and their values print bare ("UDim2").
  local function wrapCtor(realTbl, tn)
    local t = {}
    for k,fn in pairs(realTbl) do
      if type(fn)=="function" then t[k]=function(...) add(tn.."."..k.."(...)"); return fn(...) end
      else t[k]=fn end
    end
    return t
  end
  env.Vector3=wrapCtor(Vector3,"Vector3"); env.Vector2=wrapCtor(Vector2,"Vector2")
  env.CFrame=wrapCtor(CFrame,"CFrame"); env.Color3=wrapCtor(Color3,"Color3")
  env.UDim=wrapCtor(UDim,"UDim"); env.UDim2=wrapCtor(UDim2,"UDim2")
  env.Path2DControlPoint=wrapCtor(Path2DControlPoint,"Path2DControlPoint")
  env.Random=Random; env.Enum=Enum
  env.FloatCurveKey=FloatCurveKey; env.InstanceHandle=InstanceHandle
  env.Instance={ new=function(c,parent)
    local i=makeInstance(c)
    add("local "..nameFor(i, tostring(c)).." = Instance.new(\""..tostring(c).."\")")
    if parent then i.Parent=parent end
    return i
  end }
  -- the rest aren't needed by the guard: proxy them so  ColorSequence.new(Color3, Color3)
  -- logs with rendered args and returns a ColorSequence.new_ret handle.
  env.BrickColor=universalProxy("BrickColor"); env.Ray=universalProxy("Ray")
  env.Region3=universalProxy("Region3"); env.Rect=universalProxy("Rect")
  env.NumberRange=universalProxy("NumberRange"); env.NumberSequence=universalProxy("NumberSequence")
  env.ColorSequence=universalProxy("ColorSequence"); env.TweenInfo=universalProxy("TweenInfo")
  env.PhysicalProperties=universalProxy("PhysicalProperties"); env.Font=universalProxy("Font")
  env.DateTime=universalProxy("DateTime")

  -- typeof
  env.typeof = function(x)
    local m=real_getmeta(x)
    if type(m)=="table" and m.__robloxType then return m.__robloxType end
    local ok,t=pcall(real_typeof,x); return ok and t or type(x)
  end

  -- EncodingService native hash
  local EncodingService = makeInstance("EncodingService")
  getmetatable(EncodingService) -- keep
  local encProxy = real_setmeta({}, {
    __robloxType="Instance",
    __index=function(_,k)
      if k=="ComputeStringHash" then return function(_, input, algo) return _HASH.sha_hex(tostring(input)) end
      elseif k=="ClassName" then return "EncodingService"
      elseif k=="IsA" then return function(_,c) return c=="EncodingService" or c=="Instance" end end
      return function() end
    end,
  })

  -- services + DataModel
  local services = {}
  local workspace = makeInstance("Workspace")
  local gameObj
  local function getService(_, svc)
    svc = tostring(svc)
    if svc=="Workspace" then return workspace end
    if svc=="EncodingService" then return encProxy end
    if not services[svc] then
      services[svc]=makeInstance(svc)
      add("local "..nameFor(services[svc], svc).." = game:GetService(\""..svc.."\")")
    end
    return services[svc]
  end
  gameObj = real_setmeta({ ClassName="DataModel" }, {
    __robloxType="Instance",
    __index=function(_,k)
      if k=="GetService" or k=="FindService" or k=="service" or k=="getService" then return getService end
      if k=="ClassName" then return "DataModel" end
      if k=="Name" then return "Game" end
      if k=="Parent" then return nil end
      if k=="IsA" then return function(_,c) return c=="DataModel" or c=="Instance" end end
      if k=="HttpGet" or k=="HttpGetAsync" then return function(_, url) add('game:HttpGet("'..tostring(url)..'")'); return "--[blocked]" end end
      if k=="HttpPost" or k=="HttpPostAsync" then return function(_, url) add('game:HttpPost("'..tostring(url)..'")'); return "" end end
      if k=="PlaceId" then return 0 end
      if k=="GameId" then return 0 end
      if k=="JobId" then return "" end
      if k=="CreatorId" then return 0 end
      if k=="PrivateServerId" then return "" end
      if k=="Players" then return getService(nil,"Players") end
      if k=="IsLoaded" then return function() return true end end
      -- unknown: universal proxy (callable for game:Method(), indexable for game.X)
      return CTX.proxy("game."..tostring(k))
    end,
    __tostring=function() return "Game" end,
  })
  workspace._props.Parent = gameObj
  services["Workspace"]=workspace
  env.game=gameObj; env.Game=gameObj; env.workspace=workspace; env.Workspace=workspace
  varmap[gameObj]="game"; varmap[workspace]="workspace"

  -- crypt
  env.crypt = real_setmeta({
    hmac=function(key,msg) return _HASH.hmac(tostring(key),tostring(msg)) end,
    hash=function(msg) return _HASH.sha_hex(tostring(msg)) end,
    generichash=function(msg) return _HASH.sha_hex(tostring(msg)) end,
  }, { __index=function() return function() return "" end end })
  env.crypto=env.crypt

  -- sink hooks (do NOT touch anything the guard inspects)
  env.print = function(...) local a={...} local p={} for i=1,select("#",...) do p[i]=tostring(a[i]) end add("print: "..table.concat(p,"\t")) end
  env.warn = env.print

  local real_loadstring = loadstring
  env.loadstring = function(src, chunk)
    if type(src)=="string" and #src>0 then add("loadstring("..#src.." chars)") end
    local fn,err = real_loadstring(src, chunk)
    if not fn then
      -- payload tried to run fetched/decoded code we couldn't fetch; hand back a
      -- callable proxy so library-loader scripts (loadstring(game:HttpGet(..))())
      -- keep running instead of crashing on a nil chunk.
      return function() return universalProxy("httpchunk") end, nil
    end
    pcall(setfenv, fn, env)
    -- if the chunk runs but returns nil (e.g. a blocked HTTP stub), substitute a
    -- proxy so `local Lib = loadstring(...)()  Lib:MakeWindow()` keeps going.
    return function(...)
      local packed = { pcall(fn, ...) }
      if packed[1] and packed[2] ~= nil then return table.unpack(packed, 2) end
      return universalProxy("httpchunk")
    end, nil
  end
  env.load = env.loadstring

  env.setclipboard=function(s) add("setclipboard("..tostring(s):sub(1,200)..")") end
  env.toclipboard=env.setclipboard
  env.writefile=function(p,c) add("writefile("..tostring(p)..", "..#tostring(c).." bytes)") end
  env.appendfile=function(p) add("appendfile("..tostring(p)..")") end
  env.makefolder=function(p) add("makefolder("..tostring(p)..")") end
  env.delfile=function(p) add("delfile("..tostring(p)..")") end
  env.readfile=function(p) add("readfile("..tostring(p)..")"); return "" end
  env.isfile=function() return false end; env.isfolder=function() return false end; env.listfiles=function() return {} end
  local function req(o)
    if type(o)~="table" then return {Success=false,StatusCode=0,StatusMessage="",Body="",Headers={}} end
    local method = tostring(o.Method or o.method or "GET"):upper()
    local url = tostring(o.Url or o.url or "")
    local body = o.Body or o.body
    body = body ~= nil and tostring(body) or ""
    -- key-server (loader transport) traffic is kept OUT of the payload trace:
    -- it goes to the "net" channel so it can't interleave with / bury the log.
    local h = host_of(url)
    if url:find("/session/challenge", 1, true) and not CTX.key_host then
      CTX.key_host = h
      end_guard("key-server handshake started (" .. h .. ")")
    end
    local transport = CTX.key_host ~= nil and h == CTX.key_host
    if transport and BRIDGE then emit("request "..method.." "..url.."  ("..#body.." bytes)", "net")
    else add("request "..method.." "..url) end
    local hdr = {}
    if type(o.Headers or o.headers)=="table" then for k,v in pairs(o.Headers or o.headers) do hdr[tostring(k)] = tostring(v) end end

    -- live + bridge: ask the parent synchronously, inside THIS run. No re-runs,
    -- so client nonces / math.random / session state stay consistent.
    if BRIDGE and OPTS.live then
      local code, rbody, rhdr = BRIDGE.host("http", method, url, body, JSON.encode(hdr))
      code = tonumber(code) or 0
      if code > 0 then
        local okh, hd = pcall(JSON.decode, rhdr or "{}")
        if transport then emit("  -> HTTP "..code.." ("..#(rbody or "").." bytes)", "net") end
        return {Success=code>=200 and code<300, StatusCode=code, StatusMessage=(code>=200 and code<300) and "OK" or "HTTP "..code,
                Body=rbody or "", Headers=(okh and type(hd)=="table") and hd or {}}
      end
      if transport then emit("  -> no response (blocked or failed)", "net") end
      return {Success=false,StatusCode=0,StatusMessage="HttpError: ConnectFail",Body="",Headers={}}
    end

    local key = method.." "..url.."\n"..body
    local r = CTX.http_responses[key]
    if r then
      local code = tonumber(r.code) or 200
      return {Success=code>=200 and code<300, StatusCode=code, StatusMessage=tostring(r.status or "OK"), Body=tostring(r.body or ""), Headers=r.headers or {}}
    end
    if not CTX.http_seen[key] then
      CTX.http_seen[key] = true
      CTX.http_pending[#CTX.http_pending+1] = { method=method, url=url, body=body, headers=hdr }
    end
    return {Success=false,StatusCode=0,StatusMessage="HttpError: ConnectFail",Body="",Headers={}}
  end
  env.request=req; env.http_request=req; env.http={request=req}
  env.syn=real_setmeta({request=req},{__index=function() return function() end end})

  -- executor identity + common no-ops (not inspected by the guard)
  env.identifyexecutor=function() return "relua","1.0" end
  env.getexecutorname=env.identifyexecutor
  env.cloneref=function(x) return x end
  env.getgenv=function() return env end
  env.getrenv=function() return env end
  env.getsenv=function() return env end
  env.hookfunction=function(a) add("hookfunction(...)"); return a end
  env.hookmetamethod=function() add("hookmetamethod(...)"); return function() end end
  env.getnamecallmethod=function() return "" end
  env.setnamecallmethod=function() end
  env.newcclosure=function(f) return f end
  env.checkcaller=function() return false end
  env.islclosure=function() return true end
  env.iscclosure=function() return false end
  env.getrawmetatable=function(o) return real_getmeta(o) end
  env.setrawmetatable=function(o,m) return pcall(real_setmeta,o,m) end
  env.setreadonly=function() end; env.makewritable=function() end; env.isreadonly=function() return false end
  env.getnamecallmethod=env.getnamecallmethod
  env.fireclickdetector=function() add("fireclickdetector(...)") end
  env.firetouchinterest=function() add("firetouchinterest(...)") end
  env.fireproximityprompt=function() add("fireproximityprompt(...)") end
  env.require=function(x) add("require("..tostring(x)..")"); return makeInstance("ModuleScript") end
  env.Drawing={ new=function(t) add("Drawing.new("..tostring(t)..")"); return makeInstance("Drawing") end, Fonts={} }
  env.gethui=function() return makeInstance("ScreenGui") end
  env.getcustomasset=function(p) return "rbxasset://"..tostring(p) end
  env.getsynasset=env.getcustomasset

  env.shared=env; env._G=env; env._ENV=env

  -- task scheduler (run callbacks so behaviour unfolds)
  local function runf(f,...) if type(f)=="function" then local a={...} pcall(function() f(table.unpack(a)) end) end end
  -- virtual clock: waits return instantly but advance it by the requested time,
  -- and every read nudges it, so `repeat ... until tick()-t > 5` and busy-waits
  -- on tick()/os.time() terminate. (It used to be pinned, which hung those
  -- loops forever.) Deterministic, so HTTP replay re-runs still line up.
  local vclock = 0
  local function vwait(n) budget(); local d = tonumber(n) or 0; if d < 1/60 then d = 1/60 end; vclock = vclock + d; return d end
  env.task={
    wait=function(n) return vwait(n) end,
    spawn=function(f,...) runf(f,...); return makeInstance("Thread") end,
    defer=function(f,...) runf(f,...); return makeInstance("Thread") end,
    delay=function(n,f,...) runf(f,...); return makeInstance("Thread") end,
    cancel=function() end, synchronize=function() end, desynchronize=function() end,
  }
  env.wait=function(n) local d = vwait(n); return d, vclock end
  env.spawn=function(f,...) runf(f,...) end
  env.delay=function(n,f,...) runf(f,...) end
  -- a pinned clock keeps re-runs deterministic (needed for HTTP replay)
  local clock0 = CTX.clock or os.time()
  env.tick=function() vclock = vclock + 1e-4; return clock0 + vclock end
  env.os = setmetatable({ time=function(t) if t then return os.time(t) end vclock = vclock + 1e-4; return math.floor(clock0 + vclock) end }, { __index=os })
  env.time=function() return os.clock() end
  env.elapsedTime=function() return os.clock() end

  -- Any global the payload reads that we didn't mock -> universal proxy, so
  -- decrypted payloads that expect a UI library / custom global keep running.
  -- (The guard never reads undefined globals, so this does not affect it.)
  -- Only identifier-shaped string keys get a proxy: LuaQ 2.7 probes the env with
  -- table keys and junk strings ("Test_table: 0x..") that must read back nil.
  -- LUAQ_* globals (LUAQ_SEAL_RESOLVE in 2.8.1) are hooks a sealed game would
  -- install; outside one they are nil, and a truthy proxy would send the loader
  -- down the seal path.
  real_setmeta(env, { __index = function(_, k)
    if type(k)~="string" or not k:match("^[%a_][%w_]*$") then return nil end
    if k:match("^LUAQ") or k:match("^Luaq") then return nil end
    return universalProxy(k)
  end })

  return env, log
end

local function set_http(responses, clock)
  CTX.http_responses = type(responses)=="table" and responses or {}
  CTX.clock = tonumber(clock)
end
local function http_pending() return CTX.http_pending end
local function set_bridge(b, opts)
  BRIDGE = (type(b)=="table" and type(b.emit)=="function") and b or nil
  OPTS = type(opts)=="table" and opts or {}
end

local function set_api(enums, classes)
  if type(enums)=="table" then API.enums = enums end
  if type(classes)=="table" then API.classes = classes end
end

local function guard_state() return CTX.guard_done, CTX.guard_end, CTX.guard_lines end
return { make_env = make_env, guard_state = guard_state, native_handler = RB and RB.handler or nil, set_api = set_api, set_http = set_http, http_pending = http_pending, set_bridge = set_bridge, emit = function(l, c) emit(l, c) end, has_bridge = function() return BRIDGE ~= nil end, json = JSON, hash = _HASH, Vector3 = Vector3, CFrame = CFrame, UDim2 = UDim2 }
