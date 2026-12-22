-- relua env logger  (enhanced build)
-- https://discord.gg/yt7dRnGYMQ
--
-- Dynamic-analysis sandbox for obfuscated Luau scripts. It runs a script inside
-- a faked Roblox/executor environment and records the behaviour (services,
-- instances, HTTP, clipboard, files, nested loadstrings) WITHOUT performing any
-- real side effects. Purpose: see what an obfuscated script actually does
-- (e.g. spot a webhook/backdoor) before you trust it.
--
-- Enhancements over the original:
--   * native SHA-256 / HMAC-SHA256 so LuaQ-style loaders clear their hash gate
--   * hex ComputeStringHash + crypt.* so the bootstrap engages instead of dying
--   * HTTP / webhook sink capture with exfil flagging
--   * recursive env-logging of nested loadstring payloads (layered obfuscators)
--   * guard-aware reporting: says where a protector halts instead of a bare error
--
-- Entry point (unchanged, so the JS pipeline keeps working):  dump_string(src)

----------------------------------------------------------------------
-- SHA-256 / HMAC-SHA256  (pure Luau, standard public algorithm)
----------------------------------------------------------------------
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
        local s0=bxor(rrot(v15,7),rrot(v15,18),rsh(v15,3))
        local s1=bxor(rrot(v2,17),rrot(v2,19),rsh(v2,10))
        w[i]=band(w[i-16]+s0+w[i-7]+s1,0xffffffff) end
      local a,b,c,d,e,f,g,h=h0,h1,h2,h3,h4,h5,h6,h7
      for i=0,63 do
        local S1=bxor(rrot(e,6),rrot(e,11),rrot(e,25))
        local ch=bxor(band(e,f),band(bnot(e),g))
        local t1=band(h+S1+ch+K[i+1]+w[i],0xffffffff)
        local S0=bxor(rrot(a,2),rrot(a,13),rrot(a,22))
        local maj=bxor(band(a,b),band(a,c),band(b,c))
        local t2=band(S0+maj,0xffffffff)
        h=g;g=f;f=e;e=band(d+t1,0xffffffff);d=c;c=b;b=a;a=band(t1+t2,0xffffffff)
      end
      h0=band(h0+a,0xffffffff);h1=band(h1+b,0xffffffff);h2=band(h2+c,0xffffffff);h3=band(h3+d,0xffffffff)
      h4=band(h4+e,0xffffffff);h5=band(h5+f,0xffffffff);h6=band(h6+g,0xffffffff);h7=band(h7+h,0xffffffff)
    end
    return be32(h0)..be32(h1)..be32(h2)..be32(h3)..be32(h4)..be32(h5)..be32(h6)..be32(h7)
  end
  -- patched runtime: native digest (same result, ~100x faster)
  if type(__relua)=="table" and type(__relua.sha256)=="function" then
    local native = __relua.sha256
    sha = function(msg) return native(tostring(msg)) end
  end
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
-- helpers
----------------------------------------------------------------------
local function safe_tostring(v) local ok,s=pcall(tostring,v); return ok and s or "<unprintable>" end
local function q(s) s=tostring(s); if #s>240 then s=s:sub(1,240).."..." end; return string.format("%q",s) end

-- URLs that strongly suggest data exfiltration / C2
local EXFIL = {
  "discord%.com/api/webhooks", "discordapp%.com/api/webhooks", "canary%.discord",
  "ptb%.discord", "telegram%.org/bot", "api%.telegram", "pastebin%.com/api",
  "hastebin", "requestbin", "webhook%.site", "ngrok", "trycloudflare",
  "glot%.io", "paste%.ee", "0x0%.st", "transfer%.sh", "pipedream",
}
local function is_exfil(u) u=tostring(u):lower(); for _,p in ipairs(EXFIL) do if u:find(p) then return true end end return false end

----------------------------------------------------------------------
-- main
----------------------------------------------------------------------
local DEPTH_MAX = 3

-- streamed trace: if the runtime has the relua bridge, every trace line is
-- written + flushed to disk the moment it happens, so a crash / timeout / kill
-- never loses what was already observed. Captured once, hidden from sandboxes.
local RELUA_BRIDGE = rawget(_G, "__relua") or (getfenv and getfenv().__relua)
local function stream(line, chan)
  if RELUA_BRIDGE then pcall(RELUA_BRIDGE.emit, line, chan or "trace") end
end

local function build_and_run(script, depth)
  depth = depth or 0
  local trace, prints, https, files, clips = {}, {}, {}, {}, {}
  local captured = {}          -- nested loadstring sources
  local strbuilds = {}         -- string.char decode captures
  local varId = 0
  local function nextVar(p)
    varId=varId+1
    p=tostring(p or "v"):gsub("[^%w]",""):lower()
    if p=="" then p="v" end; if #p>12 then p=p:sub(1,12) end
    return p..varId
  end
  local function log(cat,code)
    trace[#trace+1]={cat=cat,code=code}
    stream((depth>0 and ("["..depth.."] ") or "")..tostring(code))
  end

  -- behaviour proxy (records sets/calls on unknown objects)
  local proxyCache={}
  local function createProxy(path, tname)
    if proxyCache[path] then return proxyCache[path] end
    local proxy={}
    proxyCache[path]=proxy
    return setmetatable(proxy,{
      __luaqtype = tname,
      __index=function(_,k) return createProxy(path.."."..tostring(k)) end,
      __newindex=function(_,k,v)
        local vs
        if type(v)=="string" then vs=q(v)
        elseif type(v)=="number" or type(v)=="boolean" then vs=tostring(v)
        else vs=safe_tostring(v) end
        log("SET", path.."."..tostring(k).." = "..vs)
      end,
      __call=function(_,...)
        local a={...}; local parts={}
        for i=1,math.min(#a,8) do local x=a[i]
          if type(x)=="string" then parts[i]=q(x)
          elseif type(x)=="number" or type(x)=="boolean" then parts[i]=tostring(x)
          else parts[i]=safe_tostring(x) end end
        if #a>8 then parts[#parts+1]="..." end
        log("CALL", path.."("..table.concat(parts,", ")..")")
        return createProxy(path.."_ret")
      end,
      __tostring=function() return path end,
      __concat=function(a,b) return tostring(a)..tostring(b) end,
      __len=function() return 0 end,
      __eq=function() return false end,
      __add=function() return createProxy(path.."+") end,
      __sub=function() return createProxy(path.."-") end,
      __mul=function() return createProxy(path.."*") end,
      __div=function() return createProxy(path.."/") end,
    })
  end

  local env={}
  for k,v in pairs(_G) do if k~="__relua" then env[k]=v end end
  local orig_loadstring=loadstring

  -- loadstring / load : capture nested payloads, still run them
  env.loadstring=function(src,chunk)
    if type(src)=="string" then
      captured[#captured+1]={name=chunk or "?", src=src}
      log("LOAD","-- loadstring captured: "..(chunk or "?").." ("..#src.." chars)")
    end
    local fn,err=orig_loadstring(src,chunk)
    if fn then pcall(setfenv,fn,env) end
    return fn,err
  end
  env.load=env.loadstring

  env.print=function(...) local a={...}; local p={} for i=1,#a do p[i]=safe_tostring(a[i]) end prints[#prints+1]=table.concat(p,"\t"); stream("print: "..prints[#prints]) end
  env.warn=env.print

  -- native hash (THE thing LuaQ-style loaders require)
  local EncodingService=setmetatable({},{
    __luaqtype="Instance",
    __index=function(_,k)
      if k=="ComputeStringHash" then
        return function(_,input,algo) log("HASH","EncodingService:ComputeStringHash(sha256)"); return _HASH.sha_hex(tostring(input)) end
      elseif k=="ClassName" then return "EncodingService"
      elseif k=="IsA" then return function() return true end end
      return function() end
    end})

  -- game with service logging + HTTP sinks + native hash
  local game_mt
  game_mt={
    __luaqtype="Instance",
    __index=function(_,k)
      if k=="GetService" or k=="getService" or k=="FindService" or k=="service" then
        return function(_,svc)
          local s=tostring(svc)
          if s=="EncodingService" then log("SERVICE","game:GetService(\"EncodingService\")  -- native hash"); return EncodingService end
          local clean=s:gsub("[^%w]","")
          local vn=nextVar(clean:sub(1,1):lower()..clean:sub(2))
          log("SERVICE","local "..vn.." = game:GetService("..q(s)..")")
          return createProxy(vn,"Instance")
        end
      elseif k=="HttpGet" or k=="HttpGetAsync" then
        return function(_,url) url=tostring(url); https[#https+1]="GET "..url; log("HTTP","game:HttpGet("..q(url)..")"..(is_exfil(url) and "   -- [!] possible exfiltration" or "")); return "--[HttpGet stub]" end
      elseif k=="HttpPost" or k=="HttpPostAsync" then
        return function(_,url,body) url=tostring(url); https[#https+1]="POST "..url; log("HTTP","game:HttpPost("..q(url)..")"..(is_exfil(url) and "   -- [!] possible exfiltration" or "")); return "" end
      elseif k=="ClassName" then return "DataModel"
      elseif k=="IsA" then return function(_,c) return tostring(c)=="DataModel" end
      elseif k=="PlaceId" then return 0
      elseif k=="GameId" then return 0
      elseif k=="JobId" then return ""
      elseif k=="Parent" then return nil
      else return createProxy("game."..tostring(k),"Instance") end
    end,
    __tostring=function() return "game" end,
  }
  env.game=setmetatable({},game_mt); env.Game=env.game

  -- typeof: report Instance for game and tagged proxies
  local real_typeof = typeof
  env.typeof=function(x)
    if x==env.game then return "Instance" end
    local mt=getmetatable(x)
    if type(mt)=="table" and mt.__luaqtype then return mt.__luaqtype end
    local ok,t=pcall(real_typeof,x)
    return ok and t or type(x)
  end

  -- Instance.new with attribute + clone awareness (best effort)
  local function makeInstance(cn)
    local attrs={}
    local inst
    inst=setmetatable({ClassName=tostring(cn)},{
      __luaqtype="Instance",
      __index=function(_,k)
        if k=="Clone" then return function(s) local c=makeInstance(cn); return c end end
        if k=="FindFirstChild" then return function() return nil end end
        if k=="GetAttribute" then return function(_,a) return attrs[tostring(a)] end end
        if k=="SetAttribute" then return function(_,a,v) if type(v)=="function" then error("bad attr") end attrs[tostring(a)]=v end end
        if k=="Destroy" then return function() end end
        if k=="IsA" then return function() return true end end
        if k=="GetChildren" or k=="GetDescendants" then return function() return {} end end
        return createProxy(tostring(cn).."."..tostring(k),"Instance")
      end,
      __newindex=function(t,k,v) rawset(t,k,v) end,
      __tostring=function() return tostring(cn) end,
    })
    return inst
  end
  env.Instance={new=function(cn,parent) local c=tostring(cn):gsub("[^%w]",""):lower(); local vn=nextVar(c~="" and c or "obj"); log("INSTANCE","local "..vn.." = Instance.new("..q(tostring(cn))..")"); return makeInstance(cn) end}

  -- Roblox datatype stubs (enough to be *referenced*; not engine-faithful)
  local function dt(name,extra)
    local t={}
    t.new=function(...) log("TYPE",name..".new(...)"); return createProxy(name,name) end
    if extra then for k,v in pairs(extra) do t[k]=v end end
    return setmetatable(t,{__index=function() return function() return createProxy(name,name) end end})
  end
  env.Vector3=dt("Vector3"); env.Vector2=dt("Vector2")
  env.CFrame=dt("CFrame",{fromAxisAngle=function() return createProxy("CFrame","CFrame") end})
  env.Color3=dt("Color3",{fromRGB=function() return createProxy("Color3","Color3") end})
  env.UDim2=dt("UDim2",{fromOffset=function() return createProxy("UDim2","UDim2") end, fromScale=function() return createProxy("UDim2","UDim2") end})
  env.UDim=dt("UDim"); env.BrickColor=dt("BrickColor"); env.Ray=dt("Ray"); env.Region3=dt("Region3")
  env.Rect=dt("Rect"); env.NumberRange=dt("NumberRange"); env.NumberSequence=dt("NumberSequence")
  env.ColorSequence=dt("ColorSequence"); env.TweenInfo=dt("TweenInfo"); env.DateTime=dt("DateTime")
  env.Path2DControlPoint=dt("Path2DControlPoint")
  env.Random=dt("Random",{new=function() log("TYPE","Random.new(...)"); local r=createProxy("Random","Random"); return r end})

  -- Enum proxy with FromName/FromValue/EnumType + HashAlgorithm.Sha256
  local enumCache={}
  local function makeEnum(name)
    if enumCache[name] then return enumCache[name] end
    local e
    local items={}
    e=setmetatable({},{
      __luaqtype="Enum",
      __index=function(_,k)
        if k=="FromName" then return function(_,n) return items[n] or e[n] end end
        if k=="FromValue" then return function(_,v) return e[tostring(v)] end end
        if k=="GetEnumItems" then return function() return {} end end
        local item=items[k]
        if not item then
          item=setmetatable({Name=tostring(k),Value=0},{__luaqtype="EnumItem",__index=function(_,kk) if kk=="EnumType" then return e end return nil end})
          items[k]=item
        end
        return item
      end,
      __tostring=function() return "Enum."..name end,
    })
    enumCache[name]=e
    return e
  end
  env.Enum=setmetatable({},{__luaqtype="Enum",__index=function(_,k) return makeEnum(tostring(k)) end})

  env.workspace=createProxy("workspace","Instance"); env.Workspace=env.workspace
  env.shared=env; env._G=env; env.getgenv=function() return env end; env.getrenv=function() return env end
  env.Players=createProxy("Players","Instance")

  -- scheduler: run callbacks so behaviour unfolds
  local function sched_run(f) if type(f)=="function" then pcall(f) end end
  env.task={
    wait=function(n) log("WAIT","task.wait("..tostring(n or "")..")") end,
    spawn=function(f,...) log("SPAWN","task.spawn(...)"); sched_run(f) end,
    defer=function(f,...) log("DEFER","task.defer(...)"); sched_run(f) end,
    delay=function(n,f,...) log("DELAY","task.delay(...)"); sched_run(f) end,
    cancel=function() end,
    synchronize=function() end, desynchronize=function() end,
  }
  env.wait=function(n) log("WAIT","wait("..tostring(n or "")..")") end
  env.spawn=function(f) log("SPAWN","spawn(...)"); sched_run(f) end
  env.delay=function(n,f) log("DELAY","delay(...)"); sched_run(f) end

  -- string.char capture (string decoders). Only log *printable* builds so we
  -- surface Centurion/XOR-style string decode, not a protector's binary VM buffers.
  local orig_char=string.char
  local function mostly_printable(s)
    if #s<3 then return false end
    local printable=0
    for i=1,#s do local b=string.byte(s,i); if b>=32 and b<127 or b==9 or b==10 then printable=printable+1 end end
    return (printable/#s)>=0.85
  end
  env.string=setmetatable({
    char=function(...) local s=orig_char(...)
      if #s>2 and #strbuilds<40 and mostly_printable(s) then
        strbuilds[#strbuilds+1]=s; log("STR","local s"..#strbuilds.." = "..q(s:sub(1,160)))
      end
      return s end,
  },{__index=string})

  env.table=setmetatable({
    insert=function(t,v,p) log("TABLE","table.insert(...)"); local ok,r=pcall(table.insert,t,v,p); return ok and r or nil end,
    remove=function(t,p) log("TABLE","table.remove(...)"); return table.remove(t,p) end,
    sort=function(t,c) log("TABLE","table.sort(...)"); return table.sort(t,c) end,
  },{__index=table})

  env.coroutine=setmetatable({
    yield=function() log("YIELD","coroutine.yield()") end,
    isyieldable=function() return false end,
  },{__index=coroutine})

  env.getfenv=function() log("ENV","getfenv(...)"); return env end
  env.setfenv=setfenv
  env.getrawmetatable=function(o) return getmetatable(o) end
  env.setrawmetatable=function(o,m) return pcall(setmetatable,o,m) end
  env.setreadonly=function() end; env.makewritable=function() end; env.isreadonly=function() return false end
  env.hookfunction=function(a,b) log("HOOK","hookfunction(...)"); return a end
  env.hookmetamethod=function() log("HOOK","hookmetamethod(...)"); return function() end end
  env.newcclosure=function(f) return f end
  env.checkcaller=function() return false end
  env.islclosure=function() return true end
  env.iscclosure=function() return false end
  env.clonefunction=function(f) return f end
  env.getnamecallmethod=function() return "" end
  env.cloneref=function(x) return x end
  env.compareinstances=function(a,b) return a==b end

  env.identifyexecutor=function() log("EXEC","identifyexecutor()"); return "relua","1.0" end
  env.getexecutorname=env.identifyexecutor

  env.setclipboard=function(s) clips[#clips+1]=tostring(s); log("CLIP","setclipboard("..q(tostring(s):sub(1,160))..")") end
  env.toclipboard=env.setclipboard; env.set_clipboard=env.setclipboard

  -- virtual filesystem
  local vfs={}
  env.readfile=function(p) files[#files+1]="read "..tostring(p); log("FILE","readfile("..q(tostring(p))..")"); return vfs[tostring(p)] or "" end
  env.writefile=function(p,c) vfs[tostring(p)]=tostring(c); files[#files+1]="write "..tostring(p).." ("..#tostring(c).." bytes)"; log("FILE","writefile("..q(tostring(p))..", ...)") end
  env.appendfile=function(p,c) vfs[tostring(p)]=(vfs[tostring(p)] or "")..tostring(c); files[#files+1]="append "..tostring(p); log("FILE","appendfile("..q(tostring(p))..", ...)") end
  env.makefolder=function(p) log("FILE","makefolder("..q(tostring(p))..")") end
  env.delfile=function(p) log("FILE","delfile("..q(tostring(p))..")") end
  env.delfolder=function(p) log("FILE","delfolder("..q(tostring(p))..")") end
  env.isfile=function(p) return vfs[tostring(p)]~=nil end
  env.isfolder=function() return false end
  env.listfiles=function() return {} end
  env.loadfile=function() return function() end end
  env.dofile=function() end

  -- HTTP request sinks (request / http_request / syn.request / HttpService)
  local function do_request(opts)
    if type(opts)=="table" then
      local url=tostring(opts.Url or opts.url or "")
      local method=tostring(opts.Method or opts.method or "GET")
      https[#https+1]=method.." "..url
      log("HTTP","request("..q(url)..")"..(is_exfil(url) and "   -- [!] possible exfiltration" or ""))
    end
    return {Success=false,StatusCode=0,Body="",Headers={}}
  end
  env.request=do_request; env.http_request=do_request
  env.http={request=do_request}
  env.syn=setmetatable({request=do_request},{__index=function() return function() end end})
  env.fluxus=createProxy("fluxus"); env.krnl=createProxy("krnl")

  -- crypt.* (real hash/hmac so protectors validate; base64 helpers)
  local b64chars="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  local function b64enc(data)
    return ((data:gsub('.',function(x) local r,b='',x:byte() for i=8,1,-1 do r=r..(b%2^i-b%2^(i-1)>0 and '1' or '0') end return r end)
      ..'0000'):gsub('%d%d%d?%d?%d?%d?',function(x) if #x<6 then return '' end local c=0 for i=1,6 do c=c+(x:sub(i,i)=='1' and 2^(6-i) or 0) end return b64chars:sub(c+1,c+1) end)..({'','==','='})[#data%3+1])
  end
  env.crypt=setmetatable({
    hmac=function(key,msg,algo) log("CRYPT","crypt.hmac(sha256)"); return _HASH.hmac(tostring(key),tostring(msg)) end,
    hash=function(msg,algo) log("CRYPT","crypt.hash(sha256)"); return _HASH.sha_hex(tostring(msg)) end,
    generichash=function(msg) return _HASH.sha_hex(tostring(msg)) end,
    base64encode=b64enc, base64_encode=b64enc,
  },{__index=function() return function() return "" end end})
  env.crypto=env.crypt
  env.base64=setmetatable({encode=b64enc},{__index=function() return function() return "" end end})

  env.require=function(x) log("REQUIRE","require("..safe_tostring(x)..")"); return createProxy("required") end
  env.Drawing={new=function(t) log("DRAW","Drawing.new("..q(tostring(t or ""))..")"); return createProxy("Drawing") end}
  env.firetouchinterest=function() log("GAMEHOOK","firetouchinterest(...)") end
  env.fireproximityprompt=function() log("GAMEHOOK","fireproximityprompt(...)") end
  env.fireclickdetector=function() log("GAMEHOOK","fireclickdetector(...)") end

  env.io=nil
  local real_os=os
  env.os={clock=real_os.clock,time=real_os.time,date=real_os.date,difftime=real_os.difftime}

  -- compile
  local fn,err=orig_loadstring(script)
  if not fn then return nil,"compile", tostring(err), nil end
  pcall(setfenv,fn,env)

  -- run (neutralise a blocking yield)
  local orig_yield=coroutine.yield
  pcall(function() coroutine.yield=function() end end)
  local ok,ret=pcall(fn)
  pcall(function() coroutine.yield=orig_yield end)

  -- recursively log nested payloads (layered obfuscators)
  local nested={}
  if depth<DEPTH_MAX then
    for _,c in ipairs(captured) do
      if type(c.src)=="string" and #c.src>40 then
        local sub = build_and_run(c.src, depth+1)
        if sub then nested[#nested+1]={name=c.name,src=c.src,report=sub} end
      end
    end
  end

  return {
    ok=ok, err=ret, trace=trace, prints=prints, https=https, files=files, clips=clips,
    captured=captured, nested=nested,
  }
end

----------------------------------------------------------------------
-- formatting
----------------------------------------------------------------------
local CODE_CATS={SERVICE=1,INSTANCE=1,TYPE=1,SET=1,HTTP=1,CALL=1,FILE=1,CLIP=1,HASH=1,CRYPT=1,
  DRAW=1,EXEC=1,STR=1,LOAD=1,HOOK=1,REQUIRE=1,GAMEHOOK=1,WAIT=1,SPAWN=1,DEFER=1,DELAY=1,ENV=1,TABLE=1,YIELD=1}

local function guard_note(errstr)
  errstr=tostring(errstr or "")
  if errstr:find("Luaq") or errstr:find("LUAQ") then
    return "-- halted inside a LuaQ protector guard: "..errstr.."\n"
      .."-- (crypto gate cleared; the guard then demanded real Roblox-engine behaviour,\n"
      .."--  so the protected stage-2 payload stays encrypted outside a real client.)"
  elseif errstr:find("attempt to call a luaq value") then
    return "-- halted inside a LuaQ anti-tamper detector (needs a real Roblox DataModel).\n"
      .."-- The bootstrap ran; the real payload is engine-gated. Use the in-engine logger for it."
  end
  return nil
end

local function render(res, depth)
  local pad = string.rep("  ", depth or 0)
  local out={}
  local function w(s) out[#out+1]=s end

  if depth==0 then
    w("-- relua env logger  (enhanced)")
    w("-- https://discord.gg/yt7dRnGYMQ")
    w("")
  end

  -- status
  if not res.ok then
    local gn=guard_note(res.err)
    if gn then w(gn) else w("-- runtime error: "..safe_tostring(res.err)) end
    w("")
  end

  -- code-ish trace, collapsing consecutive duplicates (LuaQ hashes a lot)
  local n=0
  local last, lastcount = nil, 0
  local function flush()
    if last~=nil then
      if lastcount>1 then w(last.."   -- x"..lastcount) else w(last) end
      last, lastcount = nil, 0
    end
  end
  for _,t in ipairs(res.trace) do
    if CODE_CATS[t.cat] then
      if t.code==last then lastcount=lastcount+1
      else flush(); last=t.code; lastcount=1 end
      n=n+1
    end
    if n>6000 then flush(); w("-- ... (trace truncated)"); last=nil; break end
  end
  flush()

  -- highlighted network summary
  if #res.https>0 then
    w(""); w("-- ==== network ("..#res.https.." calls) ====")
    local flagged=false
    for _,u in ipairs(res.https) do
      local mark = is_exfil(u) and "   <== [!] EXFIL/C2 SUSPECT" or ""
      if mark~="" then flagged=true end
      w("-- "..u..mark)
    end
    if flagged then w("-- [!] script contacts a webhook/paste endpoint — treat as a possible stealer.") end
  end
  if #res.clips>0 then
    w(""); w("-- ==== clipboard writes ("..#res.clips..") ====")
    for i=1,math.min(#res.clips,20) do w("-- "..tostring(res.clips[i]):sub(1,200)) end
  end
  if #res.files>0 then
    w(""); w("-- ==== filesystem ("..#res.files..") ====")
    for _,f in ipairs(res.files) do w("-- "..f) end
  end
  if #res.prints>0 then
    w(""); w("-- ==== print/warn output ("..#res.prints..") ====")
    for i=1,math.min(#res.prints,80) do w("-- "..res.prints[i]) end
  end

  -- nested payloads
  for i,ns in ipairs(res.nested or {}) do
    w(""); w("-- ===================================================")
    w("-- nested loadstring payload #"..i.." ("..#ns.src.." chars)")
    w("-- ===================================================")
    for _,line in ipairs(render(ns.report, (depth or 0)+1)) do w(line) end
  end

  -- if literally nothing happened, surface the raw captured sources
  if depth==0 and #res.trace==0 and #res.nested==0 and res.ok then
    w("-- (no instrumented behaviour observed)")
    for _,c in ipairs(res.captured) do w(""); w("-- captured source ("..#c.src.." chars):"); w(c.src) end
  end

  return out
end

----------------------------------------------------------------------
-- public entry point
----------------------------------------------------------------------
function dump_string(script)
  if type(script)~="string" then
    return "-- relua env logger.\n-- expected string"
  end
  local res,kind,msg = build_and_run(script, 0)
  if not res then
    if kind=="compile" then
      return "-- relua env logger.\n-- https://discord.gg/yt7dRnGYMQ\n\n-- compile error: "..tostring(msg)
    end
    return "-- relua env logger.\n-- error: "..tostring(msg)
  end
  return table.concat(render(res,0),"\n")
end

-- expose the hash for the LuaQ front-end / other tools (best effort; env may be readonly)
pcall(function() _G.relua_hash = _HASH end)
pcall(function() getfenv().relua_hash = _HASH end)
return dump_string
