import sys, subprocess, re, os, shutil
from astutil import *
from blocks import *
_BUNDLED_LUAU = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin", "luau")
LUAU = os.environ.get("VOLTDEOB_LUAU") or (_BUNDLED_LUAU if os.path.isfile(_BUNDLED_LUAU) else None) or shutil.which("luau") or _BUNDLED_LUAU

def call_name(e):
    return e["func"]["local"]["name"] if e["type"] == "AstExprCall" and e["func"]["type"] == "AstExprLocal" else None

def cut_prefix(data: bytes):
    """drop third-party code placed before the Voltfuscator header (e.g. PlaceId gates)"""
    m = re.search(rb"\(\[(=*)\[(This file was protected|File protected)", data)
    if m and m.start() > 0:
        return data[m.start():]
    return data


def lua_long(s: bytes):
    lvl = 0
    while (b"]" + b"=" * lvl + b"]") in s: lvl += 1
    return b"[" + b"=" * lvl + b"[\n" + s + b"]" + b"=" * lvl + b"]"

def run_oracle(path, ex, wi, blocks_info, NA, HA, main_idx, yt_name, params=(), timeout=600, ranges=None):
    data = open(path, "rb").read()
    src = Src(data)
    yW = ex["args"][0]["name"]
    wl = ex["body"]["body"][wi]
    feistel = src.text(wl["body"]["body"][0])        # the `do ... end` decode block
    first = ex["body"]["body"][0]
    ins_off = src.span(first)[0]
    hook = (b" if __VH then return __VH(" + yW.encode() + b"," + NA.encode() + b"," + HA.encode() +
            b",function(" + yW.encode() + b"," + yt_name.encode() + b")" + feistel + b" return " +
            yW.encode() + b"," + yt_name.encode() + b" end,{" + ",".join(("%s=%s" % (p, p[5:])) if p.startswith("__WR_") else ("%s=%s" % (p, p)) for p in params).encode() + b"}) end ")
    patched = data[:ins_off] + hook + data[ins_off:]
    patched = cut_prefix(patched)
    # data table
    lines = ["local BLK = {"]
    for X, info in blocks_info.items():
        if X == "__lits__": continue
        lines.append("[%d]={s={%s},e={%s},k={%s}}," % (X, ",".join(map(str, info["succ"])),
                     ",".join(map(str, info["entries"])),
                     ",".join(("{%r,%r,%r,%r,%r}" % k) if len(k) > 2 else ("{%r,%r}" % k) for k in info["na"])))
    lines.append("}")
    lines.append("local MAIN = %d" % main_idx)
    lits = blocks_info.get("__lits__") if isinstance(blocks_info, dict) else None
    if ranges is not None:
        def f(v):
            return "-math.huge" if v == float("-inf") else ("math.huge" if v == float("inf") else repr(v))
        lines.append("local RANGES = {" + ",".join("{%s,%s,%d}" % (f(lo), f(hi), i) for i, (lo, hi) in enumerate(ranges)) + "}")
    else:
        lines.append("local RANGES = nil")
    if lits:
        lines.append("__HAX = {" + ",".join("[%d]=%r" % (i, v) for v, i in lits.items()) + "}")
    datatxt = "\n".join(lines)
    harness = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "oracle.lua")).read()
    out = (open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "mockenv.lua")).read() + "\n" + datatxt + "\n" + harness).encode()
    out += b"\nlocal SRC = " + lua_long(patched) + b"\n"
    out += b"local f = assert(loadstring(SRC, '=target'))\nsetfenv(f, __MOCKENV)\n__MOCKENV.__VH = __VH\n__MOCKENV.__HAX = __HAX\n"
    out += b"local ok, err = pcall(f)\nprint('END', ok, err)\n"
    hp = "/tmp/harness_run_%d.lua" % os.getpid()
    open(hp, "wb").write(out)
    r = subprocess.run([LUAU, hp], capture_output=True, timeout=timeout)
    return r.stdout.decode("latin1"), r.stderr.decode("latin1")
