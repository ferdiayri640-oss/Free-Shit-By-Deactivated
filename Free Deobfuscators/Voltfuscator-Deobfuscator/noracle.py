"""persistent Luau oracle for 7.6 Nyx builds"""
import shutil
import subprocess, sys, os, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from astutil import *
from harness import lua_long, LUAU
from survey import find_fw

class Handle:
    __slots__ = ("id",)
    def __init__(self, i): self.id = i
    def __repr__(self): return "H%d" % self.id
    def __eq__(self, o): return isinstance(o, Handle) and o.id == self.id
    def __hash__(self): return hash(("H", self.id))

def decode_val(s):
    t = s[0]
    if t == "h": return ("k", Handle(int(s[1:])))
    if t == "s": return ("k", bytes.fromhex(s[1:]))
    if t == "n":
        r = s[1:]
        if r in ("nan", "inf", "-inf"): return ("k", float(r))
        v = float(r)
        return ("k", int(v) if v.is_integer() and abs(v) < 2**53 else v)
    if t == "b": return ("k", s[1:] == "true")
    if t == "x": return ("k", None)
    return ("raw", s)

class NyxOracle:
    def __init__(self, path, ast=None, ctorarg=None):
        self.path = path
        data = open(path, "rb").read()
        ast = ast or parse_file(path)
        src = Src(data)
        fw, loop = find_fw(ast)
        # name of Fw: the assignment target holding that function
        fwname = None
        for n, p in walk(ast["root"]):
            if n["type"] == "AstStatAssign" and any(v.get("location") == fw["location"] for v in n["values"]):
                fwname = n["vars"][0]["local"]["name"]
        ret = None
        for n, p in walk(ast["root"]):
            if n["type"] == "AstStatReturn" and len(n["list"]) == 1 and n["list"][0]["type"] == "AstExprCall":
                c = n["list"][0]
                if c["func"]["type"] == "AstExprLocal" and c["func"]["local"]["name"] == fwname and len(c["args"]) == 8:
                    ret = n
        if ret is None:
            # 8.1: a dispatcher picks the classic or the opaque-handler VM per function
            for n, p in walk(ast["root"]):
                if n["type"] == "AstStatReturn" and len(n["list"]) == 1 and n["list"][0]["type"] == "AstExprCall":
                    c = n["list"][0]
                    if c["func"]["type"] == "AstExprLocal" and len(c["args"]) == 8 and c["args"][2]["type"] == "AstExprConstantNil" \
                       and c["args"][3]["type"] == "AstExprTable" and c["args"][6]["type"] == "AstExprConstantBool":
                        ret = n
                        self.dispatcher = c["func"]["local"]["name"]
        if ret is None: raise Exception("Fw call not found")
        a0, a1 = src.span(ret)
        c = ret["list"][0]
        args = [src.text(x) for x in c["args"]]
        hook = b"if __VD then __VD(" + args[0] + b"," + args[1] + b"," + args[7] + b"," + (getattr(self, "dispatcher", None) or fwname).encode() + ((b"," + ctorarg.encode()) if ctorarg else b"") + b") end "
        patched = data[:a0] + hook + data[a0:]
        # prologue hook just before the interpreter loop inside Fw
        names = []
        for st in fw["body"]["body"]:
            if st is loop: break
            if st["type"] == "AstStatLocal":
                names += [v["name"] for v in st["vars"]]
        l0 = src.span(loop)[0]
        names = sorted(set(names))
        # upvalues of Fw referenced by the interpreter (string decoders, bit ops, ...)
        f0, f1 = src.span(fw)
        ups = set()
        for n, p in walk(fw):
            if n["type"] == "AstExprLocal":
                a, b = n["local"]["location"].split(" - ")[0].split(",")
                off = src.off(int(a), int(b))
                if not (f0 <= off < f1):
                    ups.add(n["local"]["name"])
        self.upnames = sorted(ups - set(names))
        phook = b"if __VDP then __VDP({" + ",".join("%s=%s" % (n, n) for n in names + self.upnames).encode() + b"}) end "
        if l0 < a0:
            patched = patched[:l0] + phook + patched[l0:]
        else:
            raise Exception("unexpected order")
        mock = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "mockenv.lua")).read()
        orc = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "oracle_nyx.lua")).read()
        mtreg = "\nMTREG = setmetatable({}, {__mode='k'})\nlocal __rsm = setmetatable\n__MOCKENV.setmetatable = function(t, mt) if type(t) == 'table' and type(mt) == 'table' then MTREG[t] = mt end return __rsm(t, mt) end\n"
        body = (mock + mtreg + "\n" + orc).encode() + b"\nlocal SRC = " + lua_long(patched) + b"\n"
        body += b"local f = assert(loadstring(SRC, '=target'))\nsetfenv(f, __MOCKENV)\n__MOCKENV.__VD = __VD\n__MOCKENV.__VDP = __VDP\n"
        body += b"local ok, err = pcall(f)\nprint('READY', ok, err)\n"
        self.hp = "/tmp/nyx_oracle_%d.lua" % os.getpid()
        open(self.hp, "wb").write(body)
        self.p = subprocess.Popen((["stdbuf", "-oL"] if shutil.which("stdbuf") else []) + [LUAU, "-i", self.hp], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        line = self._readline()
        while not line.startswith("READY"):
            line = self._readline()
        if "__VD_READY" not in line:
            raise Exception("oracle init failed: " + line)
        self.timeout = 60

    def _readline(self):
        import select
        buf = getattr(self, "_buf", b"")
        fd = self.p.stdout.fileno()
        while b"\n" not in buf:
            to = getattr(self, "timeout", None)
            r, _, _ = select.select([fd], [], [], to)
            if not r:
                self.p.kill()
                raise Exception("oracle hang")
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                raise Exception("oracle died: " + buf[-600:].decode("latin1"))
            buf += chunk
        i = buf.index(b"\n")
        line, self._buf = buf[:i], buf[i + 1:]
        return line.decode("latin1")

    def cmd(self, s):
        self.p.stdin.write(s.encode() + b"\n")
        self.p.stdin.flush()
        out = []
        while True:
            l = self._readline()
            if l == "EOC": return out
            out.append(l)

    @staticmethod
    def lt(lst):
        return "{" + ",".join(str(int(x)) for x in lst) + "}"

    def open(self, pid):
        return self.cmd("D_open(%d)" % pid)

    def block(self, pid, path):
        r = self.cmd("D_block(%d,%s)" % (pid, self.lt(path)))
        return r

    def prologue(self, pid=1):
        r = self.cmd("D_prologue(%d)" % pid)
        vals = {}
        for item in r[-1].split(" ")[1:]:
            k, v = item.split("=", 1)
            if k == "ERR": return {}  # prologue ran real code into a mock gap (e.g. opaque proto); roles still come from the AST
            vals[k] = decode_val(v)[1]
        return vals

    def code(self, pid):
        r = self.cmd("D_code(%d)" % pid)
        return [decode_val(x)[1] for x in r[-1].split(" ")[1:]]

    def identify(self):
        r = self.cmd("D_identify()")
        out = {}
        for item in r[-1].split(" ")[1:]:
            k, v = item.split("=", 1)
            out[k] = v
        return out

    def callf(self, name, args):
        def lit(a):
            if isinstance(a, bool): return "true" if a else "false"
            if a is None: return "nil"
            if isinstance(a, bytes): return "HEX'" + a.hex() + "'"
            if isinstance(a, tuple) and a[0] == "@up": return "VDP_VALS[%r]" % a[1]
            return repr(a)
        r = self.cmd("D_callf(%r,{%s})" % (name, ",".join(lit(a) for a in args)))
        line = r[-1]
        if not line.startswith("R"): return None
        return [decode_val(x)[1] for x in line.split(" ")[1:]]

    def setup(self, frame_slot=None, nframe=7):
        if frame_slot:
            self.cmd("FRAME_SLOT = %d FS_N = %d V8 = true print('EOC')" % (frame_slot, nframe))
        else:
            self.cmd("FS_N = %d print('EOC')" % nframe)

    @staticmethod
    def parse_serv(x):
        if x.startswith("T{"):
            j = x.rindex("}")
            inner = x[2:j]
            return ("T", [decode_val(y)[1] for y in inner.split(",")] if inner else [], decode_val(x[j + 1:])[1])
        return decode_val(x)[1]

    def set_pf(self, frames):
        key = tuple(tuple(f) if f else None for f in frames)
        if getattr(self, "_pfkey", None) == key: return
        self._pfkey = key
        self.cmd("PF = {%s} print('EOC')" % ",".join(("[%d]=%s" % (i + 1, self.ltv(f))) for i, f in enumerate(frames) if f))

    def fetch(self, pid, path):
        r = self.cmd("D_fetch(%d,%s)" % (pid, self.lt(path)))
        line = r[-1]
        if not line.startswith("R "): raise Exception("fetch: " + line)
        return [self.parse_serv(x) for x in line.split(" ")[1:]]

    def ocall(self, pid, path, fr, which, args):
        def lit(a):
            if isinstance(a, str): return repr(a)
            if isinstance(a, bool): return "true" if a else "false"
            if a is None: return "nil"
            if isinstance(a, Handle): return "HANDLES[%d]" % a.id
            if isinstance(a, bytes): return "HEX'" + a.hex() + "'"
            if isinstance(a, dict): return "{" + ",".join("[%s]=%s" % (lit(k), lit(v)) for k, v in a.items()) + "}"
            return repr(a)
        r = self.cmd("NARGS=%d D_ocall(%d,%s,%s,%d,{%s})" % (len(args), pid, self.lt(path), self.ltv(fr), which, ",".join(lit(a) for a in args)))
        line = r[-1] if r else "ERR"
        if not line.startswith("O "):
            self.last_err = line
            return None
        res, muts = [], {}
        for x in line.split(" ")[1:]:
            if x.startswith("A") and "=" in x[:4]:
                i, v = x[1:].split("=", 1)
                muts[int(i)] = self.parse_serv(v)
            else:
                res.append(self.parse_serv(x))
        self.last_muts = muts
        return res

    @staticmethod
    def ltv(lst):
        out = []
        for x in lst:
            if isinstance(x, Handle): out.append("HANDLES[%d]" % x.id)
            elif isinstance(x, bool): out.append("true" if x else "false")
            elif x is None: out.append("nil")
            elif isinstance(x, float) and not x.is_integer(): out.append(repr(x))
            else: out.append(str(int(x)))
        return "{" + ",".join(out) + "}"

    def slot(self, pid, path, fr, keys):
        r = self.cmd("D_slot(%d,%s,%s,%s)" % (pid, self.lt(path), self.ltv(fr), self.lt(keys)))
        line = r[-1]
        if not line.startswith("S"): return None
        return [None if x == "!" else decode_val(x)[1] for x in line.split(" ")[1:]]

    def consts(self, pid, path, keys, fr):
        r = self.cmd("D_const(%d,%s,%s,%s)" % (pid, self.lt(path), self.lt(keys), self.ltv(fr)))
        return r

    def children(self, pid, path, keys, fr):
        return self.cmd("D_child(%d,%s,%s,%s)" % (pid, self.lt(path), self.lt(keys), self.ltv(fr)))

if __name__ == "__main__":
    o = NyxOracle(sys.argv[1])
    print(o.open(1))
    print(o.block(1, [1]))


class V8Session:
    """mirror of the live VM instance: replays fetch/slot events so the runtime's
    rolling state matches the path being decoded"""

    def __init__(self, o):
        self.o = o
        self.live = None       # (pid, [event keys])
        self.hmap = {}
        self.canon = {}        # (pid, tuple(history keys)) -> canonical output of last event
        self.resets = 0

    def enc(self, v):
        if isinstance(v, Handle):
            return "{__h=%d}" % self.hmap.get(v.id, v.id)
        if isinstance(v, bool): return "true" if v else "false"
        if v is None: return "nil"
        if isinstance(v, bytes): return "HEX'" + v.hex() + "'"
        if isinstance(v, str): return repr(v)
        if isinstance(v, dict): return "{" + ",".join("[%s]=%s" % (self.enc(k), self.enc(x)) for k, x in v.items()) + "}"
        if isinstance(v, (list, tuple)): return "{" + ",".join(self.enc(x) for x in v) + "}"
        if isinstance(v, float) and not v.is_integer(): return repr(v)
        return str(int(v))

    def fr(self, fr):
        if fr is None: return "nil"
        return "{" + ",".join(("[%d]=%s" % (i + 1, self.enc(x))) for i, x in enumerate(fr) if x is not None) + "}"

    def _exec(self, ev):
        if ev[0] == "F":
            r = self.o.cmd("X_fetch(%d,%s)" % (ev[1], self.fr(ev[2])))
        else:
            _, j, args, fr = ev
            r = self.o.cmd("X_call(%d,{%s},%d,%s)" % (j, ",".join(self.enc(a) for a in args), len(args), self.fr(fr)))
        return r[-1] if r else "ERR"

    @staticmethod
    def key(ev):
        return repr(ev)

    def parse(self, line):
        if line.startswith("R "):
            return ("R", [NyxOracle.parse_serv(x) for x in line.split(" ")[1:]], {})
        if line.startswith("O "):
            res, muts = [], {}
            for x in line.split(" ")[1:]:
                if x.startswith("A") and "=" in x[:4]:
                    i, v = x[1:].split("=", 1)
                    muts[int(i)] = NyxOracle.parse_serv(v)
                else:
                    res.append(NyxOracle.parse_serv(x))
            return ("O", res, muts)
        return ("E", line, {})

    def _learn(self, canon, live):
        """map canonical handle ids to the live ones by position"""
        def walkv(a, b):
            if isinstance(a, Handle) and isinstance(b, Handle):
                self.hmap[a.id] = b.id
            elif isinstance(a, tuple) and isinstance(b, tuple) and a and b and a[0] == "T" and b[0] == "T":
                for x, y in zip(a[1], b[1]): walkv(x, y)
                walkv(a[2], b[2])
            elif isinstance(a, list) and isinstance(b, list):
                for x, y in zip(a, b): walkv(x, y)
            elif isinstance(a, dict) and isinstance(b, dict):
                for k in a:
                    if k in b: walkv(a[k], b[k])
        walkv(canon[1], live[1]); walkv(canon[2], live[2])

    def run(self, pid, hist):
        """bring the live instance to state after hist[:-1], execute hist[-1], return its canonical output"""
        keys = [self.key(e) for e in hist]
        if self.live is None or self.live[0] != pid or len(self.live[1]) >= len(keys) or self.live[1] != keys[:len(self.live[1])]:
            self.o.cmd("X_reset(%d)" % pid)
            self.resets += 1
            self.hmap = {}
            self.live = (pid, [])
        out = None
        for i in range(len(self.live[1]), len(keys)):
            line = self._exec(hist[i])
            res = self.parse(line)
            ck = (pid, tuple(keys[:i + 1]))
            if ck in self.canon:
                c = self.canon[ck]
                if res[0] != "E" and c[0] != "E":
                    self._learn(c, res)
                res = c
            else:
                # first execution defines canonical handles (identity map)
                self.canon[ck] = res
            self.live[1].append(keys[i])
            out = res
            if res[0] == "E":
                # state is now unknown: force a reset next time
                self.live = None
                return res
        return out

    def ensure(self, pid, hist):
        """bring live instance exactly to state after hist (no extra event)"""
        keys = [self.key(e) for e in hist]
        if self.live is not None and self.live[0] == pid and self.live[1] == keys:
            return True
        if not hist:
            return False
        last = self.run(pid, hist) if (self.live is None or self.live[1] != keys) else None
        return last is None or last[0] != "E"

    def query(self, pid, hist, cmd):
        self.ensure(pid, hist)
        r = self.o.cmd(cmd)
        return r[-1] if r else "ERR"


def run_chunk(o, code, call=True):
    """send a (possibly long) Lua chunk through the REPL in pieces and run it"""
    h = code.encode().hex()
    o.cmd("__CB = {} print('EOC')")
    for i in range(0, len(h), 3000):
        o.cmd("__CB[#__CB+1] = HEX'%s' print('EOC')" % h[i:i + 3000])
    return o.cmd("local f, err = loadstring(table.concat(__CB)) if not f then print('ERR', err) else local ok, e = pcall(f) if not ok then print('ERR', e) end end print('EOC')")
