"""Voltfuscator classic-VM devirtualizer (7.6 Nyx family).

oracle (live Luau REPL running the file's own loader)  +  partial evaluation of handlers
-> register IR per proto -> shared decompiler backend (webs/propagation/structuring).
"""
import sys, os, collections, re, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

sys.setrecursionlimit(100000)
from astutil import *
import ir as IRM
from peval import PEval, PEvalError, Obj, Sym, LTable, Func, UNKNOWN, IRBlock, to_ir, num, Path
from noracle import Handle, NyxOracle, decode_val, V8Session
from survey import find_fw
import passes, structure, finalize
from lift import iter_exprs


def unparen(e):
    while e["type"] == "AstExprGroup": e = e["expr"]
    return e


class Model:
    """VM roles extracted from the Fw interpreter function"""

    def __init__(self, path):
        self.path = path
        self.ast = parse_file(path)
        self.src = Src(open(path, "rb").read())
        self.fw, self.loop = find_fw(self.ast)
        fw = self.fw
        self.params = [a["name"] for a in fw["args"]]
        self.loopbody = self.loop["body"]["body"]
        self.prologue = []
        for st in fw["body"]["body"]:
            if st is self.loop: break
            self.prologue.append(st)
        # constructor assignment: A, B, ... = ctor(desc, frame) | ctor(desc, nil, true, x)
        self.tj = None
        for st in self.prologue:
            if st["type"] == "AstStatAssign" and len(st["vars"]) >= 8 and st["values"] and st["values"][0]["type"] == "AstExprCall":
                self.tj = st
                break
        if self.tj is None:
            raise Exception("constructor call not found")
        self.tjnames = [v["local"]["name"] for v in self.tj["vars"]]
        cargs = self.tj["values"][0]["args"]
        self.ctor13 = len(self.tjnames) >= 13
        self.frame_slot = None
        frfn = None
        if len(cargs) == 2 and cargs[1]["type"] == "AstExprFunction":
            frfn = cargs[1]
        else:
            # frame closure installed later: T[k][1] = function() return ... end
            for st in self.prologue:
                if st["type"] == "AstStatAssign" and len(st["vars"]) == 1 and st["values"][0]["type"] == "AstExprFunction":
                    v = unparen(st["vars"][0])
                    if v["type"] == "AstExprIndexExpr" and unparen(v["expr"])["type"] == "AstExprLocal" and \
                       unparen(v["expr"])["local"]["name"] in self.tjnames:
                        frfn = st["values"][0]
                        self.frame_slot = self.tjnames.index(unparen(v["expr"])["local"]["name"]) + 1
            if frfn is None:
                # frame closure installed lazily inside a handler
                for n, _p in walk(self.loop):
                    if n["type"] == "AstStatAssign" and len(n["vars"]) == 1 and n["values"] and n["values"][0]["type"] == "AstExprFunction":
                        v = unparen(n["vars"][0])
                        if v["type"] == "AstExprIndexExpr" and unparen(v["expr"])["type"] == "AstExprLocal" and \
                           unparen(v["expr"])["local"]["name"] in self.tjnames:
                            frfn = n["values"][0]
                            self.frame_slot = self.tjnames.index(unparen(v["expr"])["local"]["name"]) + 1
                            break
            self.ctorarg = cargs[3]["local"]["name"] if len(cargs) > 3 and cargs[3]["type"] == "AstExprLocal" else None
        self.frameexprs = frfn["body"]["body"][0]["list"]
        self.framenames = [x["local"]["name"] if x["type"] == "AstExprLocal" else None for x in self.frameexprs]
        # pc variable
        cond = unparen(self.loop["condition"])
        self.fetch_at_end = cond["type"] == "AstExprConstantBool"
        if not self.fetch_at_end:
            self.pc = unparen(cond["left"])["local"]["name"]
        else:
            seen_ctor = False
            self.pc = None
            for st in self.prologue:
                if st is self.tj: seen_ctor = True; continue
                if seen_ctor and st["type"] == "AstStatLocal" and len(st["vars"]) == 1 and st["values"] and \
                   st["values"][0]["type"] == "AstExprConstantNumber" and st["values"][0]["value"] == 1:
                    self.pc = st["vars"][0]["name"]; break
            # pre-sequence = trailing fetch sequence of the loop body
            fetch_name = self.tjnames[8]
            idx = None
            for i, st in enumerate(self.loopbody):
                if st["type"] == "AstStatAssign" and st["values"] and st["values"][0]["type"] == "AstExprCall" and \
                   unparen(st["values"][0]["func"])["type"] == "AstExprLocal" and unparen(st["values"][0]["func"])["local"]["name"] == fetch_name:
                    idx = i
            start = idx
            while start and self.loopbody[start - 1]["type"] == "AstStatAssign" and len(self.loopbody[start - 1]["vars"]) == 1 and \
                    unparen(self.loopbody[start - 1]["vars"][0])["type"] == "AstExprLocal" and \
                    self.loopbody[start - 1]["values"][0]["type"] in ("AstExprConstantBool", "AstExprLocal", "AstExprConstantNumber"):
                start -= 1
            self.preseq = self.loopbody[start:]
            trail = start
            if trail and self.loopbody[trail - 1]["type"] == "AstStatIf":
                trail -= 1
            self.blockstmts = self.preseq + self.loopbody[:trail]
            self.tzname = self.framenames[8] if len(self.framenames) > 8 else None
        # roles
        P = self.params
        T = self.tjnames
        self.plain = len(T) < 10
        self.roles = {
            T[0]: Obj("consts"), T[2]: Obj("children"),
            P[3]: Obj("upvals"), P[7]: Obj("env"),
        }
        if self.plain:
            self.codename = T[1]
        else:
            self.roles[T[8]] = Obj("fetchfn")
        self.v8 = self.fetch_at_end
        lt = self.src.text(self.loop)
        self.upcell_direct = self.v8 and not re.search(rb"local (\w+)=%s\[[^\]]+\];if \1\[2\]then" % P[3].encode(), lt)
        if self.v8:
            for i in (10,):
                if i < len(T): self.roles[T[i]] = Obj("noop")
            # helper closures that manage captured-register cells: no-ops for decompilation
            for st in self.prologue:
                if st["type"] == "AstStatLocalFunction":
                    txt = self.src.text(st["func"])
                    if b"[-0x2]" in txt.replace(b"0X", b"0x").replace(b"[-2]", b"[-0x2]") or b"-0b10]" in txt:
                        self.roles[st["name"]["name"]] = Obj("noop")
        self.detect_registers()
        # lazily built register proxy:  local function F() if not X then X = setmetatable({}, {__index=..REG..}) end return X end
        regname = self.regform[1] if self.regform else None
        for st in self.prologue:
            if st["type"] == "AstStatLocalFunction" and regname:
                txt = self.src.text(st["func"])
                if b"__index" in txt and b"__newindex" in txt and regname.encode() in txt and len(st["func"]["args"]) == 0:
                    self.roles[st["name"]["name"]] = Obj("regsproxyfn")
        # prebound register indices:  local A, B = IDX[8], IDX[2]
        self.prebound = {}
        if self.regform and self.regform[0] == "mapped":
            ridx = self.regform[2]
            for st in self.prologue:
                if st["type"] == "AstStatLocal":
                    for v, e in zip(st["vars"], st["values"]):
                        e = unparen(e)
                        if e["type"] == "AstExprIndexExpr" and unparen(e["expr"])["type"] == "AstExprLocal" and \
                           unparen(e["expr"])["local"]["name"] == ridx and unparen(e["index"])["type"] == "AstExprConstantNumber":
                            self.prebound[v["name"]] = Obj("ridx", n=int(unparen(e["index"])["value"]))

    def detect_registers(self):
        """find register access form from the `for i=1,n do REG = args[i] end` copy loop"""
        self.regform = None
        cands = []
        for st0 in self.prologue:
            for n, _p in walk(st0):
                if n["type"] == "AstStatFor":
                    cands.append(n)
        for st in cands:
            if st["type"] == "AstStatFor":
                b = st["body"]["body"]
                if len(b) == 1 and b[0]["type"] == "AstStatAssign":
                    t = unparen(b[0]["vars"][0])
                    v = unparen(b[0]["values"][0])
                    if not (v["type"] == "AstExprIndexExpr" and unparen(v["index"])["type"] == "AstExprLocal" and
                            unparen(v["index"])["local"]["name"] == st["var"]["name"]):
                        continue
                    if t["type"] == "AstExprIndexExpr" and unparen(t["expr"])["type"] == "AstExprLocal":
                        base = unparen(t["expr"])["local"]["name"]
                        idx = unparen(t["index"])
                        if idx["type"] == "AstExprLocal":
                            self.roles[base] = Obj("regs", off=1)
                            self.regform = ("direct", base)
                            break
                        if idx["type"] == "AstExprIndexExpr" and unparen(idx["expr"])["type"] == "AstExprLocal":
                            self.roles[base] = Obj("regfile")
                            self.roles[unparen(idx["expr"])["local"]["name"]] = Obj("regidx")
                            self.regform = ("mapped", base, unparen(idx["expr"])["local"]["name"])
                            break
        if self.regform is None:
            # opaque-handler VM: handlers are runtime closures called as FX(LH,1,LR); there is no
            # register-copy loop to read, and the bytecode cannot be lifted by partial evaluation
            lt = self.src.text(self.loop)
            if re.search(rb"\w+\(\w+,\s*1,\s*\w+\)", lt):
                raise Exception("this file uses Voltfuscator's opaque-handler VM, which is not decompilable (only the sandbox reconstruction is available)")
            raise Exception("register form not found")
        # proxy table over registers:  X = setmetatable({}, {__index=function(a,b) return REG[...b] end})
        regname = self.regform[1]
        for st in self.prologue:
            if st["type"] == "AstStatLocal" and len(st["vars"]) == 1 and st["values"] and st["values"][0]["type"] == "AstExprCall":
                txt = self.src.text(st["values"][0])
                if b"__index" in txt and regname.encode() in txt and b"__newindex" in txt:
                    self.roles[st["vars"][0]["name"]] = Obj("regs", off=1)
        # varargs table / count:  for i=1,n do VA[i] = ARGS[np + i] end
        for st in self.prologue:
            for n, p in walk(st):
                if n["type"] == "AstStatFor":
                    b = n["body"]["body"]
                    if len(b) == 1 and b[0]["type"] == "AstStatAssign":
                        t = unparen(b[0]["vars"][0]); v = unparen(b[0]["values"][0])
                        if t["type"] == "AstExprIndexExpr" and v["type"] == "AstExprIndexExpr" and \
                           unparen(v["index"])["type"] == "AstExprBinary" and unparen(t["expr"])["type"] == "AstExprLocal":
                            self.roles[unparen(t["expr"])["local"]["name"]] = Obj("varargs")
                            to = unparen(n["to"])
                            if to["type"] == "AstExprLocal":
                                self.roles[to["local"]["name"]] = Obj("vacount")

    def base_env(self, pvals, pe):
        """environment at loop entry"""
        env = {}
        for k in self.upfuncs:
            env[k] = Obj("ufn", name=k, builtin=self.builtins.get(k))
        for k, v in self.roles.items():
            env[k] = v
        # interpret simple prologue statements (tables, functions, constants)
        for st in self.prologue:
            if st["type"] == "AstStatLocal":
                for i, v in enumerate(st["vars"]):
                    val = UNKNOWN if st["values"] else None
                    if i < len(st["values"]):
                        e = st["values"][i]
                        if e["type"] in ("AstExprTable", "AstExprFunction", "AstExprConstantNumber", "AstExprConstantBool", "AstExprConstantNil"):
                            try:
                                val = pe.expr(_DummyPath(env), e)
                            except PEvalError:
                                val = UNKNOWN
                    env[v["name"]] = val
            elif st["type"] == "AstStatLocalFunction":
                env[st["name"]["name"]] = Func(st["func"], None, st["name"]["name"])
        for k, v in pvals.items():
            if k in env and isinstance(env[k], (Func, LTable)):
                continue
            env[k] = v
        for k in self.upfuncs:
            if k not in env or (isinstance(env[k], Obj) and env[k].kind == "unknown"):
                env[k] = Obj("ufn", name=k, builtin=self.builtins.get(k))
        for k, v in self.roles.items():
            env[k] = v
        for k, v in getattr(self, "prebound", {}).items():
            env[k] = v
        return env


class _DummyPath:
    def __init__(self, env):
        self.env = env
        self.blk = IRBlock(-1)
        self.frames = []


class ProtoState:
    def __init__(self, pid, upnames):
        self.pid = pid
        self.upnames = upnames
        self.blocks = {}       # irblock id -> IRBlock
        self.paths = {1: [1]}
        self.pframes = {1: [None]}
        self.hist = {1: [("F", 1, None)]}
        self.captured = set()
        self.children = []     # (pid, caps)
        self.nparams = 0
        self.vararg = False


class Devirt:
    def __init__(self, path, log=print):
        self.log = log
        self.m = Model(path)
        self.o = NyxOracle(path, self.m.ast, ctorarg=getattr(self.m, "ctorarg", None))
        if self.m.frame_slot:
            self.o.setup(self.m.frame_slot, len(self.m.frameexprs))
        self.sess = V8Session(self.o) if self.m.v8 else None
        self.opaque = set()
        self.pvals = self.o.prologue(1)
        self.m.upfuncs = self.o.upnames
        self.m.builtins = self.o.identify()
        self.ucache = {}
        self.m.upname = self.upname
        self.m.const = self.const
        self.m.child = self.child
        self.m.closure_shape = self.closure_shape
        self.protos = {}
        self.cur = None
        self.nextid = 0
        self.const_cache = {}
        self.slot_cache = {}

    # ---------- model callbacks
    def upname(self, i):
        ups = self.cur.upnames
        if ups and 0 < i <= len(ups):
            return ups[i - 1]
        return "upvalue%d" % i

    def frame(self, p, override=None):
        out = []
        env = p.env
        if override:
            env = dict(p.env); env.update(override)
        q = _DummyPath(env)
        for e in self.m.frameexprs:
            try:
                v = self.pe_for_frame.expr(q, e)
            except PEvalError:
                v = None
            if isinstance(v, Obj) and v.kind == "handle":
                v = v.h
            elif isinstance(v, LTable) and isinstance(getattr(v, "h", None), Handle):
                v = v.h
            elif isinstance(v, (Obj, Sym, LTable, Func)):
                v = 0
            out.append(v)
        return out

    def ofr(self, p):
        return self.frame(p)

    def const(self, pe, p, key):
        if not isinstance(key, (int, float)):
            raise PEvalError("symbolic constant index")
        fr = self.frame(p)
        ck = (self.cur.pid, self.curpc, int(key), tuple(fr))
        if ck not in self.const_cache:
            if self.m.v8:
                r = [self.sess.query(self.cur.pid, self.hist_of(p), "X_const(%d,%s)" % (int(key), self.sess.fr(fr)))]
            else:
                r = self.o.consts(self.cur.pid, self.cur.paths[self.curpc], [int(key)], fr)
            line = r[-1] if r else "ERR"
            if not line.startswith("K"):
                raise PEvalError("const oracle: %s" % line)
            v = line.split(" ")[1]
            if v == "!":
                raise PEvalError("const decode failed k=%s fr=%s" % (key, fr))
            self.const_cache[ck] = decode_val(v)
        c = self.const_cache[ck]
        if self.m.v8 and c[0] == "k" and not (isinstance(c[1], float) and c[1] != c[1]):
            return c[1]
        return Sym(c)

    def child(self, pe, p, key):
        fr = self.frame(p)
        if self.m.v8:
            line = self.sess.query(self.cur.pid, self.hist_of(p), "X_child(%d,%s)" % (int(key), self.sess.fr(fr)))
            if not line.startswith("C") or line.split(" ")[1].startswith("!"):
                raise PEvalError("child oracle: %s" % line)
            pid_s, ups_s = line.split(" ")[1].split("=", 1)
            ups = LTable()
            if ups_s.startswith("N"):
                for i, u in enumerate(ups_s.split(";") if ups_s != "N" else []):
                    kind, idx = u[1:].split(":")
                    ups.d[i + 1] = LTable({1: num(float(kind)), 2: num(float(idx))})
                return Obj("childinfo", pid=int(pid_s), ups=ups)
            if ups_s not in ("-", ""):
                for i, u in enumerate(ups_s.split(";")):
                    kind, idx = u.split(":")
                    if kind == "R":
                        ups.d[i + 1] = LTable({1: Obj("regs", off=1), 2: int(idx)})
                    elif kind == "U":
                        ups.d[i + 1] = Obj("upcell", i=int(idx))
                    else:
                        ups.d[i + 1] = UNKNOWN
            return Obj("childinfo8", pid=int(pid_s), ups=ups)
        r = self.o.children(self.cur.pid, self.cur.paths[self.curpc], [int(key)], fr)
        line = r[-1] if r else "ERR"
        if not line.startswith("C") or line.split(" ")[1].startswith("!"):
            raise PEvalError("child oracle: %s" % line)
        item = line.split(" ")[1]
        pid_s, ups_s = item.split("=", 1)
        ups = LTable()
        if ups_s not in ("-", ""):
            for i, u in enumerate(ups_s.split(";")):
                kind, idx = u.split(":")
                ups.d[i + 1] = LTable({1: num(float(kind)), 2: num(float(idx))})
        return Obj("childinfo", pid=int(pid_s), ups=ups)

    def closure_shape(self, pe, p, fn, f):
        return None

    def func_to_closure(self, pe, p, f):
        """function(...) return VM(childdesc, ctor, nil, ups, ...) end  -> closure"""
        if getattr(f, "_closure", None) is not None:
            return f._closure
        body = f.node["body"]["body"]
        if len(body) != 1 or body[0]["type"] != "AstStatReturn" or not body[0]["list"]:
            raise PEvalError("unrecognised function value in handler")
        c = body[0]["list"][0]
        if c["type"] != "AstExprCall" or len(c["args"]) < 4:
            raise PEvalError("unrecognised closure body")
        desc = pe.expr(p, c["args"][0])
        ups = pe.expr(p, c["args"][3])
        if not (isinstance(desc, Obj) and desc.kind == "childdesc"):
            raise PEvalError("closure without child desc")
        caps = []
        if isinstance(ups, LTable):
            n = 1
            while n in ups.d:
                u = ups.d[n]
                if isinstance(u, LTable) and isinstance(u.d.get(1), Obj) and u.d[1].kind in ("regs", "regfile"):
                    r = int(u.d[2]) - 1
                    self.cur.captured.add(r)
                    caps.append(self.capname(self.cur.pid, r))
                elif isinstance(u, LTable) and isinstance(u.d.get(2), (int, float)) and not isinstance(u.d.get(1), (int, float)):
                    # open-upvalue cell {token, register_index+1}
                    r = int(u.d[2]) - 1
                    self.cur.captured.add(r)
                    caps.append(self.capname(self.cur.pid, r))
                elif isinstance(u, Obj) and u.kind == "upcell":
                    caps.append(self.upname(u.i))
                else:
                    caps.append("upvalue?")
                n += 1
        self.cur.children.append((desc.pid, caps))
        f._closure = Sym(("fn", desc.pid))
        return f._closure

    def v8_fetch(self, pe, p, args):
        if not pe.v8_fetched:
            pe.v8_fetched = True
            return list(pe.fetch_result["v8"])
        nxt = args[0] if args else None
        if not isinstance(nxt, (int, float)):
            raise PEvalError("symbolic inner fetch")
        raise FetchStop(int(nxt), self.frame(p))

    def hist_of(self, p):
        q = getattr(self, "curpath", None) or p
        return self.cur.hist[self.curpc] + list(getattr(q, "hist", []))

    def _raw_ocall(self, p, f, enc, fr, commit=True):
        ev = ("C", f.j, tuple(enc), tuple(fr))
        res = self.sess.run(self.cur.pid, self.hist_of(p) + [ev])
        if res[0] != "O":
            self.o.last_err = res[1]
            return (None, None)
        if commit:
            q = getattr(self, "curpath", None) or p
            q.hist = list(getattr(q, "hist", [])) + [ev]
        return (res[1], res[2])

    def v8_ocall(self, pe, p, f, args):
        fr = self.frame(p)
        enc = []
        syms = []
        for ai, a in enumerate(args):
            if isinstance(a, Obj) and a.kind == "fres":
                enc.append("@%d" % a.j)
            elif isinstance(a, Obj) and a.kind == "handle":
                enc.append(a.h)
            elif a is None or isinstance(a, (bool, int, float, bytes)):
                enc.append(a)
            elif isinstance(a, LTable):
                d = {}
                for k, v in a.d.items():
                    if v is None or isinstance(v, (bool, int, float, bytes)):
                        d[k] = v
                    elif isinstance(v, Obj) and v.kind == "handle":
                        d[k] = v.h
                    else:
                        syms.append((ai, k, v))
                        d[k] = True
                enc.append(d)
            else:
                raise PEvalError("symbolic arg to runtime closure: %r" % (a,))
        if len(syms) > 1:
            raise PEvalError("runtime closure with %d symbolic inputs" % len(syms))
        if syms:
            ai, k, sv = syms[0]
            fkey = (self.curpc, repr(sv.e if isinstance(sv, Sym) else sv), f.j, repr([x for x in enc if not isinstance(x, dict)]))
            forced = getattr(getattr(self, "curpath", None) or p, "forced", {}).get(fkey)
            if forced is None:
                rT = self._raw_ocall(p, f, enc, fr, commit=False)
                enc[ai] = dict(enc[ai]); enc[ai][k] = False
                rF = self._raw_ocall(p, f, enc, fr, commit=False)
                if rT[0] is None or rF[0] is None:
                    raise PEvalError("runtime closure probe failed: %s" % getattr(self.o, "last_err", "?"))
                if repr(rT) == repr(rF):
                    r, muts = self._raw_ocall(p, f, enc, fr)
                else:
                    raise ForkCall(fkey, sv)
            else:
                enc[ai] = dict(enc[ai]); enc[ai][k] = forced
                r, muts = self._raw_ocall(p, f, enc, fr)
        else:
            r, muts = self._raw_ocall(p, f, enc, fr)
        if r is None:
            raise PEvalError("runtime closure call failed: %s" % getattr(self.o, "last_err", "?"))
        for i, m in (muts or {}).items():
            a = args[i - 1]
            if isinstance(a, LTable) and isinstance(m, tuple) and m[0] == "T":
                for j, x in enumerate(m[1]):
                    kk = j + 1
                    if syms and syms[0][0] == i - 1 and syms[0][1] == kk:
                        continue
                    if x is None:
                        a.d.pop(kk, None)
                    else:
                        a.d[kk] = self.conv(x)
        return [self.conv(v) for v in r]

    def conv(self, v, j=None):
        if isinstance(v, tuple) and v and v[0] == "T":
            t = LTable({i + 1: self.conv(x) for i, x in enumerate(v[1]) if x is not None})
            t.h = v[2] if len(v) > 2 else None
            return t
        if isinstance(v, Handle):
            if j is not None:
                return Obj("fres", j=j, h=v)
            return Obj("handle", h=v)
        return v

    def capname(self, pid, r):
        return "C%d_%d" % (pid, r)

    # ---------- driving
    def make_block_factory(self, pc):
        counter = [0]
        st = self.cur

        def mk():
            bid = pc * 1000 + counter[0]
            counter[0] += 1
            b = IRBlock(bid)
            st.blocks[bid] = b
            return b
        return mk

    def run_proto(self, pid, upnames):
        if getattr(self.o, "dispatcher", None):
            r = self.o.cmd("D_isopaque(%d)" % pid)
            if r and r[-1] == "Q true":
                st0 = ProtoState(pid, upnames)
                self.protos[pid] = st0
                self.opaque.add(pid)
                raise PEvalError("function body runs on the opaque-handler VM")
        st = ProtoState(pid, upnames)
        self.cur = st
        self.protos[pid] = st
        hdr = self.o.open(pid)
        h = hdr[-1].split("\t")
        st.nparams = int(decode_val(h[1])[1] or 0)
        st.vararg = bool(decode_val(h[3])[1])
        pe = PEval(self.m, None)
        pe.assign_hook = self
        self.pe_for_frame = pe
        import peval as _pv

        def _fh(f):
            if getattr(f, "_closure", None) is None:
                f._closure = self.func_to_closure(pe, _DummyPath(f.env), f)
            return f._closure
        _pv.FUNC_HOOK = _fh
        pvals = self.pvals if pid == 1 else self.o.prologue(pid)
        env0 = self.m.base_env(pvals, pe)
        code = self.o.code(pid) if self.m.plain else None
        queue = [1]
        seen = set()
        carry = {}
        while queue:
            pc = queue.pop()
            if pc in seen: continue
            seen.add(pc)
            self.curpc = pc
            if os.environ.get("NYX_TRACE"):
                print("TRACE", pid, pc, len(st.paths[pc]), file=sys.stderr, flush=True)
            if self.m.plain:
                slots = {"ret": [], "X": None, "slots": {}}
            elif self.m.v8:
                res = self.sess.run(pid, st.hist[pc])
                if res[0] != "R":
                    raise PEvalError("fetch at pc %d failed: %s" % (pc, res[1]))
                slots = {"v8": [self.conv(x, j + 1) for j, x in enumerate(res[1][:8])]}
            else:
                raw = self.o.block(pid, st.paths[pc])
                slots = self.parse_block(raw)
            env = dict(env0)
            env = pe.copy_env(env)
            if self.m.plain:
                env[self.m.codename] = LTable({i + 1: v for i, v in enumerate(code)})
            if pc in carry:
                env.update(carry[pc])
            pe.fetch_result = slots
            mk = self.make_block_factory(pc)
            start, leaves = pe.run_block(pc, slots, env, mk)
            for blk, out in leaves:
                if out[0] == "next":
                    nxt = out[1]
                    blk.term = ("goto", nxt * 1000)
                    blk.succ = [nxt * 1000]
                    if nxt not in st.paths:
                        st.paths[nxt] = st.paths[pc] + [nxt]
                        st.pframes[nxt] = st.pframes[pc] + [out[3] if len(out) > 3 else None]
                        if self.m.v8:
                            st.hist[nxt] = st.hist[pc] + list(out[4]) + [("F", nxt, tuple(out[3]))]
                    if len(out) > 2 and out[2]:
                        carry.setdefault(nxt, {}).update(out[2])
                    if nxt not in seen:
                        queue.append(nxt)
                else:
                    blk.term = ("ret",)
                    blk.succ = []
            for b in st.blocks.values():
                if b.term is None:
                    b.term = ("ret",); b.succ = []
        return st

    def parse_block(self, raw):
        line = raw[-1]
        if line.startswith("ERR"):
            raise PEvalError("fetch: " + line)
        parts = line.split(" ")
        vals = [decode_val(x)[1] for x in parts[1:5]]
        kind = parts[5]
        info = {"ret": vals}
        if kind == "T":
            sl = [decode_val(x)[1] for x in parts[6:]]
            info["slots"] = {i + 1: v for i, v in enumerate(sl)}
            info["X"] = Obj("slots")
        elif kind == "F":
            rest = parts[6:]
            bar = rest.index("|")
            info["call0"] = [decode_val(x)[1] for x in rest[:bar]]
            info["slots"] = {i + 1: decode_val(x)[1] for i, x in enumerate(rest[bar + 1:])}
            info["X"] = Obj("slotfn")
        return info


# --- hook PEval for fetch / slot closures / function values ----------------------------
_orig_call = PEval.call


def _is_vm_closure(f):
    body = f.node["body"]["body"]
    return len(body) == 1 and body[0]["type"] == "AstStatReturn" and body[0]["list"] and \
        body[0]["list"][0]["type"] == "AstExprCall" and len(body[0]["list"][0]["args"]) >= 8


def _call(self, p, e, want=1):
    f = self.expr(p, e["func"])
    if isinstance(f, Func) and self.m.v8 and _is_vm_closure(f):
        import peval as _pv
        fs = _pv.FUNC_HOOK(f)
        e2 = dict(e); e2["func"] = {"type": "__SYMVAL", "val": fs}
        return _orig_call(self, p, e2, want)
    if isinstance(f, Obj) and f.kind == "fetchfn" and self.m.v8:
        return self.assign_hook.v8_fetch(self, p, [self.expr(p, a) for a in e["args"]])
    if isinstance(f, Obj) and f.kind == "fres":
        return self.assign_hook.v8_ocall(self, p, f, [self.expr(p, a) for a in e["args"]])
    if isinstance(f, Obj) and f.kind == "noop":
        for a in e["args"]:
            self.expr(p, a)
        return []
    if isinstance(f, Obj) and f.kind == "upbuilder":
        return [f.ups]
    if isinstance(f, Obj) and f.kind == "regsproxyfn":
        return [Obj("regs", off=1)]
    if isinstance(f, Obj) and f.kind == "fetchfn":
        r = self.fetch_result
        return list(r["ret"]) + [r["X"]]
    if isinstance(f, Obj) and f.kind == "slotfn":
        args = [self.expr(p, a) for a in e["args"]]
        if not args:
            return list(self.slots["call0"])
        if isinstance(args[0], (int, float)):
            k = int(args[0])
            v = self.slots["slots"].get(k)
            if v is None:
                D = self.assign_hook
                fr = D.frame(p)
                key = (D.cur.pid, D.curpc, tuple(fr), k)
                if key not in D.slot_cache:
                    r = D.o.slot(D.cur.pid, D.cur.paths[D.curpc], fr, [k])
                    D.slot_cache[key] = r[0] if r else None
                v = D.slot_cache[key]
                if v is None:
                    raise PEvalError("slot %d unavailable" % k)
            return [v]
        raise PEvalError("symbolic slot index")
    if isinstance(f, Func):
        args = [self.expr(p, a) for a in e["args"]]
        if args and isinstance(args[0], Obj) and args[0].kind == "regs" and len(args) == 3:
            return [self.regrange(p, args[0], args[1], args[2])]
    if isinstance(f, Obj) and f.kind == "ufn" and f.builtin == "table.concat":
        a0 = self.expr(p, e["args"][0])
        if isinstance(a0, LTable):
            parts = [a0.d[i] for i in range(1, len(a0.d) + 1)]
            if parts and any(isinstance(x, Sym) for x in parts):
                acc = to_ir(parts[-1])
                for x in reversed(parts[:-1]):
                    acc = ("bin", "..", to_ir(x), acc)
                return [Sym(acc)]
    if _is_pred(f):
        args = [self.expr(p, a) for a in e["args"]]
        D = self.assign_hook
        outs = set()
        for sub in (0, None, 1):
            ca = []
            for x in args:
                if isinstance(x, Sym) and x.e[0] == "k": x = x.e[1]
                if not (x is None or isinstance(x, (bool, int, float, bytes))): x = sub
                ca.append(x)
            key = (f.name, tuple(ca))
            if key not in D.ucache:
                D.ucache[key] = D.o.callf(f.name, ca)
            r = D.ucache[key]
            outs.add(repr(r[:1]) if r is not None else "E")
        if len(outs) == 1 and "E" not in outs:
            return D.ucache[key][:1] if want != 0 else []
        raise PEvalError("opaque predicate with input-dependent result")
    if isinstance(f, Obj) and f.kind == "ufn":
        args = []
        for i, a in enumerate(e["args"]):
            if i == len(e["args"]) - 1 and a["type"] == "AstExprCall":
                v = self.call(p, a, want=-1)
                args += v if isinstance(v, list) else [v]
            else:
                args.append(self.expr(p, a))
        if args and isinstance(args[0], Obj) and args[0].kind == "regs" and len(args) == 3:
            return [self.regrange(p, args[0], args[1], args[2])]
        if len(args) == 4 and isinstance(args[0], Obj) and args[0].kind == "regfile" and isinstance(args[1], Obj) and args[1].kind == "regidx":
            return [self.regrange(p, Obj("regs", off=1), args[2], args[3])]
        if any(isinstance(x, Obj) and x.kind == "env" for x in args):
            enc = []
            okc = True
            for x in args:
                if isinstance(x, Sym) and x.e[0] == "k": x = x.e[1]
                if isinstance(x, Obj) and x.kind == "env": enc.append('"@ENV"')
                elif x is None: enc.append("nil")
                elif isinstance(x, bool): enc.append("true" if x else "false")
                elif isinstance(x, bytes): enc.append("HEX'%s'" % x.hex())
                elif isinstance(x, (int, float)): enc.append(repr(x))
                else: okc = False
            if okc:
                D = self.assign_hook
                key = (f.name, "env", tuple(enc))
                if key not in D.ucache:
                    r = D.o.cmd("D_callenv(%r,{%s},%d)" % (f.name, ",".join(enc), len(enc)))
                    D.ucache[key] = r[-1] if r else "E"
                line = D.ucache[key]
                if line.startswith("G "):
                    gk = decode_val(line[2:])[1]
                    if isinstance(gk, bytes) and gk.count(b".") == 1 and all(IRM.is_name(x) for x in gk.split(b".")):
                        lib, fn = gk.split(b".")
                        return [Sym(("idx", ("g", lib.decode()), ("k", fn)))]
                    return [Sym(self.global_ir(gk))]
                if line.startswith("V "):
                    return [decode_val(line[2:])[1]]
                if line.startswith("U "):
                    return [Obj("ufn", name=line[2:].strip(), builtin=None)]
        cargs = []
        for x in args:
            if isinstance(x, Sym) and x.e[0] == "k":
                x = x.e[1]
            elif isinstance(x, Obj) and x.kind == "ufn":
                x = ("@up", x.name)
            cargs.append(x)
        if any(isinstance(x, tuple) for x in cargs) and all(x is None or isinstance(x, (bool, int, float, bytes, tuple)) for x in cargs):
            D = self.assign_hook
            key = (f.name, tuple(cargs))
            if key not in D.ucache:
                D.ucache[key] = D.o.callf(f.name, cargs)
            r = D.ucache[key]
            if r is not None:
                return r
        if all(x is None or isinstance(x, (bool, int, float, bytes)) for x in args):
            D = self.assign_hook
            key = (f.name, tuple(args))
            if key not in D.ucache:
                D.ucache[key] = D.o.callf(f.name, args)
            r = D.ucache[key]
            if r is not None:
                return r
        if f.builtin == "table.pack" and args and isinstance(args[-1], Sym):
            return [self.packtmp(p, args[-1] if args[-1].e[0] != "MULTI" else Sym(args[-1].e))]
        if f.builtin and f.builtin not in ("unpack", "select") and any(isinstance(x, Sym) for x in args) and \
                all(isinstance(x, Sym) or x is None or isinstance(x, (bool, int, float, bytes)) for x in args):
            ce = ("call", ("g", f.builtin), [to_ir(x) for x in args])
            if want == 0:
                self.emit(p, ("expr", ce)); return []
            if want == -1:
                return [Sym(ce)]
            t = self.newtmp()
            self.emit(p, ("asg", [("r", t)], [ce]))
            return [Sym(("r", t))]
        if len(args) == 1 and isinstance(args[0], Sym) and args[0].e[0] in ("call", "va", "MULTI"):
            return [self.packtmp(p, args[0])]
        if len(args) == 1 and isinstance(args[0], Sym) and args[0].e[0] == "r":
            # pack of a single materialised call result
            return [self.packtmp(p, args[0])]
        return [UNKNOWN]
    return _orig_call(self, p, e, want)


PEval.call = _call
_orig_expr = PEval.expr


def _expr(self, p, e):
    if e["type"] == "__SYMVAL":
        return e["val"]
    return _orig_expr(self, p, e)


PEval.expr = _expr

_orig_assign = PEval.assign


def _is_pred(v):
    return isinstance(v, Obj) and v.kind == "ufn" and str(v.name).startswith("__pred_")


def _assign(self, p, targets, vals):
    fs = getattr(self.m, "frame_slot", None)
    if fs and len(targets) == 1 and targets[0]["type"] == "AstExprIndexExpr":
        b = unparen(targets[0]["expr"])
        if b["type"] == "AstExprLocal" and b["local"]["name"] == self.m.tjnames[fs - 1]:
            return None
    vals = [self.assign_hook.func_to_closure(self, p, v) if isinstance(v, Func) and self.lvalue_is_reg(p, t) else v
            for t, v in zip(targets, vals)] + list(vals[len(targets):])
    # opaque-predicate functions living in registers: track them out of band
    keep_t, keep_v = [], []
    ro = None
    for i, t in enumerate(targets):
        v = vals[i] if i < len(vals) else None
        lv = None
        if t["type"] == "AstExprIndexExpr":
            try:
                lv = self.lvalue(p, t)
            except PEvalError:
                lv = None
        if lv is not None and lv[0] == "ir" and lv[1][0] == "r":
            if ro is None:
                ro = dict(p.env.get("__regobj__") or {})
            if _is_pred(v):
                ro[lv[1][1]] = v
                continue
            ro.pop(lv[1][1], None)
        keep_t.append(t); keep_v.append(v)
    if ro is not None:
        p.env["__regobj__"] = ro
    if len(keep_t) != len(targets):
        if not keep_t:
            return None
        keep_v += list(vals[len(targets):])
        return _orig_assign(self, p, keep_t, keep_v)
    return _orig_assign(self, p, targets, vals)


def _lvalue_is_reg(self, p, t):
    tt = t["type"]
    return tt in ("AstExprIndexExpr",)


PEval.assign = _assign
PEval.lvalue_is_reg = _lvalue_is_reg

_orig_binop = PEval.binop


def _binop(self, p, op, a, b):
    if isinstance(a, Obj) and a.kind == "mret": a = Sym(to_ir(a))
    if isinstance(b, Obj) and b.kind == "mret": b = Sym(to_ir(b))
    for x, y in ((a, b), (b, a)):
        if isinstance(x, Obj) and x.kind == "mcount" and isinstance(y, (int, float)) and op == "+":
            return Obj("top", base=y, expr=("unpack", x.pack))
    if isinstance(a, Obj) and a.kind == "top" and isinstance(b, (int, float)) and op in ("+", "-"):
        return Obj("top", base=a.base + (b if op == "+" else -b), expr=a.expr)
    for x, y in ((a, b), (b, a)):
        if isinstance(x, Obj) and x.kind == "vacount" and isinstance(y, (int, float)) and not isinstance(y, bool) and op == "+":
            return Obj("top", base=y, expr=("va",))
    if isinstance(a, Obj) and a.kind == "vacount" or isinstance(b, Obj) and b.kind == "vacount":
        return UNKNOWN
    return _orig_binop(self, p, op, a, b)


PEval.binop = _binop

_orig_index = PEval.index


def _index(self, p, base, key):
    if isinstance(base, Obj) and base.kind == "mret":
        base = Sym(to_ir(base))
    ro = p.env.get("__regobj__") if p is not None and hasattr(p, "env") else None
    if ro:
        r = _orig_index(self, p, base, key)
        if isinstance(r, Sym) and r.e[0] == "r" and r.e[1] in ro:
            return ro[r.e[1]]
        return r
    if isinstance(base, Obj) and base.kind == "ufn" and (isinstance(key, (int, float, bytes)) and not isinstance(key, bool)):
        D = self.assign_hook
        ck = (base.name, "idx2", key)
        if ck not in D.ucache:
            kl = ("HEX'%s'" % key.hex()) if isinstance(key, bytes) else repr(key)
            r = D.o.cmd("D_idxfn(%r,%s)" % (base.name, kl))
            D.ucache[ck] = r[-1] if r else "E"
        line = D.ucache[ck]
        if line.startswith("V "):
            return decode_val(line[2:])[1]
        if line.startswith("F "):
            _, nm, bi = line.split(" ", 2)
            return Obj("ufn", name=nm, builtin=None if bi == "-" else bi)
        if line.startswith("T "):
            return Obj("ufn", name=line[2:].strip(), builtin=None)
    return _orig_index(self, p, base, key)


PEval.index = _index


# ------------------------------------------------------------------ IR -> Lua
class FIR:
    pass


class ForkCall(Exception):
    def __init__(self, key, cond):
        self.key, self.cond = key, cond


class FetchStop(Exception):
    def __init__(self, pc, frame):
        self.pc, self.frame = pc, frame


_orig_run_block = PEval.run_block


def _run_block(self, pc, slots_info, env0, make_block):
    self.v8_fetched = False
    if not self.m.v8:
        return _orig_run_block(self, pc, slots_info, env0, make_block)
    self.blockpc = pc
    self.slots = slots_info
    self.fetch_result = slots_info
    self.make_block = make_block
    env = dict(env0)
    env[self.m.pc] = pc
    blk = make_block()
    self.leaves = []
    self.paths = [Path([[self.m.blockstmts, 0]], env, blk)]
    self.steps = 0
    while self.paths:
        p = self.paths.pop()
        self.run_path(p)
    return blk, self.leaves


PEval.run_block = _run_block
_orig_run_path = PEval.run_path


def _run_path(self, p):
    if not self.m.v8:
        return _orig_run_path(self, p)
    D = self.assign_hook
    D.curpath = p
    while True:
        self.steps += 1
        if self.steps > 200000:
            raise PEvalError("step limit")
        if not p.frames:
            nxt = p.env[self.m.pc]
            if not isinstance(nxt, (int, float)):
                raise PEvalError("symbolic pc")
            tops = {k: v for k, v in p.env.items() if isinstance(v, Obj) and v.kind == "top"}
            if p.env.get("__regobj__"): tops["__regobj__"] = p.env["__regobj__"]
            fr = D.frame(p, {self.m.tzname: True})
            self.leaves.append((p.blk, ("next", int(nxt), tops, fr, list(getattr(p, "hist", [])))))
            return
        fr = p.frames[-1]
        stmts, i = fr[0], fr[1]
        if i >= len(stmts):
            p.frames.pop()
            if len(fr) > 2:
                if self.loop_next(p, fr):
                    continue
            continue
        fr[1] = i + 1
        try:
            r = self.stmt(p, stmts[i])
        except FetchStop as fs:
            tops = {k: v for k, v in p.env.items() if isinstance(v, Obj) and v.kind == "top"}
            if p.env.get("__regobj__"): tops["__regobj__"] = p.env["__regobj__"]
            self.leaves.append((p.blk, ("next", fs.pc, tops, fs.frame, list(getattr(p, "hist", [])))))
            return
        except ForkCall as fc:
            # re-run this statement on two paths with the runtime test forced each way
            fr[1] = i
            bt, bf = self.make_block(), self.make_block()
            p.blk.term = ("cgoto", to_ir(fc.cond), bt.X, bf.X)
            p.blk.succ = [bt.X, bf.X]
            for blk, val in ((bf, False), (bt, True)):
                q = Path([list(f) for f in p.frames], self.copy_env(p.env), blk)
                q.forced = dict(getattr(p, "forced", {}))
                q.hist = list(getattr(p, "hist", []))
                q.forced[fc.key] = val
                self.paths.append(q)
            return
        except PEvalError as ex:
            if "@" not in str(ex):
                raise PEvalError("%s @%s" % (ex, stmts[i]["location"]))
            raise
        if r == "return":
            return
        if r == "break":
            while p.frames and len(p.frames[-1]) <= 2:
                p.frames.pop()
            if p.frames:
                p.frames.pop()
            else:
                # break out of the interpreter loop: function returns nothing
                self.leaves.append((p.blk, ("ret",)))
                return
            continue
        if r == "forked":
            return


PEval.run_path = _run_path
_orig_fork = PEval.fork


def _fork(self, p, c, s):
    n0 = len(self.paths)
    r = _orig_fork(self, p, c, s)
    for q in self.paths[n0:]:
        q.hist = list(getattr(p, "hist", []))
        q.forced = dict(getattr(p, "forced", {}))
    return r


PEval.fork = _fork


def unpack_packs(f):
    """T = pack(call) whose only uses are T[1..n]  ->  T_1, ..., T_n = call"""
    uses = collections.defaultdict(list)
    defs = {}
    for X, b in f.blocks.items():
        for i, s in enumerate(b.stmts):
            if s[0] == "asg" and len(s[1]) == 1 and s[1][0][0] == "r" and len(s[2]) == 1 and s[2][0][0] == "pack" \
               and len(s[2][0][1]) == 1 and s[2][0][1][0][0] in ("call", "mcall"):
                defs[s[1][0][1]] = (X, i)
        stmts = b.stmts + ([("expr", b.term[1])] if b.term and b.term[0] == "cgoto" else [])
        for s in stmts:
            for n in iter_exprs(s):
                if n[0] == "idx" and n[1][0] == "r" and n[2][0] == "k" and isinstance(n[2][1], int) and not isinstance(n[2][1], bool):
                    uses[n[1][1]].append(("i", n[2][1]))
                elif n[0] == "r":
                    uses[n[1]].append(("r",))
    for T, (X, i) in defs.items():
        u = uses.get(T, [])
        idx = [x[1] for x in u if x[0] == "i"]
        plain = sum(1 for x in u if x[0] == "r")
        if not idx or plain - 1 != len(idx) or max(idx) > 16:
            continue
        n = max(idx)
        b = f.blocks[X]
        call = b.stmts[i][2][0][1][0]
        b.stmts[i] = ("asg", [("r", "%s_%d" % (T, k)) for k in range(1, n + 1)], [call])
        rep = lambda nd: ("r", "%s_%d" % (T, nd[2][1])) if nd[0] == "idx" and nd[1] == ("r", T) and nd[2][0] == "k" and isinstance(nd[2][1], int) else None
        for bb in f.blocks.values():
            bb.stmts = [passes.rw_stmt(x, rep) for x in bb.stmts]
            if bb.term and bb.term[0] == "cgoto":
                bb.term = ("cgoto", passes.rw_expr(bb.term[1], rep), bb.term[2], bb.term[3])


def to_fir(st):
    f = FIR()
    f.fid = st.pid
    f.entry = 1000
    f.blocks = st.blocks
    for b in list(f.blocks.values()):
        for y in list(b.succ or []):
            if y not in f.blocks:
                nb = IRBlock(y); nb.term = ("ret",); nb.succ = []
                nb.stmts = [("comment", "voltdeob: could not decode block at pc %d" % (y // 1000))]
                f.blocks[y] = nb
    for b in f.blocks.values():
        if b.term is None:
            b.term = ("ret",); b.succ = []
            b.stmts.append(("comment", "decoding stopped here"))
    ent0 = f.blocks[1000]
    ent0.stmts = [("asg", [("r", "R%d" % i)], [("v", "arg%d" % (i + 1))]) for i in range(st.nparams)] + ent0.stmts
    # captured registers become shared variables
    cap = {("r", "R%d" % r): ("v", "C%d_%d" % (st.pid, r)) for r in st.captured}
    for b in f.blocks.values():
        b.stmts = [passes.rw_stmt(s, lambda n: cap.get(n) if n[0] == "r" else None) for s in b.stmts]
        if b.term and b.term[0] == "cgoto":
            b.term = ("cgoto", passes.rw_expr(b.term[1], lambda n: cap.get(n) if n[0] == "r" else None), b.term[2], b.term[3])
    f.params = ["R%d" % i for i in range(st.nparams)]
    f.vararg = st.vararg
    return f


def decompile(path, out=None, log=print):
    D = Devirt(path, log)
    work = [(1, [])]
    done = {}
    errors = []
    while work:
        pid, ups = work.pop(0)
        if pid in done: continue
        try:
            st = D.run_proto(pid, ups)
        except PEvalError as e:
            if pid in D.opaque:
                errors.append("proto %d: %s" % (pid, e))
                continue
            errors.append("proto %d pc %s: %s" % (pid, getattr(D, "curpc", "?"), e))
            st = D.protos.get(pid)
            if st is None: continue
        done[pid] = st
        for cpid, caps in st.children:
            work.append((cpid, caps))
    funcs = {}
    from decomp import simplify, rename_all, render
    for pid in D.opaque:
        funcs[pid] = {"params": ["arg%d" % (i + 1) for i in range(getattr(D.protos.get(pid), "nparams", 0))],
                      "vararg": True,
                      "body": [("ret", [("call", ("g", "error"),
                               [("k", b"voltdeob: this function runs on Voltfuscator's opaque-handler VM and was not decompiled")])])],
                      "ok": True}
    for pid, st in done.items():
        if pid in D.opaque: continue
        f = to_fir(st)
        passes.remove_unreachable(f)
        unpack_packs(f)
        passes.simplify_cfg(f)
        passes.rename_webs(f)
        simplify(f)
        body, ok = structure.structure_function(f)
        body = finalize.rw_body(body, finalize.sugar_node)
        owned = finalize.collect_owned(body) | {"C%d_%d" % (pid, r) for r in st.captured}
        body = finalize.place_locals(body, owned, finalize.loop_vars(body), getattr(f, "carried", set()))
        body = finalize.merge_local_assign(body)
        body = finalize.fold_tables(body)
        body = finalize.merge_nil_locals(body)
        while body and body[-1] == ("ret", []):
            body = body[:-1]
        funcs[pid] = {"params": ["arg%d" % (i + 1) for i in range(st.nparams)], "vararg": st.vararg, "body": body, "ok": ok}
    finalize.CAPS = {cp: caps for st in done.values() for cp, caps in st.children}
    rename_all(1, funcs)
    hdr = "-- voltdeob: devirtualized Voltfuscator classic VM (inner bytecode)\n"
    if errors:
        hdr += "".join("-- WARNING: %s\n" % e for e in errors)
    src = render(1, funcs, hdr)
    # no-op self assignments left by register cache spills of fused handlers
    src = re.sub(r"(?m)^[ \t]*([A-Za-z_][A-Za-z0-9_]*) = \1[ \t]*\n", "", src)
    if "__setlist(" in src:
        i = src.index("\n", src.rindex("-- voltdeob") if "-- voltdeob" in src[:2000] else 0) + 1
        src = src[:i] + "local function __setlist(t, i, ...) for k = 1, select(\"#\", ...) do t[i + k - 1] = (select(k, ...)) end end\n" + src[i:]
    if out:
        open(out, "w").write(src)
    return src, errors


if __name__ == "__main__":
    src, errors = decompile(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
    print(src[:6000])
    print(errors)
