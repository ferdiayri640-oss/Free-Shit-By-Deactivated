"""Partial evaluator for Voltfuscator classic-VM handlers (7.6 Nyx style).

Interprets the interpreter loop body for one fetched block with concrete operand slots,
turning VM-level effects into IR statements on virtual registers R0..Rn.
"""
import os
import copy, math, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ir as IRM


class PEvalError(Exception):
    pass


# ------------------------------------------------------------------ value kinds
class Obj:
    def __init__(self, kind, **kw):
        self.kind = kind
        self.__dict__.update(kw)

    def __repr__(self):
        return "<%s %s>" % (self.kind, {k: v for k, v in self.__dict__.items() if k != "kind"})


class Sym:
    __slots__ = ("e",)

    def __init__(self, e):
        self.e = e

    def __repr__(self):
        return "Sym(%r)" % (self.e,)


class LTable:
    def __init__(self, d=None):
        self.d = dict(d or {})
        self.meta = None

    def __repr__(self):
        return "LT(%r)" % (self.d,)


class Func:
    def __init__(self, node, env, name=None):
        self.node, self.env, self.name = node, env, name


UNKNOWN = Obj("unknown")


def is_concrete(v):
    return v is None or isinstance(v, (bool, int, float, bytes))


FUNC_HOOK = None


def to_ir(v):
    if isinstance(v, Sym):
        return v.e
    if isinstance(v, Func) and FUNC_HOOK is not None:
        return FUNC_HOOK(v).e
    if isinstance(v, Obj) and v.kind == "mret":
        return ("idx", v.pack, ("k", v.i))
    if isinstance(v, LTable):
        items = []
        n = 1
        rest = dict(v.d)
        while n in rest:
            items.append((None, to_ir(rest.pop(n)))); n += 1
        for k, x in rest.items():
            items.append((to_ir(k), to_ir(x)))
        return ("tbl", items)
    if is_concrete(v):
        if isinstance(v, float) and v.is_integer() and abs(v) < 2 ** 53:
            v = int(v)
        return ("k", v)
    if isinstance(v, Obj) and v.kind == "keysent":
        raise PEvalError("keysent to ir")
    if isinstance(v, Obj) and v.kind == "ufn" and getattr(v, "builtin", None):
        return ("g", v.builtin)
    raise PEvalError("cannot convert %r to IR" % (v,))


def truthy(v):
    return not (v is None or v is False)


def num(v):
    if isinstance(v, float) and v.is_integer() and abs(v) < 2 ** 53:
        return int(v)
    return v


# ------------------------------------------------------------------ IR blocks
class IRBlock:
    def __init__(self, bid):
        self.X = bid
        self.stmts = []
        self.term = None
        self.succ = []


class Path:
    """interpreter state for one control path"""

    def __init__(self, frames, env, blk):
        self.frames = frames     # list of [stmts, idx]
        self.env = env           # dict name -> value (single scope; names unique)
        self.blk = blk


class Done(Exception):
    pass


# ------------------------------------------------------------------ interpreter
class PEval:
    def __init__(self, model, oracle_iface):
        self.m = model           # VM role model (see nyx.py)
        self.o = oracle_iface    # callbacks: const(k, frame), child(k, frame)
        self.tmp = 0

    def newtmp(self):
        self.tmp += 1
        return "T%d_%d" % (self.blockpc, self.tmp)

    # ---------------- entry
    def run_block(self, pc, slots_info, env0, make_block):
        """interpret one fetch+dispatch of the loop body. returns list of (irblock, outcome)"""
        self.blockpc = pc
        self.slots = slots_info
        self.make_block = make_block
        env = dict(env0)
        env[self.m.pc] = pc
        blk = make_block()
        start = blk
        self.leaves = []
        self.paths = [Path([[self.m.loopbody, 0]], env, blk)]
        self.steps = 0
        while self.paths:
            p = self.paths.pop()
            self.run_path(p)
        return start, self.leaves

    def run_path(self, p):
        while True:
            self.steps += 1
            if self.steps > 200000:
                raise PEvalError("step limit")
            if not p.frames:
                # end of loop body: fallthrough to next fetch at pc
                nxt = p.env[self.m.pc]
                if not isinstance(nxt, (int, float)):
                    raise PEvalError("symbolic pc")
                tops = {k: v for k, v in p.env.items() if isinstance(v, Obj) and v.kind == "top"}
                self.leaves.append((p.blk, ("next", int(nxt), tops)))
                return
            fr = p.frames[-1]
            stmts, i = fr[0], fr[1]
            if i >= len(stmts):
                p.frames.pop()
                if len(fr) > 2:
                    # loop frame
                    if self.loop_next(p, fr):
                        continue
                continue
            fr[1] = i + 1
            try:
                r = self.stmt(p, stmts[i])
            except PEvalError as ex:
                if "@" not in str(ex):
                    raise PEvalError("%s @%s" % (ex, stmts[i]["location"]))
                raise
            if r == "return":
                return
            if r == "break":
                # pop until loop frame
                while p.frames and len(p.frames[-1]) <= 2:
                    p.frames.pop()
                if p.frames:
                    p.frames.pop()
                continue
            if r == "forked":
                return

    # loop frames: [body, idx, kind, ...]
    def loop_next(self, p, fr):
        kind = fr[2]
        if kind == "for":
            _, _, _, var, cur, stop, step = fr
            cur = cur + step
            if (step > 0 and cur <= stop) or (step <= 0 and cur >= stop):
                p.env[var] = num(cur)
                p.frames.append([fr[0], 0, "for", var, cur, stop, step])
            return True
        if kind == "forin":
            _, _, _, vars_, items, pos = fr
            pos += 1
            if pos < len(items):
                k, v = items[pos]
                p.env[vars_[0]] = k
                if len(vars_) > 1: p.env[vars_[1]] = v
                p.frames.append([fr[0], 0, "forin", vars_, items, pos])
            return True
        if kind == "while":
            _, _, _, node = fr
            c = self.expr(p, node["condition"])
            if isinstance(c, Sym) or isinstance(c, Obj) and c.kind == "unknown":
                raise PEvalError("symbolic while")
            if truthy(c):
                p.frames.append([fr[0], 0, "while", node])
            return True
        if kind == "repeat":
            _, _, _, node = fr
            c = self.expr(p, node["condition"])
            if isinstance(c, Sym):
                raise PEvalError("symbolic repeat")
            if not truthy(c):
                p.frames.append([fr[0], 0, "repeat", node])
            return True
        return True

    def emit(self, p, s):
        p.blk.stmts.append(s)

    # ---------------- statements
    def stmt(self, p, s):
        t = s["type"]
        env = p.env
        if t == "AstStatLocal":
            vals = self.exprlist(p, s["values"], len(s["vars"]))
            for v, val in zip(s["vars"], vals):
                env[v["name"]] = self.materialize(p, val)
            return None
        if t == "AstStatAssign":
            vals = self.exprlist(p, s["values"], len(s["vars"]), multi_targets=len(s["vars"]))
            self.assign(p, s["vars"], vals)
            return None
        if t == "AstStatCompoundAssign":
            op = IRM.BINOPS[s["op"]]
            cur = self.expr(p, s["var"])
            val = self.binop(p, op, cur, self.expr(p, s["value"]))
            self.assign(p, [s["var"]], [val])
            return None
        if t == "AstStatExpr":
            e = s["expr"]
            if e["type"] == "AstExprCall":
                r = self.call(p, e, want=0)
                return None
            return None
        if t == "AstStatBlock":
            p.frames.append([s["body"], 0])
            return None
        if t == "AstStatIf":
            c = self.expr(p, s["condition"])
            if isinstance(c, Sym):
                return self.fork(p, c, s)
            if isinstance(c, Obj) and c.kind == "unknown":
                raise PEvalError("unknown condition at %s" % s["location"])
            if truthy(c):
                p.frames.append([s["thenbody"]["body"], 0])
            else:
                eb = s.get("elsebody")
                if eb is not None:
                    p.frames.append([[eb] if eb["type"] == "AstStatIf" else eb["body"], 0])
            return None
        if t == "AstStatReturn":
            vals = self.retvals(p, s["list"])
            if vals is not None:
                self.emit(p, ("ret", vals))
                self.leaves.append((p.blk, ("ret",)))
                return "return"
            return "return"
        if t == "AstStatFor":
            a = self.expr(p, s["from"]); b = self.expr(p, s["to"])
            st = self.expr(p, s["step"]) if s.get("step") else 1
            var = s["var"]["name"]
            if not (isinstance(a, (int, float)) and isinstance(st, (int, float))):
                raise PEvalError("symbolic for start/step")
            if not isinstance(b, (int, float)):
                return self.symbolic_for(p, s, a, b, st)
            if (st > 0 and a <= b) or (st <= 0 and a >= b):
                env[var] = num(a)
                p.frames.append([s["body"]["body"], 0, "for", var, a, b, st])
            return None
        if t == "AstStatForIn":
            if len(s["values"]) == 1 and s["values"][0]["type"] == "AstExprCall":
                # ipairs(t) / pairs(t) over a handler table
                a0 = [self.expr(p, a) for a in s["values"][0]["args"]]
                if a0 and isinstance(a0[0], LTable):
                    vals = [a0[0]]
                else:
                    vals = [self.expr(p, v) for v in s["values"]]
            else:
                vals = [self.expr(p, v) for v in s["values"]]
            f = vals[0]
            tbl = vals[1] if len(vals) > 1 else None
            if isinstance(f, LTable) and tbl is None:
                tbl = f
            if not isinstance(tbl, LTable):
                raise PEvalError("for-in over non-table")
            items = sorted([kv for kv in tbl.d.items() if kv[1] is not None], key=lambda kv: (not isinstance(kv[0], (int, float)), kv[0] if isinstance(kv[0], (int, float)) else str(kv[0])))
            vars_ = [v["name"] for v in s["vars"]]
            if items:
                k, v = items[0]
                env[vars_[0]] = k
                if len(vars_) > 1: env[vars_[1]] = v
                p.frames.append([s["body"]["body"], 0, "forin", vars_, items, 0])
            return None
        if t == "AstStatWhile":
            c = self.expr(p, s["condition"])
            if isinstance(c, Sym):
                raise PEvalError("symbolic while")
            if truthy(c):
                p.frames.append([s["body"]["body"], 0, "while", s])
            return None
        if t == "AstStatRepeat":
            p.frames.append([s["body"]["body"], 0, "repeat", s])
            return None
        if t == "AstStatBreak":
            return "break"
        if t == "AstStatLocalFunction":
            env[s["name"]["name"]] = Func(s["func"], None, s["name"]["name"])
            return None
        if t == "AstStatFunction":
            return None
        raise PEvalError("stmt %s" % t)

    def fork(self, p, c, s):
        """symbolic condition: split into two IR blocks"""
        e = c.e
        if e[0] == "bin" and e[1] == "==" and e[2][0] == "call" and e[2][1] in (("g", "typeof"), ("g", "type")) and e[3] == ("k", b"table"):
            # generalized iteration prep: assume plain table (next, t, nil)
            eb = s.get("elsebody")
            if eb is not None:
                p.frames.append([[eb] if eb["type"] == "AstStatIf" else eb["body"], 0])
            return None
        bt, bf = self.make_block(), self.make_block()
        p.blk.term = ("cgoto", to_ir(c), bt.X, bf.X)
        p.blk.succ = [bt.X, bf.X]
        # then path
        pt = Path([list(f) for f in p.frames], self.copy_env(p.env), bt)
        pt.frames.append([s["thenbody"]["body"], 0])
        pf = Path([list(f) for f in p.frames], self.copy_env(p.env), bf)
        eb = s.get("elsebody")
        if eb is not None:
            pf.frames.append([[eb] if eb["type"] == "AstStatIf" else eb["body"], 0])
        self.paths.append(pf)
        self.paths.append(pt)
        return "forked"

    def copy_env(self, env):
        # LTables are mutable state of the handler: copy them per path
        memo = {}
        out = {}
        for k, v in env.items():
            out[k] = self.copy_val(v, memo)
        return out

    def copy_val(self, v, memo):
        if isinstance(v, LTable):
            if id(v) in memo: return memo[id(v)]
            n = LTable()
            memo[id(v)] = n
            n.d = {k: self.copy_val(x, memo) for k, x in v.d.items()}
            n.meta = v.meta
            if hasattr(v, "h"): n.h = v.h
            return n
        return v

    def materialize(self, p, val):
        """bind a VM value to a handler local: snapshot non-trivial expressions into temps"""
        if isinstance(val, Sym):
            e = val.e
            if e[0] in ("k", "fn") or (e[0] == "r" and e[1].startswith("T")) or e[0] == "va":
                return val
            if e[0] == "MULTI":
                return val
            t = self.newtmp()
            self.emit(p, ("asg", [("r", t)], [e]))
            return Sym(("r", t))
        return val

    # ---------------- assignment
    def assign(self, p, targets, vals):
        # evaluate target lvalues first
        lvs = [self.lvalue(p, t) for t in targets]
        ir_t, ir_v = [], []
        for lv, v in zip(lvs, vals):
            if lv[0] == "local":
                p.env[lv[1]] = self.materialize(p, v) if len(lvs) == 1 else v
            elif lv[0] == "ltable":
                k = lv[2]
                if isinstance(k, float) and k.is_integer(): k = int(k)
                if v is None:
                    lv[1].d.pop(k, None)
                else:
                    lv[1].d[k] = v
            elif lv[0] == "ir":
                ir_t.append(lv[1]); ir_v.append(v)
            elif lv[0] == "ignore":
                pass
        if ir_t:
            if len(ir_t) > 1 and len(vals) == len(lvs) and getattr(self, "_multi_call", None) is not None:
                pass
            mc = getattr(self, "_last_multi", None)
            if mc is not None and len(ir_t) > 1 and all(isinstance(v, Obj) and v.kind == "mret" for v in ir_v):
                self.emit(p, ("asg", ir_t, [mc]))
            else:
                exprs = []
                for v in ir_v:
                    if isinstance(v, Obj) and v.kind == "mret":
                        exprs.append(("idx", v.pack, ("k", v.i)))
                    else:
                        exprs.append(to_ir(v))
                self.emit(p, ("asg", ir_t, exprs))
        self._last_multi = None

    def lvalue(self, p, t):
        tt = t["type"]
        if tt == "AstExprLocal":
            return ("local", t["local"]["name"])
        if tt == "AstExprGlobal":
            return ("ignore",)
        if tt in ("AstExprIndexExpr", "AstExprIndexName"):
            base = self.expr(p, t["expr"])
            key = self.expr(p, t["index"]) if tt == "AstExprIndexExpr" else t["index"].encode()
            return self.index_lv(p, base, key)
        raise PEvalError("lvalue %s" % tt)

    def index_lv(self, p, base, key):
        if isinstance(base, Obj):
            k = base.kind
            if k == "regs":
                return ("ir", self.reg(key, base.off))
            if k == "regfile" and isinstance(key, Obj) and key.kind == "ridx":
                return ("ir", self.reg(key.n, 1))
            if k == "regfile" and isinstance(key, (int, float)) and key < 0:
                return ("ignore",)
            if k == "celltab":
                if isinstance(key, Obj) and key.kind == "keysent":
                    return ("ir", ("v", self.m.upname(key.i)))
            if k == "upcell":
                # pH[1] = v  (closed cell assignment) -> upvalue
                return ("ir", ("v", self.m.upname(base.i)))
            if k == "env":
                return ("ir", self.global_ir(key))
            if k in ("varargs",):
                return ("ignore",)
        if isinstance(base, LTable):
            if isinstance(key, Sym) and key.e[0] == "k":
                key = key.e[1]
            return ("ltable", base, key if not isinstance(key, Sym) else self.symkey(key))
        if isinstance(base, Sym):
            return ("ir", ("idx", base.e, to_ir(key)))
        raise PEvalError("index_lv on %r[%r]" % (base, key))

    def symkey(self, k):
        raise PEvalError("symbolic key into handler table")

    def reg(self, key, off):
        if not isinstance(key, (int, float)):
            raise PEvalError("symbolic register index %r" % (key,))
        n = int(key) - off
        return ("r", "R%d" % n)

    def global_ir(self, key):
        if isinstance(key, Sym) and key.e[0] == "k":
            key = key.e[1]
        if isinstance(key, bytes) and IRM.is_name(key):
            return ("g", key.decode())
        return ("idx", ("ENV",), to_ir(key))

    # ---------------- expressions
    def exprlist(self, p, exprs, want, multi_targets=None):
        out = []
        self._last_multi = None
        for i, e in enumerate(exprs):
            last = i == len(exprs) - 1
            if last and e["type"] == "AstExprCall" and want > len(exprs):
                r = self.call(p, e, want=want - len(exprs) + 1)
                out += r
            elif last and e["type"] == "AstExprVarargs":
                raise PEvalError("varargs in handler")
            else:
                if e["type"] == "AstExprCall":
                    r = self.call(p, e, want=1)
                    out.append(r[0] if r else None)
                else:
                    out.append(self.expr(p, e))
        while len(out) < want:
            out.append(None)
        return out[:max(want, len(exprs))] if want else out

    def expr(self, p, e):
        t = e["type"]
        env = p.env
        if t == "AstExprGroup":
            return self.expr(p, e["expr"])
        if t == "AstExprConstantNumber":
            return num(e["value"])
        if t == "AstExprConstantString":
            return IRM.sbytes(e["value"])
        if t == "AstExprConstantBool":
            return e["value"]
        if t == "AstExprConstantNil":
            return None
        if t == "AstExprLocal":
            n = e["local"]["name"]
            if n in env:
                return env[n]
            g = getattr(self.m, "globals_", {}).get(n)
            if g is not None:
                return g
            return UNKNOWN
        if t == "AstExprGlobal":
            return UNKNOWN
        if t == "AstExprVarargs":
            return UNKNOWN
        if t in ("AstExprIndexExpr", "AstExprIndexName"):
            base = self.expr(p, e["expr"])
            key = self.expr(p, e["index"]) if t == "AstExprIndexExpr" else e["index"].encode()
            return self.index(p, base, key)
        if t == "AstExprCall":
            r = self.call(p, e, want=1)
            return r[0] if r else None
        if t == "AstExprBinary":
            op = IRM.BINOPS[e["op"]]
            if op in ("and", "or"):
                a = self.expr(p, e["left"])
                if isinstance(a, Sym):
                    b = self.expr(p, e["right"])
                    return Sym(("bin", op, a.e, to_ir(b)))
                if op == "and":
                    return self.expr(p, e["right"]) if truthy(a) else a
                return a if truthy(a) else self.expr(p, e["right"])
            a = self.expr(p, e["left"]); b = self.expr(p, e["right"])
            return self.binop(p, op, a, b)
        if t == "AstExprUnary":
            a = self.expr(p, e["expr"])
            op = IRM.UNOPS[e["op"]]
            if isinstance(a, Sym):
                return Sym(("un", op, a.e))
            if op == "not":
                if isinstance(a, Obj) and a.kind == "unknown": return UNKNOWN
                return not truthy(a)
            if op == "-" and isinstance(a, (int, float)):
                return -a
            if op == "#":
                if isinstance(a, bytes): return len(a)
                if isinstance(a, LTable):
                    n = 0
                    while (n + 1) in a.d and a.d[n + 1] is not None: n += 1
                    return n
                if isinstance(a, Obj) and a.kind == "children":
                    return UNKNOWN
            return UNKNOWN
        if t == "AstExprTable":
            tb = LTable()
            n = 0
            for it in e["items"]:
                if it["kind"] == "item":
                    n += 1
                    tb.d[n] = self.expr(p, it["value"])
                elif it["kind"] == "record":
                    tb.d[IRM.sbytes(it["key"]["value"])] = self.expr(p, it["value"])
                else:
                    tb.d[self.expr(p, it["key"])] = self.expr(p, it["value"])
            return tb
        if t == "AstExprFunction":
            return Func(e, p.env)
        if t == "AstExprIfElse":
            c = self.expr(p, e["condition"])
            if isinstance(c, Sym):
                return Sym(("ifx", c.e, to_ir(self.expr(p, e["trueExpr"])), to_ir(self.expr(p, e["falseExpr"]))))
            return self.expr(p, e["trueExpr"] if truthy(c) else e["falseExpr"])
        if t == "AstExprTypeAssertion":
            return self.expr(p, e["expr"])
        raise PEvalError("expr %s" % t)

    def binop(self, p, op, a, b):
        if isinstance(a, Sym) or isinstance(b, Sym):
            if isinstance(a, Obj) or isinstance(b, Obj):
                o = a if isinstance(a, Obj) else b
                if o.kind == "unknown":
                    raise PEvalError("comparison with unresolved value")
                if op in ("==", "~="):
                    return Sym(("k", op == "~="))
                raise PEvalError("binop sym/obj %r %s %r" % (a, op, b))
            return Sym(("bin", op, to_ir(a), to_ir(b)))
        if isinstance(a, Obj) or isinstance(b, Obj) or isinstance(a, (LTable, Func)) or isinstance(b, (LTable, Func)):
            if op == "==": return a is b
            if op == "~=": return a is not b
            return UNKNOWN
        try:
            if op == "+": return num(a + b)
            if op == "-": return num(a - b)
            if op == "*": return num(a * b)
            if op == "/": return num(a / b)
            if op == "//": return num(math.floor(a / b))
            if op == "%":
                r = a - math.floor(a / b) * b
                return num(r)
            if op == "^": return num(float(a) ** b)
            if op == "..":
                def s(x): return x if isinstance(x, bytes) else IRM.lua_num(x).encode()
                return s(a) + s(b)
            if op == "==": return a == b and type(a) is type(b) or (isinstance(a, (int, float)) and isinstance(b, (int, float)) and a == b)
            if op == "~=": return not (a == b and type(a) is type(b) or (isinstance(a, (int, float)) and isinstance(b, (int, float)) and a == b))
            if op == "<": return a < b
            if op == "<=": return a <= b
            if op == ">": return a > b
            if op == ">=": return a >= b
        except TypeError:
            return UNKNOWN
        raise PEvalError("binop %s" % op)

    def index(self, p, base, key):
        if isinstance(base, Obj):
            k = base.kind
            if k == "regs":
                return Sym(self.reg(key, base.off))
            if k == "regidx":
                return Obj("ridx", n=key)
            if k == "regfile":
                if isinstance(key, Obj) and key.kind == "ridx":
                    return Sym(self.reg(key.n, 1))
                raise PEvalError("regfile index")
            if k == "consts":
                return self.m.const(self, p, key)
            if k == "upvals":
                if not isinstance(key, (int, float)): raise PEvalError("sym upval idx")
                return Obj("upcell", i=int(key))
            if k == "upcell":
                if getattr(self.m, "upcell_direct", False):
                    if key == 1: return Sym(("v", self.m.upname(base.i)))
                    return UNKNOWN
                if key == 2: return Obj("keysent", i=base.i)
                if key == 1: return Obj("celltab", i=base.i)
                return UNKNOWN
            if k == "celltab":
                if isinstance(key, Obj) and key.kind == "keysent":
                    return Sym(("v", self.m.upname(key.i)))
                return UNKNOWN
            if k == "env":
                return Sym(self.global_ir(key))
            if k == "children":
                return self.m.child(self, p, key)
            if k == "childinfo8":
                if key == 1: return Obj("childdesc", pid=base.pid)
                if key == 2: return Obj("upbuilder", ups=base.ups)
                return UNKNOWN
            if k == "fres" or k == "handle":
                return UNKNOWN
            if k == "childinfo":
                if key == 1: return Obj("childdesc", pid=base.pid)
                if key == 2: return base.ups
                return UNKNOWN
            if k == "slots":
                if isinstance(key, (int, float)):
                    return self.slots["slots"].get(int(key))
                raise PEvalError("sym slot")
            if k == "varargs":
                if isinstance(key, (int, float)):
                    return Sym(("paren", ("call", ("g", "select"), [("k", int(key)), ("va",)])))
                return UNKNOWN
            if k == "unknown":
                return UNKNOWN
            if k == "mpack":
                if key == b"n":
                    return Obj("mcount", pack=base.pack)
                if isinstance(key, (int, float)):
                    return Obj("mret", pack=base.pack, i=int(key))
                return UNKNOWN
            return UNKNOWN
        if isinstance(base, LTable):
            if isinstance(key, Sym) and key.e[0] == "k":
                key = key.e[1]
            if isinstance(key, Sym):
                raise PEvalError("sym key in table")
            v = base.d.get(key)
            if isinstance(key, float) and key.is_integer():
                v = base.d.get(int(key), v)
            return v
        if isinstance(base, Sym):
            return Sym(("idx", base.e, to_ir(key)))
        if base is None:
            raise PEvalError("index nil")
        return UNKNOWN

    # ---------------- calls
    def call(self, p, e, want=1):
        f = self.expr(p, e["func"])
        if e.get("self"):
            raise PEvalError("method call in handler")
        # role: register range unpack  F(REGS, a, b)
        args_nodes = e["args"]
        if isinstance(f, Func):
            fn = f.node
            # closure that wraps a call to the VM entry -> CLOSURE
            clo = self.m.closure_shape(self, p, fn, f)
            if clo is not None:
                return [clo]
            args = [self.expr(p, a) for a in args_nodes]
            return self.call_func(p, f, args, want)
        args = []
        for i, a in enumerate(args_nodes):
            if i == len(args_nodes) - 1 and a["type"] == "AstExprCall":
                v = self.call(p, a, want=-1)
                args += v if isinstance(v, list) else [v]
            else:
                args.append(self.expr(p, a))
        if args and isinstance(args[0], Obj) and args[0].kind in ("regs",) and len(args) == 3:
            return [self.regrange(p, args[0], args[1], args[2])]
        if isinstance(f, Obj) and f.kind == "unpackfn":
            return [self.regrange(p, args[0], args[1], args[2])] if args and isinstance(args[0], Obj) and args[0].kind == "regs" else [Sym(("MULTI", [to_ir(a) for a in args]))]
        if isinstance(f, Obj) and f.kind == "packfn" or (isinstance(f, Obj) and f.kind == "unknown" and len(args) == 1 and isinstance(args[0], Sym) and args[0].e[0] in ("call", "va", "MULTI")):
            pk = self.packtmp(p, args[0])
            return [pk]
        if isinstance(f, Obj) and f.kind == "errorfn":
            raise PEvalError("handler raised error")
        if isinstance(f, Sym):
            # VM-level call
            irargs = []
            for a in args:
                if isinstance(a, Obj) and a.kind == "mret":
                    irargs.append(("idx", a.pack, ("k", a.i)))
                elif isinstance(a, Sym) and a.e[0] == "MULTI":
                    irargs.extend(a.e[1])
                else:
                    irargs.append(to_ir(a))
            ce = ("call", f.e, irargs)
            if want == 0:
                self.emit(p, ("expr", ce))
                return []
            if want == 1:
                t = self.newtmp()
                self.emit(p, ("asg", [("r", t)], [ce]))
                return [Sym(("r", t))]
            if want == -1:
                return [Sym(ce)]
            # multiple results: materialize into a pack
            t = self.newtmp()
            self.emit(p, ("asg", [("r", t)], [("pack", [ce])]))
            return [Obj("mret", pack=("r", t), i=i + 1) for i in range(want)]
        # unknown helper with concrete args -> try builtins
        if isinstance(f, Obj) and f.kind == "builtin":
            return [f.fn(*args)]
        return [UNKNOWN]

    def packtmp(self, p, v):
        t = self.newtmp()
        e = v.e
        self.emit(p, ("asg", [("r", t)], [("pack", [e])]))
        return Obj("mpack", pack=("r", t))

    def regrange(self, p, regs, a, b):
        if isinstance(b, Obj) and b.kind == "top":
            out = []
            for i in range(int(a), int(b.base) + 1):
                out.append(("r", "R%d" % (i - regs.off)))
            out.append(b.expr)
            return Sym(("MULTI", out))
        if not (isinstance(a, (int, float)) and isinstance(b, (int, float))):
            raise PEvalError("symbolic register range")
        return Sym(("MULTI", [("r", "R%d" % (i - regs.off)) for i in range(int(a), int(b) + 1)]))

    def call_func(self, p, f, args, want):
        """inline-interpret a local helper function (straight-line + concrete control)"""
        fn = f.node
        sub = PEval(self.m, self.o)
        sub.tmp = self.tmp
        sub.blockpc = self.blockpc
        sub.slots = self.slots
        sub.make_block = self.make_block
        env = p.env  # helpers share upvalue state with the handler scope (same names)
        saved = {}
        for i, a in enumerate(fn["args"]):
            saved[a["name"]] = env.get(a["name"], "__none__")
            env[a["name"]] = args[i] if i < len(args) else None
        result = []
        sp = Path([[fn["body"]["body"], 0]], env, p.blk)
        sub.leaves = []
        sub.paths = []
        sub.steps = 0
        ret = sub.run_helper(sp)
        self.tmp = sub.tmp
        p.blk = sp.blk
        for k, v in saved.items():
            if v == "__none__": env.pop(k, None)
            else: env[k] = v
        return ret

    def run_helper(self, p):
        while p.frames:
            fr = p.frames[-1]
            stmts, i = fr[0], fr[1]
            if i >= len(stmts):
                p.frames.pop()
                if len(fr) > 2:
                    self.loop_next(p, fr)
                continue
            fr[1] = i + 1
            s = stmts[i]
            if s["type"] == "AstStatReturn":
                return [self.expr(p, x) for x in s["list"]]
            r = self.stmt(p, s)
            if r == "forked":
                raise PEvalError("fork inside helper")
            if r == "break":
                while p.frames and len(p.frames[-1]) <= 2:
                    p.frames.pop()
                if p.frames: p.frames.pop()
        return []

    def retvals(self, p, lst):
        out = []
        for i, e in enumerate(lst):
            if e["type"] == "AstExprCall":
                v = self.call(p, e, want=-1 if i == len(lst) - 1 else 1)
                for x in v:
                    if isinstance(x, Sym) and x.e[0] == "MULTI":
                        out += x.e[1]
                    elif isinstance(x, Obj) and x.kind == "mret":
                        out.append(("idx", x.pack, ("k", x.i)))
                    else:
                        out.append(to_ir(x))
            else:
                v = self.expr(p, e)
                if isinstance(v, Sym) and v.e[0] == "MULTI":
                    out += v.e[1]
                else:
                    out.append(to_ir(v))
        return out

    def symbolic_for(self, p, s, a, b, st):
        """for i = a, <symbolic> do REG[base + i] = T[i] end   (multret store)"""
        body = s["body"]["body"]
        if isinstance(b, Obj) and b.kind == "mcount" and len(body) == 1 and body[0]["type"] == "AstStatAssign":
            tgt = body[0]["vars"][0]
            var = s["var"]["name"]
            p.env[var] = 0
            lv0 = self.lvalue(p, tgt)
            p.env[var] = 1
            lv1 = self.lvalue(p, tgt)
            if lv0[0] == "ir" and lv1[0] == "ir":
                base = int(lv0[1][1][1:])  # R index for i=0
                p.env["__mret__"] = (b.pack, base)
                p.env.pop(var, None)
                return None
        if isinstance(b, Obj) and b.kind == "vacount":
            # VARARG multret: for i=1,n do REG[a+i] = VA[i] end
            tgt = body[0]["vars"][0] if body and body[0]["type"] == "AstStatAssign" else None
            var = s["var"]["name"]
            if tgt is not None:
                p.env[var] = 0
                lv0 = self.lvalue(p, tgt)
                p.env.pop(var, None)
                if lv0[0] == "ir":
                    base = int(lv0[1][1][1:])
                    t = self.newtmp()
                    self.emit(p, ("asg", [("r", t)], [("pack", [("va",)])]))
                    p.env["__mret__"] = (("r", t), base)
                    return None
        if isinstance(b, Obj) and b.kind == "top" and len(body) == 1 and body[0]["type"] == "AstStatAssign" and isinstance(a, (int, float)):
            # SETLIST with multret tail: fixed part element-wise, rest via helper
            var = s["var"]["name"]
            n = int(b.base)
            for i in range(int(a), n + 1):
                p.env[var] = i
                self.stmt(p, body[0])
            p.env[var] = n + 1
            lv = self.lvalue(p, body[0]["vars"][0])
            p.env.pop(var, None)
            if lv[0] == "ir" and lv[1][0] == "idx":
                self.emit(p, ("expr", ("call", ("g", "__setlist"), [lv[1][1], lv[1][2], b.expr])))
                return None
        raise PEvalError("symbolic for loop at %s" % s["location"])
