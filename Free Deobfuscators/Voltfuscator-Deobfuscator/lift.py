"""Lift Voltfuscator 7.7+ flattened state-machine blocks into per-function IR CFGs."""
import sys, collections
from astutil import *
from cff import CFF, unparen
import ir


def decode_val(s):
    t = s[0]
    if t == "s": return ("k", bytes.fromhex(s[1:]))
    if t == "n":
        r = s[1:]
        if r == "nan": return ("k", float("nan"))
        if r == "inf": return ("k", float("inf"))
        if r == "-inf": return ("k", float("-inf"))
        return ("k", ir.num(float(r)))
    if t == "b": return ("k", s[1:] == "true")
    if t == "x": return ("k", None)
    return ("raw", "--[[undecodable %s]]" % s)


class Func:
    def __init__(self, fid, kind):
        self.fid = fid            # entry block id
        self.kind = kind          # ("fixed", n) | ("vararg", 0)
        self.blocks = {}          # X -> Block
        self.order = []
        self.upnames = None       # list of names for yF[i]
        self.children = []


class Block:
    def __init__(self, X):
        self.X = X
        self.stmts = []
        self.term = None          # ('goto', Y) | ('cgoto', cond, Y, Z) | ('ret',) | None(fallthrough-less)
        self.succ = []


class BlockCtx:
    def __init__(self, L, X):
        self.L, self.X = L, X
        self.yW_assigned = False
        self.c = L.c

    def local(self, name):
        c = self.c
        if name == c.yW:
            return ("r", name) if self.yW_assigned else ("k", self.X)
        if name == c.yh: return ("ARGS",)
        if name == c.yF: return ("UPS",)
        if name == c.yL: return ("YL",)
        if name == c.yt: return ("k", ir.num(c.ytof.get(self.X, 0)))
        if name in self.L.regs:
            return ("r", name)
        if name in self.L.role:
            return ("ROLE", self.L.role[name])
        return ("v", name)

    def declare(self, name):
        return name

    def target(self, e):
        if e["type"] == "AstExprLocal" and e["local"]["name"] == self.c.yW:
            return ("r", self.c.yW)
        return ir.from_json(e, self)

    def raw(self, e):
        return ("raw", self.c.src.text(e).decode("latin1"))

    def rawtext(self, s):
        return self.c.src.text(s).decode("latin1")

    def index_hook(self, e):
        c = self.c
        base = unparen(e["expr"])
        idx = unparen(e["index"])
        if base["type"] == "AstExprLocal":
            bn = base["local"]["name"]
            if bn == c.HA and idx["type"] == "AstExprConstantNumber":
                i = int(idx["value"])
                return ("HA", i)
            if bn == self.L.wU:
                # wU[yF[i]] or wU[r]
                if idx["type"] == "AstExprIndexExpr" and unparen(idx["expr"])["type"] == "AstExprLocal" and \
                   unparen(idx["expr"])["local"]["name"] == c.yF and idx["index"]["type"] == "AstExprConstantNumber":
                    return ("up", int(idx["index"]["value"]))
                inner = ir.from_json(idx, self)
                return ("box", inner)
            if bn == c.yh and idx["type"] == "AstExprConstantNumber":
                return ("arg", int(idx["value"]))
            if bn == self.L.spill and idx["type"] == "AstExprConstantNumber":
                return ("r", "%s_%d" % (bn, int(idx["value"])))
        return None

    def call_hook(self, e):
        c = self.c
        f = unparen(e["func"])
        if getattr(c, "wrapmode", False) and f["type"] != "AstExprLocal":
            cc = c.const_call(e)
            if cc is not None:
                v = c.consts.get((self.X, int(cc[0]), int(cc[1])))
                return decode_val(v) if v else ("raw", "CONST(%r)" % (cc,))
            return None
        if getattr(c, "flavor", None) == "old" and f["type"] != "AstExprLocal":
            cc = c.const_call(e)
            if cc is not None:
                v = c.consts.get((self.X, format(cc[0], ".17g"), format(cc[1], ".17g")))
                return decode_val(v) if v else ("raw", "CONST(%r)" % (cc,))
            return None
        if f["type"] != "AstExprLocal":
            return None
        fn = f["local"]["name"]
        args = e["args"]
        if fn == c.NA and len(args) == 3:
            from cff_old import numval
            a, b = numval(args[0]), numval(args[1])
            if a is None or b is None:
                return None
            a, b = int(a), int(b)
            v = c.consts.get((self.X, a, b))
            if v is None:
                return ("raw", "NA(%d,%d)" % (a, b))
            return decode_val(v)
        r = self.L.helper.get(fn)
        if r == "boxnew":
            return ("BOXNEW",)
        if r == "boxfree":
            return ("BOXFREE", [ir.from_json(a, self) for a in args])
        if r == "pack":
            return ("pack", [ir.from_json(a, self) for a in args])
        if fn in c.builders and getattr(c, "builder_locs", {}).get(fn, f["local"]["location"]) == f["local"]["location"]:
            i = self.L.c.ha_index(args[0])
            if getattr(c, "flavor", None) == "old":
                from cff_old import numval
                i = numval(args[0])
            caps = []
            if len(args) > 1:
                t = unparen(args[1])
                if t["type"] == "AstExprTable":
                    for it in t["items"]:
                        caps.append(ir.from_json(it["value"], self))
                elif t["type"] == "AstExprLocal" and self.L.helper.get(t["local"]["name"]) == "emptyargs":
                    pass
                else:
                    caps.append(("raw", "caps?"))
            ent = c.entrymap.get(i)
            return ("closure", ent, c.builders[fn], caps)
        return None


class Lifter:
    def __init__(self, path, cls=None):
        self.c = c = (cls or CFF)(path)
        self.out, self.err, self.ended = c.oracle()
        if not c.ytof:
            raise Exception("oracle failed: %s %s" % (self.ended, self.err[-500:]))
        self.identify_helpers()
        # registers = locals declared at top of executor
        self.regs = set()
        for st in c.ex["body"]["body"][:c.wi]:
            if st["type"] == "AstStatLocal" and not st["values"]:
                for v in st["vars"]:
                    if v["name"] != c.yt:
                        self.regs.add(v["name"])
        self.regs.add(c.yW)
        # register spill table: `local Mh = {}` declared in the executor prologue
        self.spill = None
        for st in c.ex["body"]["body"][:c.wi]:
            if st["type"] == "AstStatLocal" and len(st["vars"]) == 1 and len(st["values"]) == 1 and \
               st["values"][0]["type"] == "AstExprTable" and not st["values"][0]["items"]:
                self.spill = st["vars"][0]["name"]

    def identify_helpers(self):
        c = self.c
        self.helper = {}
        self.role = {}
        for name, r in c.roles.items():
            if r == "ENV": self.role[name] = "ENV"
            elif r in ("select", "getmetatable", "setmetatable", "newproxy", "unpack"): self.role[name] = r
            elif r == "?function": self.role[name] = "unpack"   # wrapped unpack
            elif r == "?table": self.role[name] = "MAINARGS"
        for name, v in c.multi.items():
            if v["type"] == "AstExprTable" and not v["items"]:
                continue
            if v["type"] != "AstExprFunction":
                continue
            body = v["body"]["body"]
            # skip leading junk wrapper tables (dsc.gg builds)
            while body and body[0]["type"] == "AstStatLocal" and len(body[0]["values"]) == 1 and body[0]["values"][0]["type"] == "AstExprTable" \
                    and body[0]["values"][0]["items"] and all(it["value"]["type"] == "AstExprFunction" for it in body[0]["values"][0]["items"]):
                body = body[1:]
            na = len(v["args"])
            if na == 0 and not v.get("vararg") and body and body[-1]["type"] == "AstStatReturn" and len(body) <= 4:
                self.helper[name] = "boxnew"
            elif na == 0 and v.get("vararg"):
                self.helper[name] = "pack"
            elif na == 1 and body and body[0]["type"] in ("AstStatAssign", "AstStatCompoundAssign") and len(body) <= 3:
                # wx[a] = wx[a]-1 ...
                self.helper[name] = "boxfree"
        # wU: table indexed by yF-index
        cnt = collections.Counter()
        empties = [n for n, v in c.multi.items() if v["type"] == "AstExprTable" and not v["items"]]
        for X, (stmts, _) in c.blocks.items():
            for s in stmts:
                for n, p in walk(s):
                    if n["type"] == "AstExprIndexExpr" and n["expr"]["type"] == "AstExprLocal" and \
                       n["index"]["type"] == "AstExprIndexExpr" and n["index"]["expr"]["type"] == "AstExprLocal" and \
                       n["index"]["expr"]["local"]["name"] == c.yF:
                        cnt[n["expr"]["local"]["name"]] += 1
        self.wU = cnt.most_common(1)[0][0] if cnt else None
        for n in empties:
            if n != self.wU:
                self.helper[n] = "emptyargs"

    # ------------------------------------------------------------------ blocks
    def lift_block(self, X):
        c = self.c
        stmts_json, _ = c.blocks[X]
        ctx = BlockCtx(self, X)
        out = []
        for s in stmts_json:
            if s["type"] == "AstStatAssign":
                vals = [ir.from_json(v, ctx) for v in s["values"]]
                tg = [("r", c.yW) if (v["type"] == "AstExprLocal" and v["local"]["name"] == c.yW) else ir.from_json(v, ctx) for v in s["vars"]]
                out.append(("asg", tg, vals))
                if ("r", c.yW) in tg:
                    ctx.yW_assigned = True
                continue
            conv = ir.stmt_from_json(s, ctx)
            out += conv
        b = Block(X)
        b.stmts = self.find_terminator(X, out, b)
        b.stmts = [self.clean_stmt(s) for s in b.stmts]
        hv = lambda n: decode_val(c.havals[n[1]]) if n[0] == "HA" and n[1] in c.havals else None
        from passes import rw_stmt, rw_expr
        b.stmts = [rw_stmt(s, hv) if s is not None else None for s in b.stmts]
        if b.term[0] == "cgoto":
            b.term = ("cgoto", rw_expr(b.term[1], hv), b.term[2], b.term[3])
        b.stmts = [s for s in b.stmts if s is not None]
        return b

    def find_terminator(self, X, stmts, b):
        c = self.c
        yW = ("r", c.yW)
        last = None
        for i, s in enumerate(stmts):
            if s[0] == "asg" and yW in s[1]:
                last = i
        ends_ret = bool(stmts) and stmts[-1][0] in ("ret",) or (stmts and stmts[-1][0] == "do" and stmts[-1][1] and stmts[-1][1][-1][0] == "ret")
        if last is None:
            b.term = ("ret",) if ends_ret else ("none",)
            return stmts
        s = stmts[last]
        k = s[1].index(yW)
        val = s[2][k] if k < len(s[2]) else ("k", None)
        term = self.parse_term(X, val)
        def is_ret(st):
            return st[0] == "ret" or (st[0] == "do" and st[1] and st[1][-1][0] == "ret")
        if any(is_ret(st) for st in stmts[last + 1:]):
            ends_ret = True
        if term is None:
            plausible_exit = val[0] in ("g", "k", "r", "ROLE") or (val[0] == "idx" and val[1][0] == "ROLE")
            if c.retreg and not ends_ret and plausible_exit:
                # exit by falsy state: return unpack(retreg)
                new = list(stmts)
                targets = s[1][:k] + s[1][k + 1:]
                values = s[2][:k] + s[2][k + 1:]
                if targets:
                    new[last] = ("asg", targets, values)
                else:
                    del new[last]
                new.append(("ret", [("unpack", ("r", c.retreg))]))
                b.term = ("ret",)
                return new
            b.term = ("ret",) if ends_ret else ("none",)
            return stmts
        targets = s[1][:k] + s[1][k + 1:]
        values = s[2][:k] + s[2][k + 1:]
        new = list(stmts)
        pre = []
        if term[0] == "cgoto":
            cond = term[1]
            # if anything after modifies regs read by cond, snapshot it
            later = stmts[last + 1:]
            reads = regs_in(cond)
            if writes_any(later, reads) or (has_call(cond) and later) or any(t in reads for t in [x[1] for x in targets if x[0] == "r"]):
                tmp = ("r", "__c%d" % X)
                pre = [("asg", [tmp], [cond])]
                term = ("cgoto", tmp, term[2], term[3])
        if targets:
            new[last] = ("asg", targets, values)
            if pre:
                new[last:last + 1] = pre + [new[last]] if not any(t in regs_in(pre[0][2][0]) for t in targets) else [new[last]]
                if not any(t in regs_in(pre[0][2][0]) for t in targets):
                    pass
                else:
                    # cond reads a target of the same multi-assign: evaluate before assignment
                    new[last:last + 1] = pre + [("asg", targets, values)]
        else:
            new[last:last + 1] = pre
        b.term = term
        return new

    def parse_term(self, X, v):
        c = self.c
        if v[0] == "HA":
            Y = c.succmap.get((X, v[1]))
            return ("goto", Y) if Y is not None else None
        if getattr(c, "wrapmode", False):
            isn = lambda x: x[0] == "k" and isinstance(x[1], (int, float)) and not isinstance(x[1], bool) and x[1] in c.lits
            if isn(v) and (X, c.lits[v[1]]) in c.succmap:
                return ("goto", c.succmap[(X, c.lits[v[1]])])
            if v[0] == "bin" and v[1] == "or" and isn(v[3]) and v[2][0] == "bin" and v[2][1] == "and" and isn(v[2][3]):
                Y = c.succmap.get((X, c.lits[v[2][3][1]])); Z = c.succmap.get((X, c.lits[v[3][1]]))
                if Y is not None and Z is not None:
                    return ("cgoto", v[2][2], Y, Z)
            return None
        if getattr(c, "flavor", None) == "old":
            isn = lambda x: x[0] == "k" and isinstance(x[1], (int, float)) and not isinstance(x[1], bool)
            if isn(v) and (X, v[1]) in c.succmap:
                return ("goto", v[1])
            if v[0] == "bin" and v[1] == "or" and isn(v[3]) and v[2][0] == "bin" and v[2][1] == "and" and isn(v[2][3]):
                if (X, v[2][3][1]) in c.succmap and (X, v[3][1]) in c.succmap:
                    return ("cgoto", v[2][2], v[2][3][1], v[3][1])
            return None
        if v[0] == "bin" and v[1] == "or" and v[3][0] == "HA" and v[2][0] == "bin" and v[2][1] == "and" and v[2][3][0] == "HA":
            Y = c.succmap.get((X, v[2][3][1]))
            Z = c.succmap.get((X, v[3][1]))
            if Y is None or Z is None:
                return None
            return ("cgoto", v[2][2], Y, Z)
        return None

    def clean_stmt(self, s):
        """remove VM bookkeeping"""
        c = self.c
        t = s[0]
        if t == "asg":
            tg, vals = s[1], s[2]
            # yW = #yL  (upvalue release on return)
            keep_t, keep_v = [], []
            for i, x in enumerate(tg):
                v = vals[i] if i < len(vals) else None
                if x == ("r", c.yW) and v == ("un", "#", ("YL",)):
                    continue
                if v is not None and v[0] == "BOXFREE":
                    continue
                keep_t.append(x)
                keep_v.append(v)
            if len(tg) != len(vals):
                # multi-value assign from call: keep all as-is
                if any(v is not None and v[0] in ("BOXFREE",) for v in vals):
                    return None
                if len(tg) > len(vals) and len(keep_t) == len(tg):
                    return ("asg", tg, vals)
            if not keep_t:
                return None
            return ("asg", keep_t, [v for v in keep_v if v is not None] if None in keep_v else keep_v)
        if t == "expr":
            if s[1][0] == "BOXFREE":
                return None
            return s
        if t in ("do",):
            body = [self.clean_stmt(x) for x in s[1]]
            body = [x for x in body if x is not None]
            r = simplify_local_ret(body)
            if r is not None:
                return r
            return ("do", body)
        if t == "if":
            th = [x for x in (self.clean_stmt(x) for x in s[2]) if x is not None]
            el = [x for x in (self.clean_stmt(x) for x in s[3]) if x is not None]
            th = unwrap_do(th); el = unwrap_do(el)
            r = simplify_local_ret(th)
            if r is not None: th = [r]
            r = simplify_local_ret(el)
            if r is not None: el = [r]
            return ("if", s[1], th, el)
        return s

    # ---------------------------------------------------------------- functions
    def build(self):
        c = self.c
        self.funcs = {}
        self.lifted = {}
        kinds = {}
        # find builder kind for each entry by scanning blocks
        for X in c.ytof:
            if X not in c.blocks: continue
        main_entry = c.entrymap[c.main]
        work = [(main_entry, ("vararg", 0))]
        seen_f = set()
        while work:
            fid, kind = work.pop()
            if fid in seen_f: continue
            seen_f.add(fid)
            F = Func(fid, kind)
            self.funcs[fid] = F
            q = [fid]
            seen = set()
            while q:
                X = q.pop(0)
                if X in seen or X not in c.blocks: continue
                seen.add(X)
                b = self.lift_block(X)
                F.blocks[X] = b
                F.order.append(X)
                if b.term[0] == "goto": b.succ = [b.term[1]]
                elif b.term[0] == "cgoto": b.succ = [b.term[2], b.term[3]]
                q += b.succ
                for s in b.stmts:
                    for e in iter_exprs(s):
                        if e[0] == "closure" and e[1] is not None:
                            work.append((e[1], e[2]))
        return self.funcs


# ---------------------------------------------------------------- helpers
def unwrap_do(body):
    if len(body) == 1 and body[0][0] == "do":
        return body[0][1]
    return body


def simplify_local_ret(body):
    """[local a,b = x,y ; return a,b] -> return x,y ; [local M = pack(f()); return unpack(M)] -> return f()"""
    if len(body) == 1 and body[0][0] == "ret":
        return body[0]
    if len(body) != 2 or body[0][0] != "local" or body[1][0] != "ret":
        return None
    names, vals = body[0][1], body[0][2]
    rets = body[1][1]
    if len(names) == 1 and len(vals) == 1 and vals[0][0] == "pack" and rets == [("unpack", ("v", names[0]))]:
        return ("ret", vals[0][1])
    if [("v", n) for n in names] == rets and len(vals) == len(names):
        return ("ret", vals)
    return None



def iter_exprs(x):
    """yield all expression tuples within a stmt/expr (pre-order)"""
    stack = [x]
    while stack:
        n = stack.pop()
        if isinstance(n, tuple) and n and isinstance(n[0], str):
            yield n
            for ch in n[1:]:
                if isinstance(ch, (tuple, list)):
                    stack.append(ch)
        elif isinstance(n, (list, tuple)):
            for ch in n:
                if isinstance(ch, (tuple, list)):
                    stack.append(ch)


def regs_in(e):
    return {n for n in iter_exprs(e) if n[0] == "r"}


def has_call(e):
    return any(n[0] in ("call", "mcall") for n in iter_exprs(e))


def writes_any(stmts, regs):
    for s in stmts:
        for n in iter_exprs(s):
            if n[0] == "asg":
                for t in n[1]:
                    if t in regs: return True
    return False


if __name__ == "__main__":
    L = Lifter(sys.argv[1])
    funcs = L.build()
    P = ir.Printer()
    for fid, F in funcs.items():
        print("==== function", fid, F.kind, len(F.blocks), "blocks")
        for X in F.order[:int(sys.argv[2]) if len(sys.argv) > 2 else 99999]:
            b = F.blocks[X]
            print("  [%d] -> %s" % (X, b.term))
            for s in b.stmts:
                print(P.stmt(s, 2), end="")
