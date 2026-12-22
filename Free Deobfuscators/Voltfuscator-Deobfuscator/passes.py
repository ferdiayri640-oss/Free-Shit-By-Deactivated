"""Function-level analysis passes on lifted CFGs: lowering, webs, propagation."""
import collections, itertools
import ir
from lift import iter_exprs

PURE_BIN = {"+", "-", "*", "/", "//", "%", "^", "..", "==", "~=", "<", "<=", ">", ">=", "and", "or"}


# ----------------------------------------------------------------- generic rewriting
def rw_expr(e, f):
    """bottom-up rewrite of expression e with f(node)->node|None"""
    if not isinstance(e, tuple) or not e or not isinstance(e[0], str):
        return e
    t = e[0]
    if t in ("k", "r", "v", "g", "va", "raw", "ARGS", "UPS", "YL", "ROLE", "HA", "BOXNEW", "fn", "up", "arg"):
        n = e
    elif t == "idx":
        n = ("idx", rw_expr(e[1], f), rw_expr(e[2], f))
    elif t == "call":
        n = ("call", rw_expr(e[1], f), [rw_expr(a, f) for a in e[2]])
    elif t == "mcall":
        n = ("mcall", rw_expr(e[1], f), e[2], [rw_expr(a, f) for a in e[3]])
    elif t == "bin":
        n = ("bin", e[1], rw_expr(e[2], f), rw_expr(e[3], f))
    elif t == "un":
        n = ("un", e[1], rw_expr(e[2], f))
    elif t == "tbl":
        n = ("tbl", [(rw_expr(k, f) if k is not None else None, rw_expr(v, f)) for k, v in e[1]])
    elif t == "ifx":
        n = ("ifx", rw_expr(e[1], f), rw_expr(e[2], f), rw_expr(e[3], f))
    elif t in ("pack", "BOXFREE", "MULTI"):
        n = (t, [rw_expr(a, f) for a in e[1]])
    elif t in ("unpack", "box", "paren"):
        n = (t, rw_expr(e[1], f))
    elif t == "closure":
        n = ("closure", e[1], e[2], [rw_expr(a, f) for a in e[3]])
    else:
        n = e
    r = f(n)
    return n if r is None else r


def rw_stmt(s, f, fs=None):
    """rewrite all expressions in statement s (recursively into nested bodies)"""
    t = s[0]
    if t == "asg":
        out = ("asg", [rw_expr(x, f) for x in s[1]], [rw_expr(x, f) for x in s[2]])
    elif t == "local":
        out = ("local", s[1], [rw_expr(x, f) for x in s[2]])
    elif t == "expr":
        out = ("expr", rw_expr(s[1], f))
    elif t == "ret":
        out = ("ret", [rw_expr(x, f) for x in s[1]])
    elif t == "if":
        out = ("if", rw_expr(s[1], f), rw_body(s[2], f, fs), rw_body(s[3], f, fs))
    elif t == "while":
        out = ("while", rw_expr(s[1], f), rw_body(s[2], f, fs))
    elif t == "repeat":
        out = ("repeat", rw_body(s[1], f, fs), rw_expr(s[2], f))
    elif t == "fornum":
        out = ("fornum", s[1], rw_expr(s[2], f), rw_expr(s[3], f), rw_expr(s[4], f) if s[4] is not None else None, rw_body(s[5], f, fs))
    elif t == "forin":
        out = ("forin", s[1], [rw_expr(x, f) for x in s[2]], rw_body(s[3], f, fs))
    elif t == "do":
        out = ("do", rw_body(s[1], f, fs))
    else:
        out = s
    if fs is not None:
        r = fs(out)
        if r is not None:
            return r
    return out


def rw_body(body, f, fs=None):
    out = []
    for s in body:
        r = rw_stmt(s, f, fs)
        if isinstance(r, list):
            out += r
        elif r is not None:
            out.append(r)
    return out


def is_pure_value(e):
    """no side effects and doesn't read mutable shared state (only consts/registers/arith)"""
    for n in iter_exprs(e):
        t = n[0]
        if t in ("k", "r", "fn", "closure", "ARGS", "va"):
            continue
        if t == "bin" and n[1] in PURE_BIN:
            continue
        if t == "un" and n[1] in ("not", "-"):
            continue
        if t == "un" and n[1] == "#":
            continue
        if t in ("pack",):
            continue
        if t == "tbl":
            continue
        return False
    return True


def effects(e):
    """(reads_mem, has_call)"""
    rm = hc = False
    for n in iter_exprs(e):
        t = n[0]
        if t in ("call", "mcall"):
            hc = True
        elif t in ("idx", "g", "v", "va", "box", "up", "arg", "ARGS", "unpack", "raw"):
            rm = True
    return rm, hc


# ----------------------------------------------------------------- lowering
class FuncIR:
    def __init__(self, F, L):
        self.F = F
        self.L = L
        self.fid = F.fid
        self.blocks = F.blocks
        self.entry = F.fid
        self.params = []
        self.vararg = False


def lower_function(fir, upnames, names):
    """replace VM nodes by plain IR; returns list of (child_fid, child_upnames)"""
    F, L = fir.F, fir.L
    kind = F.kind
    fid = F.fid
    children = []
    maxarg = 0
    uses_va = False
    boxregs = set()

    def boxname(r):
        return names.box(fid, r)

    def f(n):
        nonlocal maxarg, uses_va
        t = n[0]
        if t == "up":
            i = n[1]
            if upnames is not None and i - 1 < len(upnames):
                return ("v", upnames[i - 1])
            return ("v", "upvalue%d" % i)
        if t == "arg":
            maxarg = max(maxarg, n[1])
            return ("v", "arg%d" % n[1])
        if t == "unpack" and n[1] == ("ARGS",):
            uses_va = True
            return ("va",)
        if t == "idx" and n[1] == ("ARGS",):
            uses_va = True
            k = n[2]
            if k == ("k", b"n"):
                return ("call", ("g", "select"), [("k", b"#"), ("va",)])
            return ("paren", ("call", ("g", "select"), [k, ("va",)]))
        if t == "ROLE":
            r = n[1]
            if r == "ENV": return ("ENV",)
            if r == "MAINARGS": return ("MAINARGS",)
            return ("g", r)
        if t == "call" and n[1] == ("g", "select") and len(n[2]) == 2 and n[2][0] == ("k", 1) and n[2][1] == ("va",):
            return ("va",)
        return None

    for X, b in fir.blocks.items():
        b.stmts = [rw_stmt(s, f) for s in b.stmts]
        if b.term[0] == "cgoto":
            b.term = ("cgoto", rw_expr(b.term[1], f), b.term[2], b.term[3])
    fir.boxregs = boxregs
    if kind[0] == "fixed":
        fir.params = ["arg%d" % i for i in range(1, max(kind[1], maxarg) + 1)]
        fir.vararg = uses_va
    else:
        fir.params = ["arg%d" % i for i in range(1, maxarg + 1)]
        fir.vararg = True
    return children


def lower_boxes(fir, upnames):
    """after renaming: box(r) -> named local; closures -> fn refs. returns children"""
    children = []

    def bname(w):
        return "B" + w

    def f(n):
        t = n[0]
        if t == "box":
            inner = n[1]
            if inner[0] == "r":
                return ("v", bname(inner[1]))
            if inner[0] == "k" and inner[1] is None:
                return ("v", "BOX_nil")
            return ("idx", ("v", "BOXES"), inner)
        if t == "closure":
            cfid, ckind, caps = n[1], n[2], n[3]
            cu = []
            for cap in caps:
                if cap[0] == "r":
                    cu.append(bname(cap[1]))
                elif cap[0] == "idx" and cap[1] == ("UPS",) and cap[2][0] == "k":
                    i = cap[2][1]
                    cu.append(upnames[i - 1] if upnames and i - 1 < len(upnames) else "upvalue%d" % i)
                elif cap[0] == "v":
                    cu.append(cap[1])
                else:
                    cu.append("CAP_unknown")
            children.append((cfid, cu, ckind))
            return ("fn", cfid)
        return None
    for X, b in fir.blocks.items():
        new = []
        for s in b.stmts:
            if s[0] == "asg" and len(s[1]) == len(s[2]) and any(v == ("BOXNEW",) for v in s[2]):
                tg = [t for t, v in zip(s[1], s[2]) if v != ("BOXNEW",)]
                vs = [v for t, v in zip(s[1], s[2]) if v != ("BOXNEW",)]
                for t, v in zip(s[1], s[2]):
                    if v == ("BOXNEW",) and t[0] == "r":
                        new.append(("boxdecl", bname(t[1])))
                if not tg:
                    continue
                s = ("asg", tg, vs)
            new.append(rw_stmt(s, f))
        b.stmts = new
        if b.term[0] == "cgoto":
            b.term = ("cgoto", rw_expr(b.term[1], f), b.term[2], b.term[3])
    return children


# ----------------------------------------------------------------- dataflow / webs
def stmt_defs(s):
    """registers defined by top-level statement (definite), and may-defs in nested"""
    out = []
    if s[0] == "asg":
        for t in s[1]:
            if t[0] == "r":
                out.append(t[1])
    return out


def nested_defs(s):
    out = []
    if s[0] in ("if", "do", "while"):
        for n in iter_exprs(s):
            pass
        bodies = []
        if s[0] == "if": bodies = s[2] + s[3]
        elif s[0] == "do": bodies = s[1]
        elif s[0] == "while": bodies = s[2]
        for x in bodies:
            out += stmt_defs(x) + nested_defs(x)
    return out


def stmt_uses(s):
    """registers read in a statement (including nested)"""
    regs = []
    t = s[0]
    if t == "asg":
        for x in s[1]:
            if x[0] != "r":
                regs += [n[1] for n in iter_exprs(x) if n[0] == "r"]
        for x in s[2]:
            regs += [n[1] for n in iter_exprs(x) if n[0] == "r"]
        return regs
    if t in ("if", "do", "while"):
        if t == "if":
            regs += [n[1] for n in iter_exprs(s[1]) if n[0] == "r"]
            for x in s[2] + s[3]: regs += stmt_uses(x)
        elif t == "while":
            regs += [n[1] for n in iter_exprs(s[1]) if n[0] == "r"]
            for x in s[2]: regs += stmt_uses(x)
        else:
            for x in s[1]: regs += stmt_uses(x)
        return regs
    return [n[1] for n in iter_exprs(s) if n[0] == "r"]


def preds_of(blocks):
    P = collections.defaultdict(list)
    for X, b in blocks.items():
        for Y in b.succ:
            P[Y].append(X)
    return P


class Webs:
    """reaching definitions (bitset dataflow) + def/use webs over registers"""

    def __init__(self, fir):
        self.fir = fir
        blocks = fir.blocks
        self.defsites = []          # id -> (reg, X, i)
        self._dat = collections.defaultdict(list)
        reg_mask = collections.defaultdict(int)
        gen, kill_regs, may = {}, {}, {}
        for X, b in blocks.items():
            last = {}
            mbits = 0
            kr = set()
            for i, s in enumerate(b.stmts):
                for r in stmt_defs(s):
                    did = len(self.defsites)
                    self.defsites.append((r, X, i))
                    self._dat[(X, i)].append((did, True))
                    reg_mask[r] |= 1 << did
                    last[r] = did
                    kr.add(r)
                for r in nested_defs(s):
                    did = len(self.defsites)
                    self.defsites.append((r, X, i))
                    self._dat[(X, i)].append((did, False))
                    reg_mask[r] |= 1 << did
                    mbits |= 1 << did
            g = 0
            for r, d in last.items():
                g |= 1 << d
            gen[X], kill_regs[X], may[X] = g, kr, mbits
        self.reg_mask = reg_mask
        kill = {}
        for X in blocks:
            m = 0
            for r in kill_regs[X]:
                m |= reg_mask[r]
            kill[X] = m
        P = preds_of(blocks)
        IN = {X: 0 for X in blocks}
        OUT = {X: 0 for X in blocks}
        order = list(blocks)
        changed = True
        while changed:
            changed = False
            for X in order:
                inn = 0
                for p in P.get(X, []):
                    inn |= OUT.get(p, 0)
                out = gen[X] | (inn & ~kill[X]) | may[X]
                IN[X] = inn
                if out != OUT[X]:
                    OUT[X] = out
                    changed = True
        self.uses = []
        for X, b in blocks.items():
            cur = IN[X]
            for i, s in enumerate(b.stmts):
                for r in set(stmt_uses(s)):
                    self.uses.append((r, X, i, cur & reg_mask.get(r, 0)))
                for did, definite in self._dat.get((X, i), ()):
                    r = self.defsites[did][0]
                    if definite:
                        cur = (cur & ~reg_mask[r]) | (1 << did)
                    else:
                        cur |= 1 << did
            if b.term[0] == "cgoto":
                for r in {n[1] for n in iter_exprs(b.term[1]) if n[0] == "r"}:
                    self.uses.append((r, X, "T", cur & reg_mask.get(r, 0)))
        parent = list(range(len(self.defsites)))

        def find(a):
            while parent[a] != a:
                parent[a] = parent[parent[a]]
                a = parent[a]
            return a
        conv = []
        for r, X, i, bits in self.uses:
            ds = bits_list(bits)
            conv.append((r, X, i, ds))
            for d in ds[1:]:
                a, b2 = find(ds[0]), find(d)
                if a != b2: parent[a] = b2
        self.uses = conv
        self.find = find


def bits_list(bits):
    out = []
    while bits:
        low = bits & -bits
        out.append(low.bit_length() - 1)
        bits ^= low
    return out


# ----------------------------------------------------------------- renaming
def rename_webs(fir):
    W = Webs(fir)
    blocks = fir.blocks
    webname = {}
    counter = collections.Counter()

    def name_of(did):
        root = W.find(did)
        if root not in webname:
            reg = W.defsites[root][0]
            counter[reg] += 1
            webname[root] = "%s_%d@%s" % (reg, counter[reg], fir.fid)
        return webname[root]
    use_map = collections.defaultdict(dict)
    for r, X, i, ds in W.uses:
        use_map[(X, i)][r] = name_of(ds[0]) if ds else None
    def_map = collections.defaultdict(dict)
    for d, (r, X, i) in enumerate(W.defsites):
        def_map[(X, i)][r] = name_of(d)

    def ren_expr(e, um):
        def f(n):
            if n[0] == "r":
                nm = um.get(n[1], "?")
                if nm is None:
                    return ("k", None)
                if nm == "?":
                    return n
                return ("r", nm)
            return None
        return rw_expr(e, f)

    def ren_stmt(s, um, dm):
        t = s[0]
        if t == "asg":
            tg = []
            for x in s[1]:
                if x[0] == "r":
                    tg.append(("r", dm.get(x[1], x[1])))
                else:
                    tg.append(ren_expr(x, um))
            return ("asg", tg, [ren_expr(v, um) for v in s[2]])
        if t == "if":
            return ("if", ren_expr(s[1], um), [ren_stmt(x, um, dm) for x in s[2]], [ren_stmt(x, um, dm) for x in s[3]])
        if t == "do":
            return ("do", [ren_stmt(x, um, dm) for x in s[1]])
        if t == "while":
            return ("while", ren_expr(s[1], um), [ren_stmt(x, um, dm) for x in s[2]])
        if t == "local":
            return ("local", s[1], [ren_expr(v, um) for v in s[2]])
        if t == "expr":
            return ("expr", ren_expr(s[1], um))
        if t == "ret":
            return ("ret", [ren_expr(v, um) for v in s[1]])
        return s
    for X, b in blocks.items():
        b.stmts = [ren_stmt(s, use_map[(X, i)], def_map[(X, i)]) for i, s in enumerate(b.stmts)]
        if b.term[0] == "cgoto":
            b.term = ("cgoto", ren_expr(b.term[1], use_map[(X, "T")]), b.term[2], b.term[3])


# ----------------------------------------------------------------- propagation
MULTI = ("call", "mcall", "va")


def count_vars(blocks):
    defs = collections.defaultdict(list)
    uses = collections.defaultdict(int)
    for X, b in blocks.items():
        for i, s in enumerate(b.stmts):
            for x in all_targets(s):
                if x[0] == "r":
                    defs[x[1]].append((X, i))
            for r in stmt_uses(s):
                uses[r] += 1
        if b.term[0] == "cgoto":
            for n in iter_exprs(b.term[1]):
                if n[0] == "r":
                    uses[n[1]] += 1
    return defs, uses


def all_targets(s):
    t = s[0]
    if t == "asg":
        out = list(s[1])
        return out
    if t == "if":
        out = []
        for x in s[2] + s[3]: out += all_targets(x)
        return out
    if t == "do":
        out = []
        for x in s[1]: out += all_targets(x)
        return out
    if t == "while":
        out = []
        for x in s[2]: out += all_targets(x)
        return out
    return []


def occurrences(s, var):
    return sum(1 for n in iter_exprs(s) if n == ("r", var)) - sum(1 for x in all_targets(s) if x == ("r", var))


def subst(e, var, val, last=False):
    """substitute register var in expression e; last=True if e sits in a multret slot"""
    if e == ("r", var):
        if last and val[0] in MULTI:
            return ("paren", val)
        return val
    t = e[0]
    if t == "call":
        n = len(e[2])
        return ("call", subst(e[1], var, val), [subst(a, var, val, i == n - 1) for i, a in enumerate(e[2])])
    if t == "mcall":
        n = len(e[3])
        return ("mcall", subst(e[1], var, val), e[2], [subst(a, var, val, i == n - 1) for i, a in enumerate(e[3])])
    if t == "tbl":
        n = len(e[1])
        return ("tbl", [(subst(k, var, val) if k is not None else None, subst(v, var, val, k is None and i == n - 1)) for i, (k, v) in enumerate(e[1])])
    if t in ("pack", "MULTI"):
        n = len(e[1])
        return (t, [subst(a, var, val, last and i == n - 1 if t == "MULTI" else i == n - 1) for i, a in enumerate(e[1])])
    if t == "unpack":
        inner = subst(e[1], var, val)
        return ("unpack", inner)
    return rw_expr(e, lambda n: (("paren", val) if False else (val if n == ("r", var) else None)))


def subst_list(lst, var, val):
    n = len(lst)
    return [subst(x, var, val, i == n - 1) for i, x in enumerate(lst)]


def subst_stmt(s, var, val):
    t = s[0]
    if t == "asg":
        tg = [x if x[0] == "r" else subst(x, var, val) for x in s[1]]
        if len(s[1]) > len(s[2]):
            return ("asg", tg, subst_list(s[2], var, val))
        return ("asg", tg, [subst(x, var, val) for x in s[2]])
    if t == "expr":
        return ("expr", subst(s[1], var, val))
    if t == "ret":
        return ("ret", subst_list(s[1], var, val))
    if t == "local":
        return ("local", s[1], subst_list(s[2], var, val))
    if t == "if":
        return ("if", subst(s[1], var, val), [subst_stmt(x, var, val) for x in s[2]], [subst_stmt(x, var, val) for x in s[3]])
    if t == "do":
        return ("do", [subst_stmt(x, var, val) for x in s[1]])
    if t == "while":
        return ("while", subst(s[1], var, val), [subst_stmt(x, var, val) for x in s[2]])
    return s


def eval_prefix(s, var):
    """expressions evaluated in statement s before the (single) use of var, in eval order"""
    seen = []
    found = [False]

    def visit(e):
        if found[0]:
            return
        if e == ("r", var):
            found[0] = True
            return
        t = e[0]
        if t == "call":
            visit(e[1]);  [visit(a) for a in e[2]]
        elif t == "mcall":
            visit(e[1]); [visit(a) for a in e[3]]
        elif t == "idx":
            visit(e[1]); visit(e[2])
        elif t == "bin":
            visit(e[2])
            if found[0]: return
            if e[1] in ("and", "or"):
                # use inside right operand of and/or: conditional evaluation -> unsafe for impure
                seen.append(("COND",))
            visit(e[3])
        elif t in ("un", "paren", "unpack"):
            visit(e[-1] if t != "un" else e[2])
        elif t in ("tbl",):
            for k, v in e[1]:
                if k is not None: visit(k)
                visit(v)
        elif t in ("pack", "MULTI"):
            [visit(a) for a in e[1]]
        elif t == "ifx":
            visit(e[1]); seen.append(("COND",)); visit(e[2]); visit(e[3])
        if not found[0]:
            seen.append(e)
    t = s[0]
    if t == "asg":
        for x in s[1]:
            if x[0] != "r":
                visit(x)
        for v in s[2]:
            visit(v)
    elif t in ("expr",):
        visit(s[1])
    elif t == "ret":
        for v in s[1]: visit(v)
    elif t == "if":
        visit(s[1])
        if not found[0]:
            seen.append(("COND",))
    elif t == "local":
        for v in s[2]: visit(v)
    elif t == "cond":
        visit(s[1])
    else:
        seen.append(("COND",))
    return seen if found[0] else None


def expr_flags(e):
    regs = {n[1] for n in iter_exprs(e) if n[0] == "r"}
    rm, hc = effects(e)
    cond = any(n == ("COND",) for n in iter_exprs(e))
    return regs, rm, hc, cond


def stmt_flags(s):
    """(writes_regs, writes_mem, reads_mem, has_call)"""
    wr = set()
    wm = False
    for x in all_targets(s):
        if x[0] == "r": wr.add(x[1])
        else: wm = True
    rm = hc = False
    for n in iter_exprs(s):
        if n[0] in ("call", "mcall"): hc = True
        elif n[0] in ("idx", "g", "v", "va", "box", "up", "arg", "unpack", "raw"): rm = True
        elif n[0] in ("ret", "break", "goto"): hc = True
    if s[0] in ("if", "while", "do", "boxdecl"):
        hc = hc or s[0] != "boxdecl"
    return wr, wm, rm, hc


def can_move(e, between, prefix):
    eregs, erm, ehc, _ = expr_flags(e)
    for s in between:
        wr, wm, rm, hc = stmt_flags(s)
        if wr & eregs: return False
        if ehc and (rm or hc or wm): return False
        if erm and (wm or hc): return False
    for p in prefix:
        if p == ("COND",):
            if ehc or erm: return False
            continue
        pregs, prm, phc, _ = expr_flags(p)
        if ehc and (prm or phc): return False
        if erm and phc: return False
    return True


def propagate(fir, max_iter=50):
    blocks = fir.blocks
    for _ in range(max_iter):
        defs, uses = count_vars(blocks)
        changed = False
        # constant / copy-of-constant propagation for single-def vars
        consts = {}
        for v, ds in defs.items():
            if len(ds) == 1:
                X, i = ds[0]
                s = blocks[X].stmts[i]
                if s[0] == "asg" and len(s[1]) == 1 and len(s[2]) == 1 and s[1][0] == ("r", v):
                    val = s[2][0]
                    if val[0] == "k" or val[0] == "fn" and False:
                        consts[v] = val
                    elif val[0] == "r" and len(defs.get(val[1], [])) == 1 and val[1] != v:
                        consts[v] = val
        if consts:
            # resolve copy chains a = b, b = c  ->  a -> c
            def root(v, seen=()):
                val = consts[v]
                while val[0] == "r" and val[1] in consts and val[1] not in seen:
                    seen = seen + (val[1],)
                    val = consts[val[1]]
                return val
            consts = {v: root(v, (v,)) for v in consts}
            consts = {v: val for v, val in consts.items() if not (val[0] == "r" and val[1] == v)}
            for X, b in blocks.items():
                ns = []
                for s in b.stmts:
                    if s[0] == "asg" and len(s[1]) == 1 and s[1][0][0] == "r" and s[1][0][1] in consts:
                        continue
                    for v, val in consts.items():
                        pass
                    ns.append(rw_stmt(s, lambda n: consts[n[1]] if n[0] == "r" and n[1] in consts else None))
                b.stmts = ns
                if b.term[0] == "cgoto":
                    b.term = ("cgoto", rw_expr(b.term[1], lambda n: consts[n[1]] if n[0] == "r" and n[1] in consts else None), b.term[2], b.term[3])
            changed = True
            continue
        for X, b in blocks.items():
            st = b.stmts
            i = len(st) - 1
            while i >= 0:
                s = st[i]
                if s[0] == "asg" and len(s[1]) == 1 and len(s[2]) == 1 and s[1][0][0] == "r":
                    v = s[1][0][1]
                    val = s[2][0]
                    if len(defs[v]) == 1 and uses[v] == 0:
                        if is_pure_value(val):
                            del st[i]; changed = True; i = min(i, len(st)) - 1; continue
                        if val[0] in ("call", "mcall"):
                            st[i] = ("expr", val); changed = True
                        elif val[0] == "pack" and len(val[1]) == 1 and val[1][0][0] in ("call", "mcall"):
                            st[i] = ("expr", val[1][0]); changed = True
                    elif len(defs[v]) == 1 and uses[v] == 2 and (val[0] in ("g", "v") or (val[0] == "idx" and val[1][0] == "g" and val[2][0] == "k")) and i + 1 < len(st) and occurrences(st[i + 1], v) == 2 \
                            and any(n[0] == "call" and n[1][0] == "idx" and n[1][1] == ("r", v) and n[2] and n[2][0] == ("r", v) for n in iter_exprs(st[i + 1])) \
                            and not (stmt_wr(st[i + 1])[1].g & {val[1] if val[0] == "g" else val[1][1]} if val[0] in ("g", "idx") else stmt_wr(st[i + 1])[1].v & {val[1]}):
                        st[i + 1] = rw_stmt(st[i + 1], lambda n: val if n == ("r", v) else None)
                        del st[i]
                        changed = True
                        defs.pop(v, None); uses[v] = 0
                        i = min(i, len(st)) - 1
                        continue
                    elif len(defs[v]) == 1 and uses[v] == 1:
                        # find use in this block
                        j = None
                        for jj in range(i + 1, len(st)):
                            if occurrences(st[jj], v) > 0:
                                j = jj
                                break
                        if j is not None:
                            prefix = eval_prefix(st[j], v)
                            if prefix is not None and can_move(val, st[i + 1:j], prefix):
                                st[j] = subst_stmt(st[j], v, val)
                                del st[i]
                                changed = True
                                defs.pop(v, None); uses[v] = 0
                                i = min(i, len(st)) - 1
                                continue
                        elif b.term[0] == "cgoto" and any(n == ("r", v) for n in iter_exprs(b.term[1])):
                            prefix = eval_prefix(("cond", b.term[1]), v)
                            if prefix is not None and can_move(val, st[i + 1:], prefix):
                                b.term = ("cgoto", subst(b.term[1], v, val), b.term[2], b.term[3])
                                del st[i]
                                changed = True
                                defs.pop(v, None); uses[v] = 0
                                i = min(i, len(st)) - 1
                                continue
                i -= 1
        if not changed:
            break


# ----------------------------------------------------------------- folding
import math as _m
IDENT_OK = ir.IDENT


def truthy(k):
    return not (k is None or k is False)


BOOLY = ("==", "~=", "<", "<=", ">", ">=")


def is_booly(e):
    return (e[0] == "un" and e[1] == "not") or (e[0] == "bin" and e[1] in BOOLY) or (e[0] == "k" and isinstance(e[1], bool))


def fold_node(n):
    t = n[0]
    if t == "bin" and n[1] in ("==", "~=") and n[3][0] == "k" and isinstance(n[3][1], bool) and is_booly(n[2]):
        keep = (n[1] == "==") == n[3][1]
        return n[2] if keep else (fold_node(("un", "not", n[2])) or ("un", "not", n[2]))
    if t == "un" and n[1] == "not" and n[2][0] == "un" and n[2][1] == "not" and is_booly(n[2][2]):
        return n[2][2]
    if t == "idx" and n[1][0] == "pack" and len(n[1][1]) == 1 and n[2] == ("k", 1) and n[1][1][0][0] in ("call", "mcall", "va"):
        return ("paren", n[1][1][0])
    if t == "unpack" and n[1][0] == "pack" and len(n[1][1]) == 1 and n[1][1][0][0] in ("call", "mcall", "va"):
        return n[1][1][0]
    if t == "paren" and n[1][0] not in MULTI:
        return n[1]
    if t == "idx" and n[1] == ("ENV",) and n[2][0] == "k" and isinstance(n[2][1], bytes) and ir.is_name(n[2][1]):
        return ("g", n[2][1].decode())
    if t == "un":
        a = n[2]
        if n[1] == "not":
            if a[0] == "k":
                return ("k", not truthy(a[1]))
            if a[0] == "un" and a[1] == "not" and a[2][0] == "bin" and a[2][1] in ("==", "~=", "<", "<=", ">", ">="):
                return a[2]
            if a[0] == "bin":
                inv = {"==": "~=", "~=": "==", "<": ">=", "<=": ">", ">": "<=", ">=": "<"}
                if a[1] in ("==", "~="):
                    return ("bin", inv[a[1]], a[2], a[3])
        if n[1] == "-" and a[0] == "k" and isinstance(a[1], (int, float)) and not isinstance(a[1], bool):
            return ("k", -a[1])
        if n[1] == "#" and a[0] == "k" and isinstance(a[1], bytes):
            return ("k", len(a[1]))
        return None
    if t == "bin":
        op, a, b = n[1], n[2], n[3]
        if op == "and" and a[0] == "k":
            return b if truthy(a[1]) else a
        if op == "or" and a[0] == "k":
            return a if truthy(a[1]) else b
        if a[0] == "k" and b[0] == "k":
            x, y = a[1], b[1]
            isnum = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool)
            try:
                if op in ("==", "~="):
                    if type(x) == type(y) or (isnum(x) and isnum(y)):
                        r = (x == y)
                        return ("k", r if op == "==" else not r)
                if isnum(x) and isnum(y):
                    if op == "<": return ("k", x < y)
                    if op == "<=": return ("k", x <= y)
                    if op == ">": return ("k", x > y)
                    if op == ">=": return ("k", x >= y)
                    if op == "+": return ("k", ir.num(x + y)) if isinstance(x + y, int) or abs(x + y) < 2**53 else None
                    if op == "-": return ("k", ir.num(x - y)) if abs(x - y) < 2**53 else None
                    if op == "*" and abs(x * y) < 2**53: return ("k", ir.num(x * y))
                    if op == "%" and y != 0 and isinstance(x, int) and isinstance(y, int): return ("k", x % y)
                    if op == "//" and y != 0 and isinstance(x, int) and isinstance(y, int): return ("k", x // y)
                if op == ".." and isinstance(x, bytes) and isinstance(y, bytes):
                    return ("k", x + y)
            except Exception:
                return None
        return None
    return None


def fold_function(fir):
    changed = False
    for X, b in fir.blocks.items():
        b.stmts = [rw_stmt(s, fold_node) for s in b.stmts]
        if b.term[0] == "cgoto":
            c = rw_expr(b.term[1], fold_node)
            while c[0] == "un" and c[1] == "not" and c[2][0] == "un" and c[2][1] == "not":
                c = c[2][2]
            if c[0] == "paren":
                c = c[1]
            if c[0] == "k":
                b.term = ("goto", b.term[2] if truthy(c[1]) else b.term[3])
                b.succ = [b.term[1]]
                changed = True
            else:
                b.term = ("cgoto", c, b.term[2], b.term[3])
    return changed


def split_multi(fir):
    """a, b = x, y  ->  a = x; b = y when independent"""
    for X, b in fir.blocks.items():
        ns = []
        for s in b.stmts:
            if s[0] == "asg" and len(s[1]) > 1 and len(s[1]) == len(s[2]):
                tregs = {t[1] for t in s[1] if t[0] == "r"}
                vregs = set()
                for v in s[2]:
                    vregs |= {n[1] for n in iter_exprs(v) if n[0] == "r"}
                tgt_exprs_regs = set()
                for t in s[1]:
                    if t[0] != "r":
                        tgt_exprs_regs |= {n[1] for n in iter_exprs(t) if n[0] == "r"}
                multi_last = s[2][-1][0] in MULTI
                if not (tregs & (vregs | tgt_exprs_regs)) and all(t[0] == "r" for t in s[1]):
                    for t, v in zip(s[1], s[2]):
                        if v[0] in MULTI:
                            v = ("paren", v)
                        ns.append(("asg", [t], [v]))
                    continue
            ns.append(s)
        b.stmts = ns


def remove_unreachable(fir):
    seen = set()
    q = [fir.entry]
    while q:
        X = q.pop()
        if X in seen or X not in fir.blocks: continue
        seen.add(X)
        q += fir.blocks[X].succ
    for X in list(fir.blocks):
        if X not in seen:
            del fir.blocks[X]


# ----------------------------------------------------------------- CFG simplification
def neg(c):
    return fold_node(("un", "not", c)) or ("un", "not", c)


def set_term(b, term):
    b.term = term
    if term[0] == "goto": b.succ = [term[1]]
    elif term[0] == "cgoto":
        b.succ = [term[2], term[3]] if term[2] != term[3] else [term[2]]
        if term[2] == term[3]:
            b.term = ("goto", term[2])
    else: b.succ = []


def simplify_cfg(fir):
    blocks = fir.blocks
    changed = True
    any_change = False
    guard = 0
    while changed and guard < 100000:
        guard += 1
        changed = False
        P = preds_of(blocks)
        for X in list(blocks):
            if X not in blocks: continue
            b = blocks[X]
            # skip empty goto blocks
            if b.term[0] == "goto":
                Y = b.term[1]
                if Y != X and Y in blocks and len(P.get(Y, [])) == 1 and Y != fir.entry:
                    yb = blocks[Y]
                    b.stmts = b.stmts + yb.stmts
                    set_term(b, yb.term)
                    del blocks[Y]
                    changed = True
                    break
            # redirect jumps through empty blocks
            for i, Y in enumerate(list(b.succ)):
                yb = blocks.get(Y)
                if yb is not None and not yb.stmts and yb.term[0] == "goto" and yb.term[1] != Y and Y != fir.entry:
                    # follow chain of empty blocks, avoid cycles
                    Z = yb.term[1]
                    chain = {Y}
                    while Z in blocks and Z not in chain and not blocks[Z].stmts and blocks[Z].term[0] == "goto" and Z != fir.entry:
                        chain.add(Z)
                        Z = blocks[Z].term[1]
                    if Z in chain:
                        continue
                    if b.term[0] == "goto":
                        set_term(b, ("goto", Z))
                    elif b.term[0] == "cgoto":
                        set_term(b, ("cgoto", b.term[1], Z if b.term[2] == Y else b.term[2], Z if b.term[3] == Y else b.term[3]))
                    changed = True
            if changed: break
            # condition chain collapsing
            if b.term[0] == "cgoto":
                a, A, B = b.term[1], b.term[2], b.term[3]
                for which, Y, T in ((0, A, B), (1, B, A)):
                    yb = blocks.get(Y)
                    if yb is None or Y == X or yb.stmts or yb.term[0] != "cgoto" or len(P.get(Y, [])) != 1 or Y == fir.entry:
                        continue
                    c2, P2, Q2 = yb.term[1], yb.term[2], yb.term[3]
                    new = None
                    if which == 0:      # X: a ? Y : T
                        if Q2 == T: new = ("cgoto", ("bin", "and", a, c2), P2, T)
                        elif P2 == T: new = ("cgoto", ("bin", "or", neg(a), c2), T, Q2)
                    else:               # X: a ? T : Y
                        if P2 == T: new = ("cgoto", ("bin", "or", a, c2), T, Q2)
                        elif Q2 == T: new = ("cgoto", ("bin", "and", neg(a), c2), P2, T)
                    if new is not None:
                        set_term(b, new)
                        del blocks[Y]
                        changed = True
                        break
                if changed: break
                # value short-circuit: r = c or B
                r = valsc(fir, X, b, P)
                if r:
                    changed = True
                    break
        any_change |= changed
    return any_change


def valsc(fir, X, b, P):
    blocks = fir.blocks
    c, A, B = b.term[1], b.term[2], b.term[3]
    if c[0] == "r":
        cv, pos = c, True
    elif c[0] == "un" and c[1] == "not" and c[2][0] == "r":
        cv, pos = c[2], False
    else:
        return False
    for C, J, isor in ((B, A, True), (A, B, False)):
        cb = blocks.get(C)
        if cb is None or C == fir.entry or len(P.get(C, [])) != 1 or cb.term != ("goto", J):
            continue
        if len(cb.stmts) != 1 or cb.stmts[0][0] != "asg" or len(cb.stmts[0][1]) != 1 or cb.stmts[0][1][0][0] != "r":
            continue
        r = cb.stmts[0][1][0]
        Bv = cb.stmts[0][2][0]
        if len(cb.stmts[0][2]) != 1: continue
        # find in X the last stmt `r = cv` or r == cv
        op = "or" if (isor == pos) else "and"
        if r == cv:
            # X: cond on r itself; append r = r op B
            if b.stmts and b.stmts[-1][0] == "asg" and b.stmts[-1][1] == [r] and len(b.stmts[-1][2]) == 1:
                prev = b.stmts[-1][2][0]
                if prev[0] in MULTI: prev = ("paren", prev)
                b.stmts[-1] = ("asg", [r], [("bin", op, prev, Bv)])
            else:
                b.stmts.append(("asg", [r], [("bin", op, r, Bv)]))
        else:
            if not (b.stmts and b.stmts[-1] == ("asg", [r], [cv])):
                continue
            b.stmts[-1] = ("asg", [r], [("bin", op, cv, Bv)])
        del blocks[C]
        set_term(b, ("goto", J))
        return True
    return False


def removable(v):
    if is_pure_value(v): return True
    for n in iter_exprs(v):
        t = n[0]
        if t in ("k", "r", "g", "ENV", "fn", "tbl", "pack", "ARGS"): continue
        if t == "idx" and n[1] == ("ENV",): continue
        if t == "bin" and n[1] in PURE_BIN: continue
        if t == "un" and n[1] in ("not", "-"): continue
        return False
    return True


def dead_code(fir):
    """remove pure assignments to register vars that are never used meaningfully"""
    blocks = fir.blocks
    deps = collections.defaultdict(set)   # var -> vars whose (pure) defs read it
    live = set()
    for X, b in blocks.items():
        for s in b.stmts:
            if s[0] == "asg" and all(t[0] == "r" for t in s[1]) and all(removable(v) for v in s[2]) and len(s[1]) == len(s[2]):
                for t, v in zip(s[1], s[2]):
                    for n in iter_exprs(v):
                        if n[0] == "r": deps[n[1]].add(t[1])
            else:
                for r in stmt_uses(s): live.add(r)
                if s[0] == "asg":
                    for v in s[2]:
                        for n in iter_exprs(v):
                            if n[0] == "r": live.add(n[1])
        if b.term[0] == "cgoto":
            for n in iter_exprs(b.term[1]):
                if n[0] == "r": live.add(n[1])
    # propagate: var used by live var's pure def is live
    rev = collections.defaultdict(set)
    for v, users in deps.items():
        for u in users: rev[u].add(v)
    stack = list(live)
    while stack:
        u = stack.pop()
        for v in rev.get(u, ()):
            if v not in live:
                live.add(v); stack.append(v)
    changed = False
    for X, b in blocks.items():
        ns = []
        for s in b.stmts:
            if s[0] == "asg" and all(t[0] == "r" for t in s[1]) and all(removable(v) for v in s[2]) and len(s[1]) == len(s[2]):
                keep = [(t, v) for t, v in zip(s[1], s[2]) if t[1] in live]
                if len(keep) != len(s[1]):
                    changed = True
                    if not keep: continue
                    s = ("asg", [t for t, v in keep], [v for t, v in keep])
            ns.append(s)
        b.stmts = ns
    return changed


# refined effect analysis -------------------------------------------------
class Eff:
    __slots__ = ("regs", "g", "v", "idx", "call", "other")
    def __init__(self):
        self.regs, self.g, self.v = set(), set(), set()
        self.idx = self.call = self.other = False


def expr_eff(e, eff=None):
    eff = eff or Eff()
    for n in iter_exprs(e):
        t = n[0]
        if t == "r": eff.regs.add(n[1])
        elif t == "g": eff.g.add(n[1])
        elif t == "v": eff.v.add(n[1])
        elif t == "idx": eff.idx = True
        elif t in ("call", "mcall"): eff.call = True
        elif t in ("va", "arg", "ARGS", "unpack", "raw", "ENV", "MAINARGS"): eff.other = True
        elif t == "COND": eff.other = True
    return eff


def stmt_wr(s):
    """returns (reads Eff, writes Eff)"""
    rd, wr = Eff(), Eff()
    t = s[0]
    if t == "asg":
        for x in s[1]:
            if x[0] == "r": wr.regs.add(x[1])
            elif x[0] == "v": wr.v.add(x[1])
            elif x[0] == "g": wr.g.add(x[1])
            else:
                wr.idx = True
                expr_eff(x, rd)
        for v in s[2]: expr_eff(v, rd)
    elif t == "boxdecl":
        wr.v.add(s[1])
    elif t in ("expr", "ret", "local"):
        expr_eff(s, rd)
        if t == "ret": wr.call = True
    else:
        expr_eff(s, rd)
        for x in all_targets(s):
            if x[0] == "r": wr.regs.add(x[1])
            elif x[0] == "v": wr.v.add(x[1])
            elif x[0] == "g": wr.g.add(x[1])
            else: wr.idx = True
        wr.call = True      # nested control flow: be conservative
    if rd.call: wr.call = True
    return rd, wr


def reads_mem(e):
    return bool(e.g or e.v or e.idx or e.other or e.call)


def conflict(e, rd, wr):
    """can expression with effects e be moved past a statement with reads rd / writes wr?"""
    if wr.regs & e.regs: return True
    if wr.call and (reads_mem(e)): return True
    if e.call and (reads_mem(rd) or wr.call or wr.g or wr.v or wr.idx): return True
    if wr.g & e.g or wr.v & e.v: return True
    if wr.idx and (e.idx or e.other): return True
    if e.other and (wr.call or wr.idx or wr.v): return True
    return False


def can_move(e, between, prefix):
    ee = expr_eff(e)
    for s in between:
        rd, wr = stmt_wr(s)
        if conflict(ee, rd, wr): return False
    for p in prefix:
        if p == ("COND",):
            if ee.call or reads_mem(ee): return False
            continue
        pe = expr_eff(p)
        wr = Eff(); wr.call = pe.call
        if conflict(ee, pe, wr): return False
    return True


def liveness(fir):
    """live-in sets (register vars) per block"""
    blocks = fir.blocks
    use, defs = {}, {}
    for X, b in blocks.items():
        u, d = set(), set()
        for s in b.stmts:
            for r in stmt_uses(s):
                if r not in d: u.add(r)
            for t in stmt_defs(s):
                d.add(t)
        if b.term[0] == "cgoto":
            for n in iter_exprs(b.term[1]):
                if n[0] == "r" and n[1] not in d: u.add(n[1])
        use[X], defs[X] = u, d
    live_in = {X: set() for X in blocks}
    changed = True
    while changed:
        changed = False
        for X in blocks:
            out = set()
            for Y in blocks[X].succ:
                if Y in live_in: out |= live_in[Y]
            new = use[X] | (out - defs[X])
            if new != live_in[X]:
                live_in[X] = new
                changed = True
    return live_in
