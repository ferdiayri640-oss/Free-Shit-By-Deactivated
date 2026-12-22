import sys, collections, re
sys.setrecursionlimit(200000)
import ir
from lift import Lifter, iter_exprs
from passes import *
import structure, finalize


class Names:
    def __init__(self):
        self.boxes = {}
        self.n = 0
    def box(self, fid, r):
        k = (fid, r)
        if k not in self.boxes:
            self.n += 1
            self.boxes[k] = "L%d" % self.n
        return self.boxes[k]


def simplify(fir):
    for it in range(30):
        split_multi(fir)
        fold_function(fir)
        remove_unreachable(fir)
        before = sum(len(b.stmts) for b in fir.blocks.values()) + len(fir.blocks)
        propagate(fir)
        fold_function(fir)
        simplify_cfg(fir)
        dead_code(fir)
        remove_unreachable(fir)
        after = sum(len(b.stmts) for b in fir.blocks.values()) + len(fir.blocks)
        if after == before: break


def decompile_cff(path, cls=None):
    L = Lifter(path, cls)
    funcs = L.build()
    names = Names()
    main = L.c.entrymap[L.c.main]
    firs, caps = {}, {}
    work = [(main, [])]
    done = set()
    stats = collections.Counter()
    while work:
        fid, ups = work.pop(0)
        if fid in done or fid not in funcs: continue
        done.add(fid)
        fir = FuncIR(funcs[fid], L)
        lower_function(fir, ups, names)
        rename_webs(fir)
        ch = lower_boxes(fir, ups)
        simplify(fir)
        firs[fid] = fir
        for cfid, cu, ck in ch:
            caps.setdefault(cfid, cu)
            work.append((cfid, cu))
    finalize.CAPS = caps
    out_funcs = {}
    for fid, fir in firs.items():
        body, ok = structure.structure_function(fir)
        stats["structured" if ok else "fallback"] += 1
        body = finalize.rw_body(body, finalize.sugar_node)
        owned = finalize.collect_owned(body)
        regs = {v for v in owned if not v.startswith("B")}
        if len(owned) > 180:
            # too many locals for one Luau function: spill plain registers into a table
            lv = finalize.loop_vars(body)
            spill = set(sorted(regs - lv)[: max(0, len(owned) - 150)])
            def sp(n):
                if n[0] == "r" and n[1] in spill:
                    return ("idx", ("v", "R"), ("k", n[1].replace("@", "_").encode()))
                return None
            def sps(st):
                if st[0] == "fornum" and st[1] in spill:
                    return None
                return None
            body = [("local", ["R"], [("tbl", [])])] + finalize.rw_body(body, sp, sps)
            owned = owned - spill
        body = finalize.place_locals(body, owned, finalize.loop_vars(body), getattr(fir, 'carried', set()))
        body = finalize.merge_local_assign(body)
        uses_va = any(n == ("va",) for st in body for n in iter_exprs(st))
        out_funcs[fid] = {"params": fir.params, "vararg": fir.vararg or uses_va, "body": body, "ok": ok}
    return L, main, out_funcs, stats


GLOBAL_LIKE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def rename_all(main, funcs):
    """give every local a short unique name; params p1..pn per function"""
    used_globals = set()
    for f in funcs.values():
        for s in f["body"]:
            for n in iter_exprs(s):
                if n[0] == "g": used_globals.add(n[1].split(".")[0])
    mapping = {}
    counter = collections.Counter()
    hints = {}

    def hint_for(val):
        if val[0] == "mcall" and val[2] == "GetService" and val[3] and val[3][0][0] == "k" and isinstance(val[3][0][1], bytes):
            return val[3][0][1].decode("latin1")
        if val[0] == "g" and "." not in val[1]:
            return val[1]
        if val[0] == "idx" and val[2][0] == "k" and ir.is_name(val[2][1]):
            return val[2][1].decode()
        if val[0] == "call" and val[1] == ("g", "require"):
            return None
        if val[0] == "fn":
            return None
        return None
    # collect hints from single local definitions
    def scan(body):
        for s in body:
            if s[0] == "local" and len(s[1]) == 1 and len(s[2]) == 1:
                h = hint_for(s[2][0])
                if h and GLOBAL_LIKE.match(h):
                    hints.setdefault(s[1][0], h)
            for sb in finalize.sub_bodies(s):
                scan(sb)
    for f in funcs.values():
        scan(f["body"])
    taken = set(used_globals) | ir.KEYWORDS

    def newname(old):
        if old in mapping: return mapping[old]
        h = hints.get(old)
        base = None
        if h:
            base = h[0].lower() + h[1:] if h[0].isupper() and not h.isupper() else h
            if base in taken or base in ir.KEYWORDS:
                base = base + "_"
        if base is None:
            base = "v" if not old.startswith("B") else "u"
        counter[base] += 1
        nm = base if (counter[base] == 1 and h and base not in taken) else "%s%d" % (base, counter[base])
        while nm in taken:
            counter[base] += 1
            nm = "%s%d" % (base, counter[base])
        taken.add(nm)
        mapping[old] = nm
        return nm

    def rn(n):
        if n[0] in ("r", "v") and not n[1].startswith("arg") and not n[1].startswith("upvalue"):
            return ("v", newname(n[1]))
        if n[0] == "v" and n[1].startswith("arg"):
            return ("v", "p" + n[1][3:])
        return None

    def fs(s):
        t = s[0]
        if t == "local":
            return ("local", [newname(x) if not x.startswith("arg") else "p" + x[3:] for x in s[1]], s[2])
        if t == "fornum":
            return ("fornum", newname(s[1]), s[2], s[3], s[4], s[5])
        if t == "forin":
            return ("forin", [newname(x) for x in s[1]], s[2], s[3])
        return None
    for fid, f in funcs.items():
        f["body"] = rw_body(f["body"], rn, fs)
        f["params"] = ["p" + p[3:] for p in f["params"]]
    return mapping


def render(main, funcs, header=""):
    P = ir.Printer(funcs)
    # local function sugar: mark self-referencing closures
    for fid, f in funcs.items():
        pass
    body = funcs[main]["body"]
    return header + P.block(body, 0)


def detect_cls(path):
    """choose lifter flavour from the executor loop shape"""
    from astutil import parse_file
    from blocks import find_executor
    ast = parse_file(path)
    ex, wi = find_executor(ast["root"])
    first = ex["body"]["body"][wi]["body"]["body"][0]
    if first["type"] == "AstStatAssign":
        from cff_old import CFFOld
        return CFFOld
    return None


if __name__ == "__main__":
    L, main, funcs, stats = decompile_cff(sys.argv[1], detect_cls(sys.argv[1]))
    rename_all(main, funcs)
    src = render(main, funcs, "-- decompiled by voltdeob\n")
    out = sys.argv[2] if len(sys.argv) > 2 else "/tmp/out.lua"
    open(out, "w").write(src)
    print(stats, "->", out, len(src), "bytes")
