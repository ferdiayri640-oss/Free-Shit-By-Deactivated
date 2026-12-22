import sys, collections
from astutil import *
from blocks import *
from harness import run_oracle

def unparen(e):
    while e["type"] == "AstExprGroup": e = e["expr"]
    return e

class CFF:
    def __init__(self, path):
        self.path = path
        self.ast = parse_file(path)
        self.src = Src(open(path, "rb").read())
        self.ex, self.wi = find_executor(self.ast["root"])
        self.yW = self.ex["args"][0]["name"]
        self.yh, self.yF, self.yL = [a["name"] for a in self.ex["args"][1:]]
        # yt: local initialised to 0 before while
        self.yt = None
        for st in self.ex["body"]["body"][:self.wi]:
            if st["type"] == "AstStatLocal" and len(st["vars"]) == 1 and st["values"] and \
               st["values"][0]["type"] == "AstExprConstantNumber" and st["values"][0]["value"] == 0:
                self.yt = st["vars"][0]["name"]
        self.blocks = {}
        self.leaves = None
        tree = self.ex["body"]["body"][self.wi]["body"]["body"][1:]
        try:
            for st in tree:
                collect_blocks({"body": [st]}, self.yW, self.blocks)
            if not self.blocks: raise Exception("no guarded blocks")
        except Exception:
            # unguarded dispatch (dsc.gg v7.6): leaves identified by value ranges
            self.blocks = {}
            self.leaves = []
            self.collect_ranges(tree, float("-inf"), float("inf"))
        # epilogue: `return U(R)` after the loop -> R is the return-values register
        self.retreg = None
        for st in self.ex["body"]["body"][self.wi + 1:]:
            if st["type"] == "AstStatReturn" and len(st["list"]) == 1:
                e = st["list"][0]
                if e["type"] == "AstExprCall" and len(e["args"]) == 1 and e["args"][0]["type"] == "AstExprLocal":
                    self.retreg = e["args"][0]["local"]["name"]
        self.wrapmode = False
        if self.leaves is None:
            any_call = next(iter(self.blocks.values()))[1]
            if any_call["func"]["type"] == "AstExprLocal":
                self.NA = any_call["func"]["local"]["name"]
            else:
                self.wrapmode = True
        else:
            self.NA = self.guess_NA()
        if self.wrapmode or self.NA is None:
            from cff_old import CFFOld
            self.wrapmode = True
            CFFOld.find_wrappers(self)
            self.NA = self.decoder
        self.find_builders()

    def collect_ranges(self, stmts, lo, hi):
        from cff_old import numval
        if len(stmts) == 1 and stmts[0]["type"] == "AstStatIf":
            c = unparen(stmts[0]["condition"])
            if c["type"] == "AstExprBinary" and c["op"] in ("CompareLt", "CompareGt", "CompareLe", "CompareGe"):
                l, r = unparen(c["left"]), unparen(c["right"])
                if is_local(l, self.yW) and numval(r) is not None:
                    op, N = c["op"], numval(r)
                elif is_local(r, self.yW) and numval(l) is not None:
                    op = {"CompareLt": "CompareGt", "CompareGt": "CompareLt", "CompareLe": "CompareGe", "CompareGe": "CompareLe"}[c["op"]]
                    N = numval(l)
                else:
                    op = None
                if op:
                    # then-range for yW op N ; integers assumed
                    if op == "CompareLt": tr, er = (lo, min(hi, N)), (max(lo, N), hi)
                    elif op == "CompareLe": tr, er = (lo, min(hi, N + 1)), (max(lo, N + 1), hi)
                    elif op == "CompareGt": tr, er = (max(lo, N + 1), hi), (lo, min(hi, N + 1))
                    else: tr, er = (max(lo, N), hi), (lo, min(hi, N))
                    self.collect_ranges(stmts[0]["thenbody"]["body"], *tr)
                    eb = stmts[0].get("elsebody")
                    if eb is not None:
                        self.collect_ranges([eb] if eb["type"] == "AstStatIf" else eb["body"], *er)
                    return
        self.leaves.append((lo, hi, stmts))

    def guess_NA(self):
        cnt = collections.Counter()
        for lo, hi, stmts in self.leaves:
            for s in stmts:
                for n, p in walk(s):
                    if n["type"] == "AstExprCall" and n["func"]["type"] == "AstExprLocal" and len(n["args"]) == 3 and \
                       n["args"][2]["type"] == "AstExprLocal" and n["args"][2]["local"]["name"] == self.yt:
                        cnt[n["func"]["local"]["name"]] += 1
        return cnt.most_common(1)[0][0] if cnt else None

    def find_builders(self):
        # locate the assignment that defines the executor
        exloc = self.ex["location"]
        self.builders = {}
        for n, p in walk(self.ast["root"]):
            if n["type"] == "AstStatAssign" and any(v.get("location") == exloc for v in n["values"]):
                names = [v["local"]["name"] if v["type"] == "AstExprLocal" else None for v in n["vars"]]
                self.wh = names[[v.get("location") for v in n["values"]].index(exloc)]
                self.multi = dict(zip(names, n["values"]))
                break
        else:
            raise Exception("executor assignment not found")
        self.vmparams = []
        for n, p in walk(self.ast["root"]):
            if n["type"] == "AstExprFunction" and set(k for k in self.multi if k) <= set(a["name"] for a in n["args"]):
                self.vmparams = [a["name"] for a in n["args"] if a["name"] not in self.multi]
                self.vmfunc = n
                self.builder_locs = {a["name"]: a["location"] for a in n["args"]}
                break
        for name, v in self.multi.items():
            if v["type"] != "AstExprFunction" or len(v["args"]) != 2: continue
            body = v["body"]["body"]
            inner = None
            for st in body:
                if st["type"] == "AstStatLocal" and st["values"] and st["values"][0]["type"] == "AstExprFunction":
                    inner = st["values"][0]
            if inner is None: continue
            ret = inner["body"]["body"][-1]
            if ret["type"] != "AstStatReturn": continue
            c = ret["list"][0]
            if c["type"] != "AstExprCall" or c["func"]["type"] != "AstExprLocal" or c["func"]["local"]["name"] != self.wh: continue
            argexpr = c["args"][1]
            if argexpr["type"] == "AstExprTable":
                kind = ("fixed", len(inner["args"]))
            elif argexpr["type"] == "AstExprCall":
                kind = ("vararg", 0)
            else:
                kind = ("fixed", 0)
            self.builders[name] = kind

    def iter_block_stmts(self):
        if self.leaves is not None:
            for i, (lo, hi, stmts) in enumerate(self.leaves):
                yield i, stmts
        else:
            for X, (stmts, call) in self.blocks.items():
                yield X, stmts

    def const_call(self, e):
        from cff_old import CFFOld
        return CFFOld.const_call(self, e)

    def find_HA(self):
        if self.wrapmode:
            self.HA = "__HAX"
            self.lits = {}
            return
        cnt = collections.Counter()
        for X, stmts in self.iter_block_stmts():
            for s in stmts:
                if s["type"] == "AstStatAssign":
                    for var, val in zip(s["vars"], s["values"]):
                        if var["type"] == "AstExprLocal" and var["local"]["name"] == self.yW:
                            for n, p in walk(val):
                                if n["type"] == "AstExprIndexExpr" and n["expr"]["type"] == "AstExprLocal" and n["index"]["type"] == "AstExprConstantNumber":
                                    cnt[n["expr"]["local"]["name"]] += 1
        self.HA = cnt.most_common(1)[0][0]

    def lit_index(self, v):
        if v not in self.lits:
            self.lits[v] = len(self.lits) + 1
        return self.lits[v]

    def ha_index(self, e):
        e = unparen(e)
        if self.wrapmode:
            from cff_old import numval
            v = numval(e)
            return self.lit_index(v) if v is not None and v >= 1e6 else None
        if e["type"] == "AstExprIndexExpr" and e["expr"]["type"] == "AstExprLocal" and e["expr"]["local"]["name"] == self.HA \
           and e["index"]["type"] == "AstExprConstantNumber":
            return int(e["index"]["value"])
        return None

    def scan_block(self, X, stmts=None):
        if stmts is None:
            stmts, _ = self.blocks[X]
        succ, entries, na = [], [], []
        for s in stmts:
            for n, p in walk(s):
                if self.wrapmode and n["type"] == "AstExprCall" and n["func"]["type"] != "AstExprLocal":
                    cc = self.const_call(n)
                    if cc is not None:
                        tb, fld, a0 = self._last_wrap
                        na.append((cc[0], cc[1], tb, fld, a0))
                    continue
                if n["type"] == "AstExprCall" and n["func"]["type"] == "AstExprLocal":
                    fn = n["func"]["local"]["name"]
                    if fn in self.builders and n["args"]:
                        i = self.ha_index(n["args"][0])
                        if i is not None: entries.append(i)
                    elif fn == self.NA and len(n["args"]) == 3:
                        from cff_old import numval
                        a, b = numval(n["args"][0]), numval(n["args"][1])
                        if a is not None and b is not None:
                            na.append((int(a), int(b)))
        if self.wrapmode:
            yWv = None
            for s in stmts:
                if s["type"] == "AstStatAssign":
                    for var, val in zip(s["vars"], s["values"]):
                        if var["type"] == "AstExprLocal" and var["local"]["name"] == self.yW:
                            yWv = val
            if yWv is not None:
                for n, p in walk(yWv):
                    i = self.ha_index(n) if n["type"] in ("AstExprConstantNumber",) else None
                    if i is not None: succ.append(i)
            return dict(succ=sorted(set(succ)), entries=sorted(set(entries)), na=sorted(set(na)))
        # successors: HA refs not inside builder calls
        ent_set = set()
        for s in stmts:
            for n, p in walk(s):
                if n["type"] == "AstExprCall" and n["func"]["type"] == "AstExprLocal" and n["func"]["local"]["name"] in self.builders:
                    ent_set.add(n["args"][0]["location"])
        for s in stmts:
            for n, p in walk(s):
                i = self.ha_index(n) if n["type"] == "AstExprIndexExpr" else None
                if i is not None and n["location"] not in ent_set:
                    succ.append(i)
        return dict(succ=sorted(set(succ)), entries=sorted(set(entries)), na=sorted(set(na)))

    def find_main(self):
        # return (wf(HA[k],{}))(...)
        for n, p in walk(self.ast["root"]):
            if n["type"] == "AstExprCall" and n["func"]["type"] == "AstExprLocal" and n["func"]["local"]["name"] in self.builders:
                if n["args"] and self.ha_index(n["args"][0]) is not None:
                    # outside executor?
                    a = self.src.span(n)[0]; b0, b1 = self.src.span(self.ex)
                    if not (b0 <= a < b1):
                        return self.ha_index(n["args"][0])
        raise Exception("main not found")

    def oracle(self):
        self.find_HA()
        self.info = {X: self.scan_block(X, st) for X, st in self.iter_block_stmts()}
        self.main = self.find_main()
        ranges = [(lo, hi) for lo, hi, st in self.leaves] if self.leaves is not None else None
        binfo = dict(self.info)
        if self.wrapmode:
            binfo["__lits__"] = dict(self.lits)
            self.wraptables = sorted({k[2] for i in self.info.values() for k in i["na"] if len(k) > 2})
        out, err = run_oracle(self.path, self.ex, self.wi, binfo, self.NA, self.HA, self.main, self.yt,
                              list(self.vmparams) + ["__WR_" + t for t in getattr(self, "wraptables", [])], ranges=ranges)
        self.ytof, self.succmap, self.entrymap, self.consts, self.warn = {}, {}, {}, {}, []
        self.havals, self.roles = {}, {}
        ended = None
        for line in out.splitlines():
            parts = line.split(" ")
            t = parts[0]
            if t == "B":
                self.ytof[int(parts[1])] = float(parts[2])
                if self.leaves is not None and len(parts) > 3:
                    li = int(parts[3])
                    self.blocks[int(parts[1])] = (self.leaves[li][2], None)
                    self.info[int(parts[1])] = self.info[li] if False else self.scan_block(int(parts[1]), self.leaves[li][2])
            elif t == "S": self.succmap[(int(parts[1]), int(parts[2]))] = int(parts[3])
            elif t == "E": self.entrymap[int(parts[1])] = int(parts[2])
            elif t == "K": self.consts[(int(parts[1]), int(parts[2]), int(parts[3]))] = parts[4]
            elif t == "W": self.warn.append(line)
            elif t == "H": self.havals[int(parts[1])] = parts[2]
            elif t == "P": self.roles[parts[1]] = parts[2]
            elif t.startswith("END"): ended = line
        return out, err, ended

if __name__ == "__main__":
    c = CFF(sys.argv[1])
    print("yW", c.yW, "yt", c.yt, "NA", c.NA, "wh", c.wh, "builders", c.builders)
    out, err, ended = c.oracle()
    print("HA", c.HA, "main", c.main)
    print("blocks reached", len(c.ytof), "of", len(c.blocks), "consts", len(c.consts), "entries", len(c.entrymap))
    print("warn", c.warn[:10]); print(ended); print(err[-2000:])
    print(out[:500] if not c.ytof else "")
