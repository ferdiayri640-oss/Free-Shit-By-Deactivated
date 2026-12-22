"""CFG -> structured Lua statements."""
import collections
from passes import neg, fold_node, rw_expr, rw_stmt, preds_of, iter_exprs, stmt_uses, all_targets


class StructError(Exception):
    pass


def rpo(blocks, entry):
    seen, order = set(), []
    stack = [(entry, iter(blocks[entry].succ))]
    seen.add(entry)
    while stack:
        n, it = stack[-1]
        for s in it:
            if s not in seen and s in blocks:
                seen.add(s)
                stack.append((s, iter(blocks[s].succ)))
                break
        else:
            order.append(n)
            stack.pop()
    return order[::-1]


def dominators(nodes, entry, preds):
    idx = {n: i for i, n in enumerate(nodes)}
    idom = {entry: entry}

    def intersect(a, b):
        while a != b:
            while idx[a] > idx[b]: a = idom[a]
            while idx[b] > idx[a]: b = idom[b]
        return a
    changed = True
    while changed:
        changed = False
        for n in nodes[1:]:
            ps = [p for p in preds.get(n, []) if p in idom]
            if not ps: continue
            new = ps[0]
            for p in ps[1:]:
                new = intersect(p, new)
            if idom.get(n) != new:
                idom[n] = new
                changed = True
    return idom


def dominates(idom, a, b):
    while True:
        if a == b: return True
        if b not in idom or idom[b] == b: return False
        b = idom[b]


EXIT = "__exit__"


def postdominators(blocks, nodes):
    # reverse graph rooted at EXIT
    rsucc = collections.defaultdict(list)   # reverse successors = preds in original
    rpred = collections.defaultdict(list)
    for n in nodes:
        b = blocks[n]
        if not b.succ:
            rsucc[EXIT].append(n); rpred[n].append(EXIT)
        for s in b.succ:
            if s in blocks:
                rsucc[s].append(n); rpred[n].append(s)
    # rpo on reverse graph
    seen, order = {EXIT}, []
    stack = [(EXIT, iter(rsucc[EXIT]))]
    while stack:
        n, it = stack[-1]
        for s in it:
            if s not in seen:
                seen.add(s); stack.append((s, iter(rsucc[s]))); break
        else:
            order.append(n); stack.pop()
    order = order[::-1]
    ipdom = dominators(order, EXIT, rpred)
    return {n: (d if d != EXIT else None) for n, d in ipdom.items() if n != EXIT}


class Loop:
    def __init__(self, header):
        self.header = header
        self.body = {header}
        self.latches = []
        self.follow = None
        self.fornum = None


class Structurer:
    def __init__(self, fir, max_dup=3):
        self.fir = fir
        self.blocks = fir.blocks
        self.entry = fir.entry
        self.nodes = rpo(self.blocks, self.entry)
        self.preds = preds_of(self.blocks)
        self.idom = dominators(self.nodes, self.entry, self.preds)
        self.ipdom = postdominators(self.blocks, self.nodes)
        self.find_loops()
        self.emit_count = collections.Counter()
        self.max_dup = max_dup

    def find_loops(self):
        self.loops = {}
        order = {n: i for i, n in enumerate(self.nodes)}
        for n in self.nodes:
            for s in self.blocks[n].succ:
                if s not in order: continue
                if order[s] <= order[n]:
                    if not dominates(self.idom, s, n):
                        raise StructError("irreducible")
                    L = self.loops.setdefault(s, Loop(s))
                    L.latches.append(n)
                    # natural loop body
                    stack = [n]
                    while stack:
                        x = stack.pop()
                        if x not in L.body:
                            L.body.add(x)
                            stack += [p for p in self.preds.get(x, []) if p in order]
        for h, L in self.loops.items():
            exits = []
            for x in L.body:
                for s in self.blocks[x].succ:
                    if s not in L.body and s not in exits:
                        exits.append(s)
            L.exits = exits
            if not exits:
                L.follow = None
            elif len(exits) == 1:
                L.follow = exits[0]
            else:
                pd = self.ipdom.get(h)
                while pd is not None and pd in L.body:
                    pd = self.ipdom.get(pd)
                if pd in exits:
                    L.follow = pd
                else:
                    # exit that the others don't flow into... pick the one reaching most nodes
                    def reach(x):
                        seen = set(); st = [x]
                        while st:
                            y = st.pop()
                            if y in seen or y not in self.blocks: continue
                            seen.add(y); st += self.blocks[y].succ
                        return seen
                    rs = {e: reach(e) for e in exits}
                    cands = [e for e in exits if all(e in rs[o] or o == e for o in exits)]
                    if cands:
                        L.follow = cands[0]
                    elif pd is not None:
                        L.follow = pd
                    else:
                        L.follow = max(exits, key=lambda e: len(rs[e]))

    # ------------------------------------------------------------ emission
    def run(self):
        out = []
        self.emit(self.entry, None, [], out)
        return out

    def jump(self, Y, stop, loops, out):
        """handle a jump to Y; returns True if the region ended"""
        if Y == stop:
            return True
        for depth, L in enumerate(reversed(loops)):
            if Y == L.header:
                if depth != 0: raise StructError("multi-level continue")
                out.append(("continue",))
                return True
            if Y == L.follow:
                if depth != 0: raise StructError("multi-level break")
                out.append(("break",))
                return True
        return False

    def emit(self, X, stop, loops, out, entering_loop=False):
        while X is not None:
            if not entering_loop and self.jump(X, stop, loops, out):
                return
            if X not in self.blocks:
                raise StructError("missing block %s" % X)
            if X in self.loops and not entering_loop and not any(L.header == X for L in loops):
                L = self.loops[X]
                body = []
                self.emit(X, None, loops + [L], body, entering_loop=True)
                if L.fornum:
                    v, start, limit, step = L.fornum
                    out.append(("fornum", v, start, limit, step, body))
                else:
                    out.append(("while", ("k", True), body))
                X = L.follow
                continue
            entering_loop = False
            self.emit_count[X] += 1
            if self.emit_count[X] > self.max_dup:
                raise StructError("duplication")
            b = self.blocks[X]
            L = loops[-1] if loops else None
            if L is not None and L.fornum and X == L.header:
                # header of numeric for: condition handled by the for statement
                out.extend(b.stmts)
                X = L.fornum_body
                continue
            out.extend(b.stmts)
            t = b.term
            if t[0] in ("ret", "none"):
                return
            if t[0] == "goto":
                X = t[1]
                continue
            # conditional
            c, A, B = t[1], t[2], t[3]
            j = self.ipdom.get(X)
            if L is not None and j is not None and j not in L.body:
                j = None
            if j is not None and stop is not None and j != stop and not self.reaches_before(j, stop):
                pass
            th, el = [], []
            self.branch(A, j, stop, loops, th)
            self.branch(B, j, stop, loops, el)
            if not th and el:
                out.append(("if", neg(c), el, []))
            else:
                out.append(("if", c, th, el))
            if j is None:
                return
            X = j

    def reaches_before(self, a, b):
        return True

    def branch(self, Y, j, stop, loops, out):
        if Y == j:
            return
        if self.jump(Y, stop, loops, out):
            return
        self.emit(Y, j if j is not None else stop, loops, out)


# ------------------------------------------------------------------ numeric for detection
def detect_fornum(fir, S):
    blocks = fir.blocks
    for h, L in S.loops.items():
        b = blocks[h]
        if len(b.stmts) != 1 or b.term[0] != "cgoto": continue
        s = b.stmts[0]
        if s[0] != "asg" or len(s[1]) != 1 or s[1][0][0] != "r": continue
        v = s[1][0]
        inc = s[2][0]
        if not (inc[0] == "bin" and inc[1] == "+" and inc[2] == v): continue
        step = inc[3]
        c = b.term[1]
        body_t, exit_t = b.term[2], b.term[3]
        if body_t not in L.body:
            if exit_t in L.body:
                c = neg(c); body_t, exit_t = exit_t, body_t
            else:
                continue
        limit = None
        if c[0] == "bin" and c[2] == v and c[1] in ("<=", ">="):
            if step[0] == "k" and isinstance(step[1], (int, float)):
                if (c[1] == "<=") == (step[1] > 0):
                    limit = c[3]
        elif c[0] == "bin" and c[1] == "or":
            # (n and v >= lim) or (not n and v <= lim)
            a1, a2 = c[2], c[3]
            if a1[0] == "bin" and a1[1] == "and" and a2[0] == "bin" and a2[1] == "and":
                x1, y1 = a1[2], a1[3]
                x2, y2 = a2[2], a2[3]
                if y1[0] == "bin" and y1[1] == ">=" and y1[2] == v and y2[0] == "bin" and y2[1] == "<=" and y2[2] == v and y1[3] == y2[3]:
                    limit = y1[3]
                    L.negvar = x1
        if limit is None: continue
        # preheader: the non-latch predecessor
        pre = [p for p in S.preds.get(h, []) if p not in L.body]
        if len(pre) != 1: continue
        pb = blocks[pre[0]]
        init_i = None
        for i in range(len(pb.stmts) - 1, -1, -1):
            st = pb.stmts[i]
            if st[0] == "asg" and v in st[1]:
                init_i = i
                break
        if init_i is None: continue
        st = pb.stmts[init_i]
        if len(st[1]) != 1: continue
        v0 = st[2][0]
        if v0[0] == "bin" and v0[1] == "-" and v0[3] == step:
            start = v0[2]
        elif v0[0] == "k" and step[0] == "k" and isinstance(v0[1], (int, float)):
            start = ("k", v0[1] + step[1])
        else:
            start = ("bin", "+", v0, step)
        # v must not be used after the loop (outside body) — otherwise keep while
        used_out = False
        for X, bb in blocks.items():
            if X in L.body: continue
            if X == pre[0]:
                rest = bb.stmts[init_i + 1:]
                if any(v in [("r", r) for r in stmt_uses(x)] for x in rest): used_out = True
                continue
            if any(("r", r) == v for x in bb.stmts for r in stmt_uses(x)): used_out = True
            if bb.term[0] == "cgoto" and any(n == v for n in iter_exprs(bb.term[1])): used_out = True
        if used_out: continue
        del pb.stmts[init_i]
        b.stmts = []
        L.fornum = (v[1], start, limit, step)
        L.fornum_body = body_t


# ------------------------------------------------------------------ post-processing
def is_term(stmts):
    return bool(stmts) and stmts[-1][0] in ("ret", "break", "continue")


def has_continue(body):
    for s in body:
        if s[0] == "continue": return True
        if s[0] == "if" and (has_continue(s[2]) or has_continue(s[3])): return True
        if s[0] == "do" and has_continue(s[1]): return True
    return False


def cleanup(body, in_loop=False):
    out = []
    for s in body:
        t = s[0]
        if t == "if":
            th, el = cleanup(s[2], in_loop), cleanup(s[3], in_loop)
            c = s[1]
            if not th and not el:
                if any(n[0] in ("call", "mcall") for n in iter_exprs(c)):
                    out.append(("expr", ("call", ("g", "__eval"), [c])) if False else ("if", c, [], []))
                continue
            if not th:
                c, th, el = neg(c), el, []
            # if c then x = true else x = false end  ->  x = c
            if len(th) == 1 and len(el) == 1 and th[0][0] == "asg" and el[0][0] == "asg" and th[0][1] == el[0][1] and \
               len(th[0][1]) == 1 and th[0][2] in ([("k", True)], [("k", False)]) and el[0][2] == [("k", not th[0][2][0][1])]:
                from passes import is_booly
                cc = c if th[0][2][0][1] else neg(c)
                if not is_booly(cc):
                    cc = ("un", "not", ("un", "not", cc))
                out.append(("asg", th[0][1], [cc]))
                continue
            # if c then ...; return end else REST  -> if c then ... end REST
            if el and is_term(th):
                out.append(("if", c, th, []))
                out.extend(el)
                continue
            # merge nested single if without else: if a then if b then X end end
            if not el and len(th) == 1 and th[0][0] == "if" and not th[0][3]:
                out.append(("if", ("bin", "and", c, th[0][1]), th[0][2], []))
                continue
            out.append(("if", c, th, el))
        elif t == "while":
            b = cleanup(s[2], True)
            if b and b[-1] == ("continue",):
                b = b[:-1]
            c = s[1]
            if c == ("k", True) and b and b[0][0] == "if" and b[0][2] == [("break",)] and not b[0][3]:
                c = neg(b[0][1]); b = b[1:]
                out.append(("while", c, b))
                continue
            if c == ("k", True) and b and b[-1][0] == "if" and b[-1][2] == [("break",)] and not b[-1][3] and not has_continue(b[:-1]):
                out.append(("repeat", b[:-1], b[-1][1]))
                continue
            if c == ("k", True) and b and b[-1] == ("break",) and not has_continue(b[:-1]) and not any_break(b[:-1]):
                out.append(("do", b[:-1]) if b[:-1] else ("comment", "empty loop"))
                continue
            out.append(("while", c, b))
        elif t == "fornum":
            b = cleanup(s[5], True)
            if b and b[-1] == ("continue",): b = b[:-1]
            out.append(("fornum", s[1], s[2], s[3], s[4], b))
        elif t == "forin":
            b = cleanup(s[3], True)
            if b and b[-1] == ("continue",): b = b[:-1]
            out.append(("forin", s[1], s[2], b))
        elif t == "do":
            out.append(("do", cleanup(s[1], in_loop)))
        else:
            out.append(s)
        if out and out[-1][0] in ("ret", "break", "continue"):
            break
    return out


def any_break(body):
    for s in body:
        if s[0] == "break": return True
        if s[0] == "if" and (any_break(s[2]) or any_break(s[3])): return True
        if s[0] == "do" and any_break(s[1]): return True
    return False


def state_machine(fir):
    """fallback: emit a dispatcher loop"""
    blocks = fir.blocks
    order = rpo(blocks, fir.entry)
    ids = {X: i + 1 for i, X in enumerate(order)}
    pc = ("r", "__pc")
    arms = []
    for X in order:
        b = blocks[X]
        body = list(b.stmts)
        t = b.term
        if t[0] == "goto":
            body.append(("asg", [pc], [("k", ids[t[1]])]))
        elif t[0] == "cgoto":
            body.append(("asg", [pc], [("bin", "or", ("bin", "and", t[1], ("k", ids[t[2]])), ("k", ids[t[3]]))]))
            body[-1] = ("if", t[1], [("asg", [pc], [("k", ids[t[2]])])], [("asg", [pc], [("k", ids[t[3]])])])
        elif t[0] in ("ret", "none"):
            if not body or body[-1][0] != "ret":
                body.append(("ret", []))
        arms.append((ids[X], body))
    # balanced dispatch tree (long elseif chains overflow Luau's parser)
    def tree(lo, hi):
        if hi - lo <= 8:
            chain = []
            for i, body in reversed(arms[lo:hi]):
                chain = [("if", ("bin", "==", pc, ("k", i)), body, chain)]
            return chain
        mid = (lo + hi) // 2
        return [("if", ("bin", "<", pc, ("k", arms[mid][0])), tree(lo, mid), [("do", tree(mid, hi))])]
    return [("asg", [pc], [("k", 1)]), ("while", ("k", True), tree(0, len(arms)))]


def structure_function(fir):
    from passes import liveness
    live = liveness(fir)
    try:
        S = Structurer(fir)
        carried = set()
        for h in S.loops:
            carried |= live.get(h, set())
        fir.carried = carried
        detect_fornum(fir, S)
        body = S.run()
        return cleanup(body), True
    except (StructError, RecursionError) as e:
        carried = set()
        for X, l in live.items():
            carried |= l
        fir.carried = carried
        return state_machine(fir), False
