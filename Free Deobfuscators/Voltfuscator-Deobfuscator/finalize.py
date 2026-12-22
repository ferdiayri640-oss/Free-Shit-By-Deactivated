"""Final cleanups on structured function bodies: sugar, local declarations, naming."""
import collections, re
import ir
from passes import rw_expr, rw_stmt, rw_body, iter_exprs, fold_node, MULTI

LOOP_KINDS = ("while", "repeat", "fornum", "forin")


# ------------------------------------------------------------------ expression sugar
def sugar_node(n):
    t = n[0]
    if t in ("call", "idx", "mcall") and n[1][0] == "paren" and n[1][1][0] in ("call", "mcall"):
        n2 = (t, n[1][1]) + n[2:]
        r = sugar_node(n2)
        return r if r is not None else n2
    if t == "call":
        f, args = n[1], n[2]
        # obj.name(obj, ...)  ->  obj:name(...)
        if f[0] == "idx" and args and f[1] == args[0] and f[1][0] in ("r", "v", "g") and f[2][0] == "k" and ir.is_name(f[2][1]):
            return ("mcall", f[1], f[2][1].decode(), args[1:])
        if f[0] == "idx" and args and f[1] == args[0] and f[1][0] == "idx" and f[2][0] == "k" and ir.is_name(f[2][1]) and pure_path(f[1]):
            return ("mcall", f[1], f[2][1].decode(), args[1:])
    if t == "unpack":
        inner = n[1]
        if inner[0] == "tbl" and all(k is None for k, v in inner[1]):
            return ("MULTI", [v for k, v in inner[1]])
        if inner[0] == "pack":
            if len(inner[1]) == 1 and inner[1][0][0] in MULTI:
                return inner[1][0]
            if not inner[1]:
                return None
        return ("call", ("g", "table.unpack"), [inner, ("k", 1), ("idx", inner, ("k", b"n"))]) if inner[0] in ("r", "v") else ("call", ("g", "table.unpack"), [inner])
    if t == "pack":
        return ("call", ("g", "table.pack"), n[1])
    if t == "paren":
        if n[1][0] not in MULTI:
            return n[1]
        return None
    if t == "ENV":
        return ("call", ("g", "getfenv"), [])
    if t == "MAINARGS":
        return ("tbl", [(None, ("va",))])
    if t == "ARGS":
        return ("call", ("g", "table.pack"), [("va",)])
    return fold_node(n)


def pure_path(e):
    while e[0] == "idx":
        if e[2][0] != "k": return False
        e = e[1]
    return e[0] in ("r", "v", "g")


# ------------------------------------------------------------------ declarations
class Ref:
    __slots__ = ("path", "clean")

    def __init__(self, path, clean):
        self.path, self.clean = path, clean


def stmt_var_refs(s, owned):
    """vars referenced directly in s (not nested bodies) with clean-def flag"""
    t = s[0]
    out = {}
    if t == "asg":
        reads = set()
        for x in s[1]:
            if x[0] not in ("r", "v"):
                reads |= {n[1] for n in iter_exprs(x) if n[0] in ("r", "v")}
        for v in s[2]:
            reads |= names_in(v)
        tg = [x[1] for x in s[1] if x[0] in ("r", "v")]
        for v in reads:
            if v in owned: out[v] = False
        for v in tg:
            if v in owned and v not in out:
                out[v] = True
        return out
    if t == "boxdecl":
        return {s[1]: True} if s[1] in owned else {}
    if t == "local":
        return {v: False for v in set().union(*[names_in(x) for x in s[2]]) if v in owned} if s[2] else {}
    return None


def names_in(e, caps=None):
    out = set()
    for n in iter_exprs(e):
        if n[0] in ("r", "v"):
            out.add(n[1])
        elif n[0] == "fn" and CAPS is not None:
            out |= set(CAPS.get(n[1], ()))
    return out


CAPS = None


def header_exprs(s):
    t = s[0]
    if t == "if": return [s[1]]
    if t == "while": return [s[1]]
    if t == "repeat": return [s[2]]
    if t == "fornum": return [s[2], s[3]] + ([s[4]] if s[4] is not None else [])
    if t == "forin": return list(s[2])
    if t in ("expr",): return [s[1]]
    if t == "ret": return list(s[1])
    return []


def sub_bodies(s):
    t = s[0]
    if t == "if": return [s[2], s[3]]
    if t == "while": return [s[2]]
    if t == "repeat": return [s[1]]
    if t in ("fornum",): return [s[5]]
    if t == "forin": return [s[3]]
    if t == "do": return [s[1]]
    return []


def place_locals(body, owned, loopvars=(), carried=()):
    """insert local declarations. body: list (mutated copy returned)"""
    blocks = {}            # id -> (list, parent_bid, parent_index, is_loop)
    refs = collections.defaultdict(list)

    def visit(lst, bid, path, is_loop):
        blocks[bid] = (lst, is_loop)
        for i, s in enumerate(lst):
            p = path + [(bid, i)]
            d = stmt_var_refs(s, owned)
            if d is not None:
                for v, clean in d.items():
                    refs[v].append(Ref(p, clean))
            else:
                hv = set()
                for e in header_exprs(s):
                    hv |= names_in(e)
                if s[0] == "fornum":
                    hv.discard(s[1])
                if s[0] == "forin":
                    for x in s[1]: hv.discard(x)
                for v in hv:
                    if v in owned:
                        refs[v].append(Ref(p, False))
                for k, sb in enumerate(sub_bodies(s)):
                    nb = "%s.%d.%d" % (bid, i, k)
                    visit(sb, nb, p, s[0] in LOOP_KINDS)
    visit(body, "0", [], False)
    inserts = collections.defaultdict(list)   # bid -> list of (index, var)
    convert = {}                               # (bid, index) -> set(vars) to declare inline
    for v, rs in refs.items():
        if v in loopvars: continue
        k = 0
        p0 = rs[0].path
        while all(len(r.path) > k + 1 for r in rs) and all(r.path[k + 1][0] == p0[k + 1][0] for r in rs):
            k += 1
        common = p0[:k + 1]
        depth = len(common) - 1
        while True:
            bid = common[depth][0]
            first = min(r.path[depth][1] for r in rs)
            at_first = [r for r in rs if r.path[depth][1] == first]
            clean = all(len(r.path) == depth + 1 and r.clean for r in at_first)
            lst, is_loop = blocks[bid]
            in_loop = any(blocks[common[d][0]][1] for d in range(depth + 1))
            if v in carried and in_loop and depth > 0:
                depth -= 1
                continue
            if clean or not is_loop or depth == 0:
                break
            depth -= 1
        if clean:
            convert.setdefault((bid, first), set()).add(v)
        else:
            inserts[bid].append((first, v))

    def rebuild(lst, bid):
        out = []
        ins = collections.defaultdict(list)
        for i, v in inserts.get(bid, []):
            ins[i].append(v)
        for i, s in enumerate(lst):
            if ins.get(i):
                out.append(("local", sorted(ins[i]), []))
            conv = convert.get((bid, i))
            subs = sub_bodies(s)
            if subs:
                new_subs = [rebuild(sb, "%s.%d.%d" % (bid, i, k)) for k, sb in enumerate(subs)]
                s = with_bodies(s, new_subs)
            if conv:
                if s[0] == "boxdecl":
                    out.append(("local", [s[1]], []))
                    continue
                tnames = [x[1] if x[0] in ("r", "v") else None for x in s[1]]
                if all(n in conv for n in tnames) and len(s[1]) >= 1:
                    out.append(("local", tnames, s[2]))
                    continue
                out.append(("local", sorted(conv), []))
            out.append(s)
        return out
    return rebuild(body, "0")


def with_bodies(s, subs):
    t = s[0]
    if t == "if": return ("if", s[1], subs[0], subs[1])
    if t == "while": return ("while", s[1], subs[0])
    if t == "repeat": return ("repeat", subs[0], s[2])
    if t == "fornum": return ("fornum", s[1], s[2], s[3], s[4], subs[0])
    if t == "forin": return ("forin", s[1], s[2], subs[0])
    if t == "do": return ("do", subs[0])
    return s


def stmt_names(s):
    out = set()
    for n in iter_exprs(s):
        if n[0] in ("r", "v"): out.add(n[1])
        elif n[0] == "fn" and CAPS is not None: out |= set(CAPS.get(n[1], ()))
    if s[0] == "local": out |= set(s[1])
    if s[0] == "fornum": out.add(s[1])
    if s[0] == "forin": out |= set(s[1])
    return out


def sink_locals(body):
    body = list(body)
    i = 0
    while i < len(body):
        s = body[i]
        if s[0] == "local" and not s[2] and len(s[1]) == 1:
            v = s[1][0]
            j = i + 1
            while j < len(body) and v not in stmt_names(body[j]):
                j += 1
            if j < len(body):
                nx = body[j]
                if nx[0] == "asg" and len(nx[1]) == 1 and nx[1][0][0] in ("r", "v") and nx[1][0][1] == v and len(nx[2]) == 1 and \
                   (nx[2][0][0] == "fn" or v not in names_in(nx[2][0])):
                    body[j] = ("local", [v], nx[2])
                    del body[i]
                    continue
        i += 1
    return body


def fold_tables(body):
    """local t = {} ; t.k = v ; t[1] = w   ->  local t = {k = v, w}"""
    out = []
    i = 0
    body = list(body)
    while i < len(body):
        s = body[i]
        if s[0] in ("local", "asg") and len(s[1]) == 1 and len(s[2]) == 1 and s[2][0][0] == "tbl":
            name = s[1][0] if s[0] == "local" else (s[1][0][1] if s[1][0][0] in ("r", "v") else None)
            if name is not None:
                items = list(s[2][0][1])
                nexti = sum(1 for k, v in items if k is None) + 1
                j = i + 1
                while j < len(body):
                    nx = body[j]
                    if not (nx[0] == "asg" and len(nx[1]) == 1 and len(nx[2]) == 1 and nx[1][0][0] == "idx" and
                            nx[1][0][1][1:] == (name,) and nx[1][0][1][0] in ("r", "v") and nx[1][0][2][0] == "k"):
                        break
                    val = nx[2][0]
                    if name in names_in(val):
                        break
                    key = nx[1][0][2]
                    if key[1] == nexti and isinstance(key[1], int) and not isinstance(key[1], bool):
                        items.append((None, val)); nexti += 1
                    elif any(k == key for k, v in items):
                        break
                    else:
                        items.append((key, val))
                    j += 1
                if j > i + 1:
                    s = (s[0], s[1], [("tbl", items)])
                    out.append(s)
                    i = j
                    continue
        subs = sub_bodies(s)
        if subs:
            s = with_bodies(s, [fold_tables(sb) for sb in subs])
        out.append(s)
        i += 1
    return out


def merge_nil_locals(body):
    out = []
    for s in body:
        subs = sub_bodies(s)
        if subs:
            s = with_bodies(s, [merge_nil_locals(sb) for sb in subs])
        isnil = s[0] == "local" and (not s[2] or all(v == ("k", None) for v in s[2]))
        if isnil and out and out[-1][0] == "local" and not out[-1][2] and out[-1][1] and len(out[-1][1]) < 12:
            out[-1] = ("local", out[-1][1] + list(s[1]), [])
            continue
        if isnil:
            s = ("local", list(s[1]), [])
        out.append(s)
    return out


def merge_local_assign(body):
    """local x; x = v  ->  local x = v"""
    body = sink_locals(body)
    out = []
    i = 0
    while i < len(body):
        s = body[i]
        subs = sub_bodies(s)
        if subs:
            s = with_bodies(s, [merge_local_assign(sb) for sb in subs])
        if s[0] == "local" and not s[2] and len(s[1]) == 1 and i + 1 < len(body):
            nx = body[i + 1]
            v = s[1][0]
            if nx[0] == "asg" and len(nx[1]) == 1 and nx[1][0][1:] == (v,) and nx[1][0][0] in ("r", "v") and len(nx[2]) == 1:
                val = nx[2][0]
                if val[0] == "fn" or v not in names_in(val):
                    out.append(("local", [v], [val]))
                    i += 2
                    continue
        out.append(s)
        i += 1
    return out


def collect_owned(body):
    owned = set()
    for s in body:
        for n in iter_exprs(s):
            if n[0] == "r":
                owned.add(n[1])
        walk_bodies(s, lambda x: owned.add(x[1]) if x[0] == "boxdecl" else None)
    return owned


def walk_bodies(s, f):
    f(s)
    for sb in sub_bodies(s):
        for x in sb:
            walk_bodies(x, f)


def loop_vars(body):
    out = set()
    for s in body:
        walk_bodies(s, lambda x: out.add(x[1]) if x[0] == "fornum" else (out.update(x[1]) if x[0] == "forin" else None))
    return out
