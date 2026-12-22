"""Lightweight Lua IR (tuples) + JSON-AST conversion + pretty printer.

Expr:
  ('k', v)               constant: None/True/False/int/float/bytes
  ('r', name)            VM register (before renaming)
  ('v', name)            named variable
  ('g', name)            global (name is str)
  ('idx', obj, key)
  ('call', f, args)
  ('mcall', obj, name, args)
  ('bin', op, a, b)
  ('un', op, a)
  ('tbl', items)         items: list of (key|None, value)
  ('fn', fid)            closure reference
  ('va',)                ...
  ('ifx', c, a, b)
  ('raw', text)
Stmt:
  ('asg', targets, values)
  ('local', names, values)
  ('expr', callexpr)
  ('ret', values)
  ('if', cond, then, else)
  ('while', cond, body)
  ('repeat', body, cond)
  ('fornum', var, start, stop, step, body)
  ('forin', vars, exprs, body)
  ('do', body)
  ('break',)
  ('continue',)
  ('goto', label) / ('label', name)
  ('comment', text)
"""
import math, re

BINOPS = {"Add": "+", "Sub": "-", "Mul": "*", "Div": "/", "FloorDiv": "//", "Mod": "%", "Pow": "^",
          "Concat": "..", "CompareNe": "~=", "CompareEq": "==", "CompareLt": "<", "CompareLe": "<=",
          "CompareGt": ">", "CompareGe": ">=", "And": "and", "Or": "or"}
UNOPS = {"Not": "not", "Minus": "-", "Len": "#"}


def sbytes(s):
    return s.encode("utf-8", "surrogateescape")


def num(v):
    if isinstance(v, float) and v.is_integer() and abs(v) < 2 ** 63:
        return int(v)
    return v


def from_json(e, ctx):
    """convert luau-ast JSON expr into IR. ctx.local(name) -> expr for locals"""
    t = e["type"]
    if t == "AstExprGroup":
        return from_json(e["expr"], ctx)
    if t == "AstExprLocal":
        return ctx.local(e["local"]["name"])
    if t == "AstExprGlobal":
        return ("g", e["global"])
    if t == "AstExprConstantNumber":
        return ("k", num(e["value"]))
    if t == "AstExprConstantString":
        return ("k", sbytes(e["value"]))
    if t == "AstExprConstantBool":
        return ("k", e["value"])
    if t == "AstExprConstantNil":
        return ("k", None)
    if t == "AstExprVarargs":
        return ("va",)
    if t == "AstExprIndexExpr":
        hook = ctx.index_hook(e)
        if hook is not None:
            return hook
        return ("idx", from_json(e["expr"], ctx), from_json(e["index"], ctx))
    if t == "AstExprIndexName":
        return ("idx", from_json(e["expr"], ctx), ("k", e["index"].encode()))
    if t == "AstExprCall":
        hook = ctx.call_hook(e)
        if hook is not None:
            return hook
        args = [from_json(a, ctx) for a in e["args"]]
        if e.get("self"):
            f = e["func"]
            return ("mcall", from_json(f["expr"], ctx), f["index"], args)
        return ("call", from_json(e["func"], ctx), args)
    if t == "AstExprBinary":
        return ("bin", BINOPS[e["op"]], from_json(e["left"], ctx), from_json(e["right"], ctx))
    if t == "AstExprUnary":
        return ("un", UNOPS[e["op"]], from_json(e["expr"], ctx))
    if t == "AstExprTable":
        items = []
        for it in e["items"]:
            if it["kind"] == "item":
                items.append((None, from_json(it["value"], ctx)))
            elif it["kind"] == "record":
                items.append((("k", sbytes(it["key"]["value"])) if it["key"]["type"] == "AstExprConstantString" else from_json(it["key"], ctx), from_json(it["value"], ctx)))
            else:
                items.append((from_json(it["key"], ctx), from_json(it["value"], ctx)))
        return ("tbl", items)
    if t == "AstExprIfElse":
        return ("ifx", from_json(e["condition"], ctx), from_json(e["trueExpr"], ctx), from_json(e["falseExpr"], ctx))
    if t == "AstExprTypeAssertion":
        return from_json(e["expr"], ctx)
    return ctx.raw(e)


def stmt_from_json(s, ctx):
    t = s["type"]
    if t == "AstStatAssign":
        vals = [from_json(v, ctx) for v in s["values"]]
        tg = [ctx.target(v) if hasattr(ctx, "target") else from_json(v, ctx) for v in s["vars"]]
        return [("asg", tg, vals)]
    if t == "AstStatCompoundAssign":
        var = from_json(s["var"], ctx)
        return [("asg", [var], [("bin", BINOPS[s["op"]], var, from_json(s["value"], ctx))])]
    if t == "AstStatExpr":
        return [("expr", from_json(s["expr"], ctx))]
    if t == "AstStatLocal":
        names = [ctx.declare(v["name"]) for v in s["vars"]]
        return [("local", names, [from_json(v, ctx) for v in s["values"]])]
    if t == "AstStatReturn":
        return [("ret", [from_json(v, ctx) for v in s["list"]])]
    if t == "AstStatBlock":
        body = []
        for x in s["body"]:
            body += stmt_from_json(x, ctx)
        return [("do", body)]
    if t == "AstStatIf":
        th = []
        for x in s["thenbody"]["body"]:
            th += stmt_from_json(x, ctx)
        el = []
        if s.get("elsebody"):
            eb = s["elsebody"]
            if eb["type"] == "AstStatIf":
                el = stmt_from_json(eb, ctx)
            else:
                for x in eb["body"]:
                    el += stmt_from_json(x, ctx)
        return [("if", from_json(s["condition"], ctx), th, el)]
    if t == "AstStatWhile":
        body = []
        for x in s["body"]["body"]:
            body += stmt_from_json(x, ctx)
        return [("while", from_json(s["condition"], ctx), body)]
    if t == "AstStatBreak":
        return [("break",)]
    if t == "AstStatContinue":
        return [("continue",)]
    return [("raw", ctx.rawtext(s))]


# ---------------------------------------------------------------- printer
PREC = {"or": 1, "and": 2, "<": 3, ">": 3, "<=": 3, ">=": 3, "~=": 3, "==": 3, "..": 5, "+": 6, "-": 6,
        "*": 7, "/": 7, "//": 7, "%": 7, "unary": 8, "^": 10}
RIGHT = {"..", "^"}
KEYWORDS = set("and break do else elseif end false for function if in local nil not or repeat return then true until while continue goto".split())
IDENT = re.compile(rb"^[A-Za-z_][A-Za-z0-9_]*$")


def lua_str(b):
    if isinstance(b, str):
        b = b.encode()
    try:
        s = b.decode("utf-8")
        ok_utf8 = True
    except UnicodeDecodeError:
        ok_utf8 = False
    out = []
    q = '"'
    if ok_utf8:
        for ch in s:
            o = ord(ch)
            if ch == "\\": out.append("\\\\")
            elif ch == '"': out.append('\\"')
            elif ch == "\n": out.append("\\n")
            elif ch == "\r": out.append("\\r")
            elif ch == "\t": out.append("\\t")
            elif o < 32 or o == 127: out.append("\\%d" % o)
            else: out.append(ch)
    else:
        prev_esc = False
        for c in b:
            ch = chr(c)
            if ch == "\\": out.append("\\\\")
            elif ch == '"': out.append('\\"')
            elif ch == "\n": out.append("\\n")
            elif 32 <= c < 127:
                if prev_esc and ch.isdigit():
                    out.append("\\%03d" % c)
                    prev_esc = True
                    continue
                out.append(ch)
            else:
                out.append("\\%d" % c)
                prev_esc = True
                continue
            prev_esc = False
    return q + "".join(out) + q


def lua_num(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if math.isnan(v): return "(0/0)"
    if math.isinf(v): return "math.huge" if v > 0 else "-math.huge"
    if v.is_integer() and abs(v) < 2 ** 63: return str(int(v))
    r = repr(v)
    return r


def is_name(b):
    return isinstance(b, bytes) and IDENT.match(b) and b.decode() not in KEYWORDS


class Printer:
    def __init__(self, funcs=None, indent="\t"):
        self.funcs = funcs or {}
        self.ind = indent

    def expr(self, e, prec=0, lvl=0):
        t = e[0]
        if t == "k":
            v = e[1]
            if v is None: return "nil"
            if v is True: return "true"
            if v is False: return "false"
            if isinstance(v, bytes): return lua_str(v)
            s = lua_num(v)
            if s.startswith("-") and prec >= PREC["unary"]: return "(" + s + ")"
            return s
        if t in ("r", "v"):
            return e[1]
        if t == "g":
            return e[1]
        if t == "va":
            return "..."
        if t == "idx":
            o = self.prefix(e[1], lvl)
            k = e[2]
            if k[0] == "k" and is_name(k[1]):
                return o + "." + k[1].decode()
            return o + "[" + self.expr(k, 0, lvl) + "]"
        if t == "call":
            return self.prefix(e[1], lvl) + "(" + self.elist(e[2], lvl) + ")"
        if t == "mcall":
            return self.prefix(e[1], lvl) + ":" + e[2] + "(" + self.elist(e[3], lvl) + ")"
        if t == "bin" and e[1] == "..":
            parts = []
            stack = [e]
            while stack:
                x = stack.pop()
                if x[0] == "bin" and x[1] == "..":
                    stack.append(x[3]); stack.append(x[2])
                else:
                    parts.append(x)
            if len(parts) > 60:
                return "table.concat({" + ", ".join(self.expr(x, 0, lvl) for x in parts) + "})"
        if t == "bin":
            op = e[1]
            p = PREC[op]
            if op in ("and", "or") and e[3][0] == "bin" and e[3][1] == op:
                s = self.expr(e[2], p, lvl) + " " + op + " " + self.expr(e[3], p, lvl)
            elif op in RIGHT:
                s = self.expr(e[2], p + 1, lvl) + " " + op + " " + self.expr(e[3], p, lvl)
            else:
                s = self.expr(e[2], p, lvl) + " " + op + " " + self.expr(e[3], p + 1, lvl)
            return "(" + s + ")" if p < prec else s
        if t == "un":
            op = e[1]
            inner = self.expr(e[2], PREC["unary"], lvl)
            s = (op + " " + inner) if op == "not" else (op + inner)
            if op == "-" and inner.startswith("-"): s = "-(" + inner + ")"
            return "(" + s + ")" if PREC["unary"] < prec else s
        if t == "tbl":
            return self.table(e[1], lvl)
        if t == "fn":
            f = self.funcs.get(e[1])
            if f is None:
                return "function() --[[ missing %s ]] end" % (e[1],)
            return self.function(f, lvl)
        if t == "ifx":
            s = "if " + self.expr(e[1], 0, lvl) + " then " + self.expr(e[2], 0, lvl) + " else " + self.expr(e[3], 0, lvl)
            return "(" + s + ")" if prec > 0 else s
        if t == "raw":
            return "--[[raw]] " + e[1]
        if t == "paren":
            return "(" + self.expr(e[1], 0, lvl) + ")"
        if t == "MULTI":
            return self.elist(e[1], lvl)
        # debug forms for not-yet-lowered VM nodes
        parts = []
        for x in e[1:]:
            if isinstance(x, tuple) and x and isinstance(x[0], str): parts.append(self.expr(x, 0, lvl))
            elif isinstance(x, list): parts.append("[" + ", ".join(self.expr(y, 0, lvl) if isinstance(y, tuple) else repr(y) for y in x) + "]")
            else: parts.append(repr(x))
        return "<" + t + (" " + " ".join(parts) if parts else "") + ">"

    def elist(self, lst, lvl):
        return ", ".join(x for x in (self.expr(a, 0, lvl) for a in lst) if x != "")

    def prefix(self, e, lvl):
        s = self.expr(e, 0, lvl)
        if e[0] in ("r", "v", "g", "idx", "call", "mcall", "paren"):
            return s
        return "(" + s + ")"

    def table(self, items, lvl):
        if not items:
            return "{}"
        parts = []
        for k, v in items:
            if k is None:
                parts.append(self.expr(v, 0, lvl + 1))
            elif k[0] == "k" and is_name(k[1]):
                parts.append(k[1].decode() + " = " + self.expr(v, 0, lvl + 1))
            else:
                parts.append("[" + self.expr(k, 0, lvl + 1) + "] = " + self.expr(v, 0, lvl + 1))
        one = "{" + ", ".join(parts) + "}"
        if len(one) <= 100 and "\n" not in one:
            return one
        pad = self.ind * (lvl + 1)
        return "{\n" + "".join(pad + p + ",\n" for p in parts) + self.ind * lvl + "}"

    def function(self, f, lvl, name=None):
        params = list(f.get("params", []))
        if f.get("vararg"): params.append("...")
        head = "function" + ((" " + name) if name else "") + "(" + ", ".join(params) + ")"
        body = self.block(f["body"], lvl + 1)
        return head + "\n" + body + self.ind * lvl + "end"

    def block(self, stmts, lvl):
        return "".join(self.stmt(s, lvl) for s in stmts)

    def stmt(self, s, lvl):
        pad = self.ind * lvl
        t = s[0]
        if t == "asg":
            # local function sugar
            r = ", ".join(self.expr(x, 0, lvl) for x in s[1]) + " = " + ", ".join(self.expr(x, 0, lvl) for x in s[2])
            return pad + (";" if r.startswith("(") else "") + r + "\n"
        if t == "local":
            if len(s[1]) == 1 and len(s[2]) == 1 and s[2][0][0] == "fn" and s[2][0][1] in self.funcs and s[2][0][1] not in getattr(self, "_nolocalfn", ()):
                f = self.funcs[s[2][0][1]]
                if f.get("selfref") == s[1][0]:
                    return pad + "local " + self.function(f, lvl, s[1][0]) + "\n"
            if not s[2]:
                return pad + "local " + ", ".join(s[1]) + "\n"
            return pad + "local " + ", ".join(s[1]) + " = " + ", ".join(self.expr(x, 0, lvl) for x in s[2]) + "\n"
        if t == "expr":
            r = self.expr(s[1], 0, lvl)
            return pad + (";" if r.startswith("(") else "") + r + "\n"
        if t == "ret":
            r = self.elist(s[1], lvl)
            if not r: return pad + "return\n"
            return pad + "return " + r + "\n"
        if t == "if":
            out = pad + "if " + self.expr(s[1], 0, lvl) + " then\n" + self.block(s[2], lvl + 1)
            el = s[3]
            while len(el) == 1 and el[0][0] == "if":
                e2 = el[0]
                out += pad + "elseif " + self.expr(e2[1], 0, lvl) + " then\n" + self.block(e2[2], lvl + 1)
                el = e2[3]
            if el:
                out += pad + "else\n" + self.block(el, lvl + 1)
            return out + pad + "end\n"
        if t == "while":
            return pad + "while " + self.expr(s[1], 0, lvl) + " do\n" + self.block(s[2], lvl + 1) + pad + "end\n"
        if t == "repeat":
            return pad + "repeat\n" + self.block(s[1], lvl + 1) + pad + "until " + self.expr(s[2], 0, lvl) + "\n"
        if t == "fornum":
            rng = [self.expr(s[2], 0, lvl), self.expr(s[3], 0, lvl)]
            if s[4] is not None and not (s[4][0] == "k" and s[4][1] == 1):
                rng.append(self.expr(s[4], 0, lvl))
            return pad + "for " + s[1] + " = " + ", ".join(rng) + " do\n" + self.block(s[5], lvl + 1) + pad + "end\n"
        if t == "forin":
            return pad + "for " + ", ".join(s[1]) + " in " + ", ".join(self.expr(x, 0, lvl) for x in s[2]) + " do\n" + self.block(s[3], lvl + 1) + pad + "end\n"
        if t == "do":
            return pad + "do\n" + self.block(s[1], lvl + 1) + pad + "end\n"
        if t == "break":
            return pad + "break\n"
        if t == "continue":
            return pad + "continue\n"
        if t == "goto":
            return pad + "goto " + str(s[1]) + "\n"
        if t == "label":
            return pad + "::" + str(s[1]) + "::\n"
        if t == "comment":
            return pad + "-- " + s[1] + "\n"
        if t == "raw":
            return pad + "--[[raw]] " + s[1] + "\n"
        return pad + "--[[?stmt %s]]\n" % (t,)
