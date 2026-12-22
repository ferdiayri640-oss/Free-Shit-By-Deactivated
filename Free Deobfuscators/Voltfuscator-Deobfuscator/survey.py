import os
import sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from astutil import *
def find_fw(ast):
    best = None
    for n, p in walk(ast["root"]):
        if n["type"] == "AstExprFunction" and n.get("vararg") and len(n["args"]) == 8:
            body = n["body"]["body"]
            ctor = any(st["type"] == "AstStatAssign" and len(st["vars"]) >= 8 and st["values"] and st["values"][0]["type"] == "AstExprCall" for st in body[:8])
            if not ctor: continue
            for st in body:
                if st["type"] == "AstStatWhile":
                    size = len(json_dumps(st))
                    if best is None or size > best[2]:
                        best = (n, st, size)
    return (best[0], best[1]) if best else (None, None)


def json_dumps(x):
    import json
    return json.dumps(x)
def handlers(loop, src):
    body = loop["body"]["body"]
    # find the big if-tree statement
    out = {}
    def rec(stmts, opvar):
        for s in stmts:
            if s["type"] != "AstStatIf": continue
            c = s["condition"]
            if c["type"] == "AstExprBinary" and c["op"] == "CompareEq" and c["left"]["type"] == "AstExprLocal" and c["left"]["local"]["name"] == opvar and c["right"]["type"] == "AstExprConstantNumber":
                out[int(c["right"]["value"])] = s["thenbody"]["body"]
                e = s.get("elsebody")
                if e: rec([e] if e["type"] == "AstStatIf" else e["body"], opvar)
            else:
                rec(s["thenbody"]["body"], opvar)
                e = s.get("elsebody")
                if e: rec([e] if e["type"] == "AstStatIf" else e["body"], opvar)
    # opcode var = first target of fetch assignment
    opvar = None
    for s in body:
        if s["type"] == "AstStatAssign" and len(s["vars"]) >= 4 and s["values"][0]["type"] == "AstExprCall":
            opvar = s["vars"][0]["local"]["name"]
    rec(body, opvar)
    return opvar, out
if __name__ == "__main__":
    for f in sys.argv[1:]:
        ast = parse_file(f); src = Src(open(f, "rb").read())
        fw, loop = find_fw(ast)
        if not fw: print(f, "no Fw"); continue
        opvar, hs = handlers(loop, src)
        print(f, "params", [a["name"] for a in fw["args"]], "op", opvar, "handlers", len(hs), "stmts", sum(len(v) for v in hs.values()))
