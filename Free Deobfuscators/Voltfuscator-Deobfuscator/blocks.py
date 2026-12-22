import sys, collections
from astutil import *

def is_local(e, name=None):
    return e["type"] == "AstExprLocal" and (name is None or e["local"]["name"] == name)

def find_executor(root):
    for n, p in walk(root):
        if n["type"] == "AstExprFunction" and len(n["args"]) == 4:
            for i, st in enumerate(n["body"]["body"][:6]):
                if st["type"] == "AstStatWhile" and is_local(st["condition"], n["args"][0]["name"]):
                    return n, i
    raise Exception("executor not found")

def parse_guard(st, yW):
    # if yW ~= X or not (<check involving NA(k1,k,yt)>) then return (nil)() end
    if st["type"] != "AstStatIf": return None
    c = st["condition"]
    while c["type"] == "AstExprGroup": c = c["expr"]
    if c["type"] != "AstExprBinary" or c["op"] != "Or": return None
    l = c["left"]
    while l["type"] == "AstExprGroup": l = l["expr"]
    if l["type"] != "AstExprBinary" or l["op"] != "CompareNe" or not is_local(l["left"], yW): return None
    if l["right"]["type"] != "AstExprConstantNumber": return None
    X = l["right"]["value"]
    tb = st["thenbody"]["body"]
    if len(tb) != 1 or tb[0]["type"] != "AstStatReturn": return None
    call = None
    for n, p in walk(c["right"]):
        if n["type"] == "AstExprCall" and len(n["args"]) == 3:
            call = n
    if call is None: return None
    return X, call

def collect_blocks(tree, yW, out):
    """tree: AstStatBlock of a dispatch node"""
    body = tree["body"]
    if body and parse_guard(body[0], yW):
        X, call = parse_guard(body[0], yW)
        out[X] = (body[1:], call)
        return
    for st in body:
        if st["type"] == "AstStatIf":
            collect_blocks(st["thenbody"], yW, out)
            if st.get("elsebody"):
                e = st["elsebody"]
                if e["type"] == "AstStatIf":
                    collect_blocks({"body": [e]}, yW, out)
                else:
                    collect_blocks(e, yW, out)
        else:
            raise Exception("unexpected in dispatch: " + st["type"] + " " + st["location"])

if __name__ == "__main__":
    path = sys.argv[1]
    ast = parse_file(path); src = Src(open(path,'rb').read())
    ex, wi = find_executor(ast["root"])
    yW = ex["args"][0]["name"]
    wl = ex["body"]["body"][wi]
    wb = wl["body"]["body"]
    print("while body stmts:", [s["type"] for s in wb])
    blocks = {}
    for st in wb[1:]:
        collect_blocks({"body":[st]}, yW, blocks)
    print("blocks:", len(blocks))
    cnt = collections.Counter()
    for X, (stmts, call) in blocks.items():
        for s in stmts:
            cnt[s["type"]] += 1
    print(cnt)
