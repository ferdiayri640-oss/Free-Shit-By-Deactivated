import json, subprocess, os, shutil
_BUNDLED_AST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin", "luau-ast")
LUAU_AST = os.environ.get("VOLTDEOB_LUAU_AST") or (_BUNDLED_AST if os.path.isfile(_BUNDLED_AST) else None) or shutil.which("luau-ast") or _BUNDLED_AST

def parse_file(path):
    r = subprocess.run([LUAU_AST, path], capture_output=True)
    if r.returncode != 0:
        why = (r.stderr or r.stdout or b"").decode("utf-8", "replace").strip()[-600:]
        raise RuntimeError("luau-ast failed (exit %d): %s" % (r.returncode, why or "no output"))
    out = r.stdout
    return json.loads(out)

def loc(node):
    a, b = node["location"].split(" - ")
    l1, c1 = map(int, a.split(","))
    l2, c2 = map(int, b.split(","))
    return l1, c1, l2, c2

class Src:
    def __init__(self, data: bytes):
        self.data = data
        self.line_off = [0]
        for i, ch in enumerate(data):
            if ch == 10:
                self.line_off.append(i + 1)
    def off(self, line, col):
        return self.line_off[line] + col
    def span(self, node):
        l1, c1, l2, c2 = loc(node)
        return self.off(l1, c1), self.off(l2, c2)
    def text(self, node):
        a, b = self.span(node)
        return self.data[a:b]

def walk(node, parent=None):
    """yield (node, parent) for every dict node with a 'type'"""
    stack = [(node, parent)]
    while stack:
        n, p = stack.pop()
        if isinstance(n, dict):
            if "type" in n:
                yield n, p
                p2 = n
            else:
                p2 = p
            for k, v in n.items():
                if k == "local" or k == "location":
                    continue
                if isinstance(v, (dict, list)):
                    stack.append((v, p2))
        elif isinstance(n, list):
            for v in reversed(n):
                stack.append((v, p))
