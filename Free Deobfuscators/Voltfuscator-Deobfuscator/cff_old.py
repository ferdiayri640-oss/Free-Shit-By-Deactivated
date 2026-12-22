"""Voltfuscator v7.5/v7.6 (dsc.gg builds): plain-number state machine, wrapper-table constant decoding."""
import sys, collections, subprocess
from astutil import *
from blocks import find_executor, is_local
from cff import unparen
from harness import lua_long, LUAU, cut_prefix
import os

CMP = {"CompareGt", "CompareLt", "CompareGe", "CompareLe"}


def numval(e):
    e = unparen(e)
    if e["type"] == "AstExprConstantNumber":
        return e["value"]
    if e["type"] == "AstExprUnary" and e["op"] == "Minus":
        v = numval(e["expr"])
        return -v if v is not None else None
    return None


class CFFOld:
    flavor = "old"

    def __init__(self, path):
        self.path = path
        self.ast = parse_file(path)
        self.src = Src(open(path, "rb").read())
        self.ex, self.wi = find_executor(self.ast["root"])
        self.yW = self.ex["args"][0]["name"]
        self.yh, self.yF, self.yL = [a["name"] for a in self.ex["args"][1:]]
        self.yt = None
        loop = self.ex["body"]["body"][self.wi]["body"]["body"]
        # L = v*K + C
        first = loop[0]
        self.Lname = first["vars"][0]["local"]["name"] if first["type"] == "AstStatAssign" else None
        self.Lexpr = first["values"][0] if first["type"] == "AstStatAssign" else None
        self.tree = loop[1:]
        self.retreg = None
        for st in self.ex["body"]["body"][self.wi + 1:]:
            if st["type"] == "AstStatReturn" and len(st["list"]) == 1:
                e = st["list"][0]
                if e["type"] == "AstExprCall" and len(e["args"]) == 1 and e["args"][0]["type"] == "AstExprLocal":
                    self.retreg = e["args"][0]["local"]["name"]
        self.find_wrappers()
        self.find_builders()
        self.blocks = {}
        self.NA = None
        self.HA = None

    # ------------------------------------------------------------ L value
    def Lval(self, X):
        def ev(e):
            e = unparen(e)
            t = e["type"]
            if t == "AstExprConstantNumber": return e["value"]
            if t == "AstExprLocal" and e["local"]["name"] == self.yW: return X
            if t == "AstExprBinary":
                a, b = ev(e["left"]), ev(e["right"])
                return {"Add": a + b, "Sub": a - b, "Mul": a * b}[e["op"]]
            if t == "AstExprUnary" and e["op"] == "Minus": return -ev(e["expr"])
            raise Exception("L expr")
        v = ev(self.Lexpr)
        return int(v) if float(v).is_integer() else v

    # ------------------------------------------------------------ wrappers: local T = {k=function(Z,v,G) return f(Z+c,v,G) end}
    def find_wrappers(self):
        self.wrappers = {}      # (tablename_declloc, field) -> (offset, fname)
        self.wrapper_names = collections.defaultdict(dict)
        for n, p in walk(self.ast["root"]):
            if n["type"] != "AstStatLocal" or len(n["vars"]) != 1 or not n["values"]: continue
            t = n["values"][0]
            if t["type"] != "AstExprTable" or not t["items"]: continue
            ok = True
            fields = {}
            for it in t["items"]:
                if it["kind"] != "record" or it["value"]["type"] != "AstExprFunction":
                    ok = False; break
                fn = it["value"]
                body = fn["body"]["body"]
                if len(body) != 1 or body[0]["type"] != "AstStatReturn" or len(fn["args"]) != 3:
                    ok = False; break
                c = body[0]["list"][0]
                if c["type"] != "AstExprCall" or c["func"]["type"] != "AstExprLocal" or len(c["args"]) != 3:
                    ok = False; break
                a0 = unparen(c["args"][0])
                off = 0
                if a0["type"] == "AstExprBinary" and a0["op"] in ("Add", "Sub"):
                    k = numval(a0["right"])
                    if k is None: ok = False; break
                    off = k if a0["op"] == "Add" else -k
                elif a0["type"] != "AstExprLocal":
                    ok = False; break
                key = it["key"]["value"] if it["key"]["type"] == "AstExprConstantString" else None
                fields[key] = (off, c["func"]["local"]["name"])
            if ok and fields:
                v = n["vars"][0]
                self.wrapper_names[(v["name"], v["location"])] = fields
        fnames = collections.Counter(f for d in self.wrapper_names.values() for o, f in d.values())
        self.decoder = fnames.most_common(1)[0][0] if fnames else None

    def const_call(self, e):
        """if e is wrapper.field(a, b, L) return (a+off, b) else None"""
        f = unparen(e["func"])
        if f["type"] not in ("AstExprIndexName", "AstExprIndexExpr"): return None
        base = unparen(f["expr"])
        if base["type"] != "AstExprLocal": return None
        key = (base["local"]["name"], base["local"]["location"])
        fields = self.wrapper_names.get(key)
        if not fields: return None
        field = f["index"] if f["type"] == "AstExprIndexName" else (f["index"].get("value") if f["index"]["type"] == "AstExprConstantString" else None)
        if field not in fields or len(e["args"]) != 3: return None
        a, b = numval(e["args"][0]), numval(e["args"][1])
        if a is None or b is None: return None
        off, fname = fields[field]
        self._last_wrap = (base["local"]["name"], field, a)
        return (a + off, b, fname)

    # ------------------------------------------------------------ builders
    def find_builders(self):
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
            inner = None
            for st in v["body"]["body"]:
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

    # ------------------------------------------------------------ dispatch
    def resolve(self, X):
        stmts = self.tree
        while True:
            if len(stmts) == 1 and stmts[0]["type"] == "AstStatIf" and self.is_cmp(stmts[0]["condition"]):
                st = stmts[0]
                if self.eval_cmp(st["condition"], X):
                    stmts = st["thenbody"]["body"]
                else:
                    eb = st.get("elsebody")
                    if eb is None: return None
                    stmts = [eb] if eb["type"] == "AstStatIf" else eb["body"]
                continue
            return stmts

    def is_cmp(self, c):
        c = unparen(c)
        if c["type"] != "AstExprBinary" or c["op"] not in CMP: return False
        return (is_local(unparen(c["left"]), self.yW) and numval(c["right"]) is not None) or \
               (is_local(unparen(c["right"]), self.yW) and numval(c["left"]) is not None)

    def eval_cmp(self, c, X):
        c = unparen(c)
        if is_local(unparen(c["left"]), self.yW):
            a, b = X, numval(c["right"])
        else:
            a, b = numval(c["left"]), X
        return {"CompareGt": a > b, "CompareLt": a < b, "CompareGe": a >= b, "CompareLe": a <= b}[c["op"]]

    def ha_index(self, e):
        return None

    def literal_state(self, e):
        v = numval(e)
        if v is None: return None
        return v

    def term_targets(self, stmts):
        """targets (numeric) in the last yW assignment + entry states used by builders"""
        last = None
        for s in stmts:
            if s["type"] == "AstStatAssign":
                for var, val in zip(s["vars"], s["values"]):
                    if var["type"] == "AstExprLocal" and var["local"]["name"] == self.yW:
                        last = val
        out = []
        if last is not None:
            v = unparen(last)
            if numval(v) is not None:
                out.append(numval(v))
            elif v["type"] == "AstExprBinary" and v["op"] == "Or":
                l = unparen(v["left"])
                if l["type"] == "AstExprBinary" and l["op"] == "And" and numval(l["right"]) is not None and numval(v["right"]) is not None:
                    out += [numval(l["right"]), numval(v["right"])]
        ents = []
        for s in stmts:
            for n, p in walk(s):
                if n["type"] == "AstExprCall" and n["func"]["type"] == "AstExprLocal" and n["func"]["local"]["name"] in self.builders and n["args"]:
                    v = numval(n["args"][0])
                    if v is not None: ents.append(v)
        return out, ents

    def find_main(self):
        b0, b1 = self.src.span(self.ex)
        for n, p in walk(self.ast["root"]):
            if n["type"] == "AstExprCall" and n["func"]["type"] == "AstExprLocal" and n["func"]["local"]["name"] in self.builders and n["args"]:
                a = self.src.span(n)[0]
                if not (b0 <= a < b1) and numval(n["args"][0]) is not None:
                    return numval(n["args"][0])
        raise Exception("main not found")

    def oracle(self):
        self.main = self.find_main()
        self.ytof, self.succmap, self.entrymap, self.consts, self.warn = {}, {}, {}, {}, []
        self.havals, self.roles = {}, {}
        # BFS
        q = [self.main]
        self.entrymap[self.main] = self.main
        sites = []
        while q:
            X = q.pop()
            if X in self.blocks: continue
            stmts = self.resolve(X)
            if stmts is None:
                self.warn.append("W noblock %s" % X); continue
            self.blocks[X] = (stmts, None)
            self.ytof[X] = 0
            succ, ents = self.term_targets(stmts)
            for Y in succ:
                self.succmap[(X, Y)] = Y
                q.append(Y)
            for E in ents:
                self.entrymap[E] = E
                q.append(E)
            for s in stmts:
                for n, p in walk(s):
                    if n["type"] == "AstExprCall":
                        cc = self.const_call(n)
                        if cc: sites.append((X, cc))
        self.sites = sites
        out, err = self.run_oracle(sites)
        ended = None
        for line in out.splitlines():
            parts = line.split(" ")
            if parts[0] == "K":
                self.consts[(int(parts[1]), parts[2], parts[3])] = parts[4]
            elif parts[0] == "P":
                self.roles[parts[1]] = parts[2]
            elif parts[0].startswith("END"):
                ended = line
        return out, err, ended

    def run_oracle(self, sites, timeout=600):
        data = self.src.data
        first = self.ex["body"]["body"][0]
        ins = self.src.span(first)[0]
        dec = sorted({fname for X, (a, b, fname) in sites})
        params = self.vmparams
        hook = (b" if __VH then return __VH({" + ",".join("%s=%s" % (d, d) for d in dec).encode() + b"},{" +
                ",".join("%s=%s" % (p, p) for p in params).encode() + b"}) end ")
        patched = cut_prefix(data[:ins] + hook + data[ins:])
        lines = ["local SITES = {"]
        for X, (a, b, fname) in sites:
            lines.append("{%r,%r,%r,%r,%r}," % (X, a, b, self.Lval(X), fname))
        lines.append("}")
        harness = r'''
local function hex(s) return (s:gsub(".", function(c) return string.format("%02x", string.byte(c)) end)) end
local function ser(v)
	local t = type(v)
	if t == "string" then return "s" .. hex(v)
	elseif t == "number" then
		if v ~= v then return "nnan" end
		if v == math.huge then return "ninf" elseif v == -math.huge then return "n-inf" end
		return "n" .. string.format("%.17g", v)
	elseif t == "boolean" then return "b" .. tostring(v)
	elseif t == "nil" then return "x"
	else return "?" .. t end
end
function __VH(decs, params)
	local out = {}
	local G = __MOCKENV
	local known = {}
	for _, n in ipairs({"select","getmetatable","setmetatable","newproxy","unpack","rawget","rawset","rawequal","type","typeof","pcall","error","tostring","tonumber","next","pairs","ipairs","getfenv","setfenv"}) do
		if G[n] ~= nil then known[G[n]] = n end
	end
	if table.unpack then known[table.unpack] = known[table.unpack] or "unpack" end
	known[G] = "ENV"
	for k, v in pairs(params) do table.insert(out, "P " .. k .. " " .. (known[v] or ("?" .. type(v)))) end
	for _, s in ipairs(SITES) do
		local f = decs[s[5]]
		local ok, v = pcall(f, s[2], s[3], s[4])
		local fs = function(x) return type(x) == "number" and string.format("%.17g", x) or tostring(x) end
		table.insert(out, "K " .. s[1] .. " " .. fs(s[2]) .. " " .. fs(s[3]) .. " " .. (ok and ser(v) or "!err"))
	end
	print(table.concat(out, "\n"))
	error("__VOLT_DONE", 0)
end
'''
        out = (open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "mockenv.lua")).read() + "\n" + "\n".join(lines) + "\n" + harness).encode()
        out += b"\nlocal SRC = " + lua_long(patched) + b"\n"
        out += b"local f = assert(loadstring(SRC, '=target'))\nsetfenv(f, __MOCKENV)\n__MOCKENV.__VH = __VH\n"
        out += b"local ok, err = pcall(f)\nprint('END', ok, err)\n"
        hp = "/tmp/harness_old_%d.lua" % os.getpid()
        open(hp, "wb").write(out)
        r = subprocess.run([LUAU, hp], capture_output=True, timeout=timeout)
        return r.stdout.decode("latin1"), r.stderr.decode("latin1")


if __name__ == "__main__":
    c = CFFOld(sys.argv[1])
    print("yW", c.yW, "L", c.Lname, "decoder", c.decoder, "wrappers", len(c.wrapper_names), "builders", c.builders, "retreg", c.retreg)
    out, err, ended = c.oracle()
    print("main", c.main, "blocks", len(c.blocks), "sites", len(c.sites), "consts", len(c.consts), c.warn[:5], ended)
    print(err[-1000:])
    import itertools
    print(list(itertools.islice(c.consts.items(), 10)))
