#!/usr/bin/env python3
"""voltdeob - Voltfuscator deobfuscator.

Three engines:
  inner  : decompiles Voltfuscator's bytecode-interpreter VM (7.6 Nyx, classic 7.7, 7.7 Nyx classic,
           v8.0) back to Lua source.  Each handler of the interpreter is partially evaluated with the
           real operands, which come from the protected file itself running in a sandboxed Luau process
           (fetch, slot and constant decryption, frame checks and rolling per-instruction state replayed).
  devirt : statically lifts Voltfuscator's flattened state-machine VM back into structured Lua
           (v7.5/v7.6 dsc.gg builds, 7.7, 7.7 Nyx, 7.8).  Uses the obfuscated file's own decryption
           routines as an oracle (run inside an isolated Luau sandbox) to resolve encrypted
           transitions/constants, then decompiles (webs, propagation, CFG structuring).
  run    : executes the protected file inside a Roblox-emulating Luau sandbox and captures what the
           protected program hands to loadstring/load (stage-2 plain source), network calls
           (HttpGet/request), and console output.

usage:
  voltdeob.py <file-or-dir> [-o OUTDIR] [--inner-only | --devirt-only | --run-only] [--jobs N]
"""
import argparse, hashlib, json, os, re, sys, traceback, time
sys.setrecursionlimit(200000)
import threading
threading.stack_size(512 * 1024 * 1024)
from concurrent.futures import ProcessPoolExecutor, TimeoutError as FTimeout

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def version_of(data):
    m = re.search(rb"(?:protected using |protected by )(Voltfuscator[^\]\"]*)", data[:2000])
    return m.group(1).decode("latin1").strip() if m else "unknown"


def devirt(path, out):
    import decomp
    cls = decomp.detect_cls(path)
    L, main, funcs, stats = decomp.decompile_cff(path, cls)
    decomp.rename_all(main, funcs)
    hdr = "-- voltdeob: devirtualized Voltfuscator state-machine VM (layer 1)\n-- source: %s\n-- functions: %d structured, %d state-machine fallback\n\n" % (
        os.path.basename(path), stats.get("structured", 0), stats.get("fallback", 0))
    src = decomp.render(main, funcs, hdr)
    open(out, "w").write(src)
    return dict(stats)


def inner(path, out):
    import nyx
    src, errors = nyx.decompile(path, out, log=lambda *a: None)
    return {"errors": errors, "lines": src.count("\n")}


def sandbox(path, prefix):
    import dynrun
    files, log, err = dynrun.run(path, prefix, timeout=90)
    net = [l[4:] for l in log if l.startswith("NET ")]
    other = [l for l in log if not l.startswith(("NET ", "CAPTURE", "BEGINFILE", "HEX ", "ENDFILE"))]
    called = [l for l in log if l.startswith("PAYLOAD_CALLED")]
    return files, net, other, err, called


def reconstruct_loader(net, called, payloads):
    """rebuild the source of trivial remote loaders from their observed behaviour"""
    urls = [n.split(" ", 1)[1].split(" | ")[0] for n in net if n.startswith("game:HttpGet")]
    if not urls or any(os.path.getsize(p) > 0 for p in payloads):
        return None
    lines = ["-- voltdeob: RECONSTRUCTED FROM SANDBOX BEHAVIOUR (not decompiled)",
             "-- The protected program fetched the URL(s) below and passed the response to loadstring;",
             "-- the returned chunk was then called %d time(s)." % len(called), ""]
    for u in urls:
        lines.append('loadstring(game:HttpGet("%s"))()' % u)
    return "\n".join(lines) + "\n"


def process(path, outdir, do_devirt=True, do_run=True, depth=0, do_inner=True):
    name = os.path.basename(path)
    stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", name)
    data = open(path, "rb").read()
    rec = {"file": name, "version": version_of(data), "size": len(data)}
    if do_inner:
        t = time.time()
        try:
            r = inner(path, os.path.join(outdir, stem + ".source.lua"))
            rec["inner"] = r
            rec["source_file"] = stem + ".source.lua"
        except Exception as e:
            rec["inner_error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
        rec["inner_time"] = round(time.time() - t, 1)
    if do_devirt:
        t = time.time()
        try:
            rec["devirt"] = devirt(path, os.path.join(outdir, stem + ".devirt.lua"))
            rec["devirt_file"] = stem + ".devirt.lua"
        except Exception as e:
            rec["devirt_error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
        rec["devirt_time"] = round(time.time() - t, 1)
    if do_run:
        try:
            files, net, other, err, called = sandbox(path, os.path.join(outdir, stem + ".payload"))
            rec["payloads"] = [os.path.basename(f) for f in files if os.path.getsize(f) > 0]
            recon = reconstruct_loader(net, called, files)
            for f in files:
                if os.path.getsize(f) == 0:
                    os.remove(f)
            rec["network"] = net
            rec["sandbox_end"] = next((l for l in other if l.startswith("END")), "TIMEOUT" if "TIMEOUT" in err else "")
            with open(os.path.join(outdir, stem + ".trace.txt"), "w") as fh:
                fh.write("\n".join(["# sandbox trace for " + name, "## network"] + net + ["## console / status"] + other + ["## stderr", err[-4000:]]))
            if recon:
                open(os.path.join(outdir, stem + ".recovered.lua"), "w").write(recon)
                rec["recovered"] = stem + ".recovered.lua (reconstructed loader)"
            elif rec["payloads"]:
                best = max(rec["payloads"], key=lambda f: os.path.getsize(os.path.join(outdir, f)))
                pdata = open(os.path.join(outdir, best), "rb").read()
                open(os.path.join(outdir, stem + ".recovered.lua"), "wb").write(
                    b"-- voltdeob: stage-2 source captured from loadstring (original, unmodified)\n" + pdata)
                rec["recovered"] = stem + ".recovered.lua (captured stage-2 source)"
                # nested protection?
                if b"Voltfuscator" in pdata[:400] and depth < 2:
                    rec["nested"] = process(os.path.join(outdir, best), outdir, do_devirt, do_run, depth + 1)
        except Exception as e:
            rec["run_error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
    return rec


def _job(args):
    path, outdir, dv, rn, inn = args
    try:
        return process(path, outdir, dv, rn, 0, inn)
    except Exception:
        return {"file": os.path.basename(path), "error": traceback.format_exc()[-500:]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input")
    ap.add_argument("-o", "--out", default="voltdeob_out")
    ap.add_argument("--devirt-only", action="store_true")
    ap.add_argument("--run-only", action="store_true")
    ap.add_argument("--inner-only", action="store_true", help="only the bytecode-VM decompiler")
    ap.add_argument("--no-inner", action="store_true")
    ap.add_argument("--jobs", type=int, default=6)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    if os.path.isdir(a.input):
        paths, seen = [], {}
        for f in sorted(os.listdir(a.input)):
            p = os.path.join(a.input, f)
            if not os.path.isfile(p): continue
            h = hashlib.md5(open(p, "rb").read()).hexdigest()
            if h in seen:
                seen[h].append(f); continue
            seen[h] = [f]
            paths.append(p)
    else:
        paths, seen = [a.input], {}
    jobs = [(p, a.out, not (a.run_only or a.inner_only), not (a.devirt_only or a.inner_only), not (a.no_inner or a.devirt_only or a.run_only)) for p in paths]
    results = []
    with ProcessPoolExecutor(a.jobs) as ex:
        for r in ex.map(_job, jobs):
            dups = [v for v in seen.values() if v[0] == r["file"]]
            if dups and len(dups[0]) > 1:
                r["duplicates"] = dups[0][1:]
            results.append(r)
            print("%-22s %-28s source=%s devirt=%s recovered=%s %s" % (
                r["file"], r.get("version", "?")[:28],
                ("ok" if not r["inner"]["errors"] else "partial") if "inner" in r else ("-" if "inner_error" in r else "skip"),
                "ok" if "devirt" in r else ("ERR" if "devirt_error" in r else "-"),
                r.get("recovered", "-"),
                (r.get("network") or [""])[0][:90]))
            sys.stdout.flush()
    json.dump(results, open(os.path.join(a.out, "summary.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
