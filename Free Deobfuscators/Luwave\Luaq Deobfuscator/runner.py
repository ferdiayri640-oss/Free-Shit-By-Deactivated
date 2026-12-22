import json
import os
import re
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import queue
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
LUAU = TOOLS / "luau"
BRANDING = re.compile(r"^\s*--\s*(?:relua(?:\b.*)?|https?://(?:discord\.gg|discord\.com/invite)/\S+|\(?discord invite\)?)\s*$", re.I)
LUAQ = re.compile(r"Luaq Obfuscator|obfuscator\.cfd|\[=*\[LUAQ[!~]?", re.I)
PAYLOAD_MARKER = re.compile(rb"^-- payload \d+ \((\d+) chars\)\r?\n", re.M)
LUAQ_VERSION = re.compile(r"Luaq Obfuscator v([\d.]+)", re.I)
HTTP_LINE = re.compile(r"^-- @@HTTP (\{.*\})\s*$", re.M)
LIVE_ROUNDS = 8


def strip_branding(text):
    lines = text.splitlines()
    return "\n".join(line for line in lines if not BRANDING.match(line)).strip() + "\n"


def lua_long_string(text):
    for level in range(64):
        equals = "=" * level
        opener = "[" + equals + "["
        closer = "]" + equals + "]"
        if closer not in text:
            return opener + text + closer
    raise ValueError("Input contains too many Lua long-string closing delimiters.")


def lua_quote(text):
    out = ['"']
    for byte in text.encode("utf-8", "surrogateescape"):
        ch = chr(byte)
        if ch in '"\\':
            out.append("\\" + ch)
        elif 32 <= byte < 127:
            out.append(ch)
        else:
            out.append("\\%03d" % byte)
    out.append('"')
    return "".join(out)


def lua_responses(responses):
    items = []
    for key, resp in responses.items():
        items.append("[%s]={code=%d,body=%s}" % (lua_quote(key), int(resp["code"]), lua_quote(resp["body"])))
    return "{" + ",".join(items) + "}"


def run_luau(wrapper, deadline):
    if not LUAU.is_file():
        raise FileNotFoundError(f"Bundled Luau runtime not found: {LUAU}")
    try:
        LUAU.chmod(LUAU.stat().st_mode | 0o111)
    except OSError:
        pass
    remaining = max(1, min(120, int(deadline - time.monotonic())))
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".lua", delete=False) as handle:
        wrapper_path = Path(handle.name)
        handle.write(wrapper)
    try:
        result = subprocess.run(
            [str(LUAU), str(wrapper_path)],
            cwd=str(TOOLS),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=remaining,
            check=False,
        )
    finally:
        wrapper_path.unlink(missing_ok=True)
    if len(result.stdout) > 50 * 1024 * 1024:
        raise RuntimeError("Luau output exceeded the 50 MB processing limit.")
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).decode("utf-8", "replace").strip()
        raise RuntimeError(detail[-4000:] or "Luau runtime failed.")
    return result.stdout


def generic_wrapper(source):
    logger = (TOOLS / "envy_logger.lua").read_text(encoding="utf-8")
    return (
        "local loggerCode = " + lua_long_string(logger) + "\n"
        "local lf, lerr = loadstring(loggerCode)\n"
        "if not lf then print('-- logger load error: ' .. tostring(lerr)); return end\n"
        "setfenv(lf, getfenv())\n"
        "dump_string = lf()\n"
        "local content = " + lua_long_string(source) + "\n"
        "print(dump_string(content))\n"
    )


def lua_opts(opts):
    opts = opts or {}
    parts = []
    for key, value in opts.items():
        if isinstance(value, bool):
            parts.append("%s=%s" % (key, "true" if value else "false"))
        elif isinstance(value, (int, float)):
            parts.append("%s=%s" % (key, value))
        elif value is not None:
            parts.append("%s=%s" % (key, lua_quote(str(value))))
    return "{" + ",".join(parts) + "}"


def luaq_wrapper(source, responses=None, clock=None, opts=None):
    responses = responses or {}
    clock = int(clock or time.time())
    files = {
        "loggerCode": "envy_logger.lua",
        "probeCode": "luaq_probe.lua",
        "mockCode": "roblox_mock.lua",
        "runCode": "luaq_run.lua",
        "enumsCode": "roblox_enums.lua",
        "classesCode": "roblox_classes.lua",
    }
    embedded = {
        name: lua_long_string((TOOLS / filename).read_text(encoding="utf-8"))
        for name, filename in files.items()
    }
    return f'''local loggerCode = {embedded["loggerCode"]}
local probeCode = {embedded["probeCode"]}
local mockCode = {embedded["mockCode"]}
local runCode = {embedded["runCode"]}
local enumsCode = {embedded["enumsCode"]}
local classesCode = {embedded["classesCode"]}
local lf, lerr = loadstring(loggerCode)
if not lf then print("-- logger load error: " .. tostring(lerr)); return end
setfenv(lf, getfenv())
dump_string = lf()
local Mf, merr = loadstring(mockCode)
if not Mf then print("-- mock load error: " .. tostring(merr)); return end
setfenv(Mf, getfenv())
local M = Mf()
if M.set_bridge then M.set_bridge(rawget(_G, "__relua"), {lua_opts(opts)}) end
if M.set_http then M.set_http({lua_responses(responses)}, {clock}) end
if M.set_api and #enumsCode > 0 and #classesCode > 0 then
  local ef = loadstring(enumsCode)
  local cf = loadstring(classesCode)
  if ef and cf then M.set_api(ef(), cf()) end
end
local Rf, rerr = loadstring(runCode)
if not Rf then print("-- run load error: " .. tostring(rerr)); return end
setfenv(Rf, getfenv())
local R = Rf()
R.set_mock(M)
luaq_emulate = R.emulate
local pf, perr = loadstring(probeCode)
if not pf then print("-- probe load error: " .. tostring(perr)); return end
setfenv(pf, getfenv())
local luaq_report = pf()
local content = {lua_long_string(source)}
print(luaq_report(content))
'''


def luwave_wrapper(source):
    dumper = (TOOLS / "luwave_dumper.lua").read_text(encoding="utf-8")
    return dumper + "\nlocal src = " + lua_long_string(source) + "\nprint(dump_luwave(src))\n"


def key_server_host(requests):
    for req in requests:
        if "/session/challenge" in req.get("url", ""):
            return urlsplit(req["url"]).netloc.lower()
    return None


def fetch(req):
    """Perform one key-server request on behalf of the loader (live mode only)."""
    data = req.get("body", "").encode("utf-8", "surrogateescape") if req.get("method") != "GET" else None
    headers = {k: v for k, v in (req.get("headers") or {}).items() if k.lower() not in ("host", "content-length")}
    request = urllib.request.Request(req["url"], data=data, headers=headers, method=req.get("method", "GET"))
    try:
        with urllib.request.urlopen(request, timeout=20) as resp:
            return {"code": resp.status, "body": resp.read().decode("utf-8", "surrogateescape")}
    except urllib.error.HTTPError as error:
        return {"code": error.code, "body": error.read().decode("utf-8", "surrogateescape")}
    except (urllib.error.URLError, OSError) as error:
        return {"code": 0, "body": "", "error": str(error)}


# ---------------------------------------------------------------------------
# relua bridge runtime (patched luau: __relua.emit / __relua.host)
#
#  * every trace line is flushed to <output>.trace.log the moment it happens,
#    so a timeout / crash / kill keeps everything observed up to that point
#  * --live key-server traffic is answered synchronously INSIDE one run over a
#    stdin/stdout RPC, instead of re-running the script up to 8 times and
#    replaying cached responses (which breaks on client nonces, math.random,
#    and single-use server challenges)
#  * loader transport lines go to <output>.net.log, not into the payload trace
# ---------------------------------------------------------------------------
HOST_PREFIX = b"\x1e@@HOST"
# A bridged run streams progress to <out>.trace.log / .net.log, not to stdout, so
# a wedged emulation (compute-bound stage-2 VM, or an unmocked blocking call) can
# sit silent for the whole budget and be killed with nothing to show. If no new
# trace/net bytes appear for this long (after a short grace period), stop early and
# salvage with a clear reason instead of burning the full timeout.
STALL_SECS = 75
STALL_GRACE = 30
EXFIL = re.compile(r"discord(?:app)?\.com/api/webhooks|canary\.discord|ptb\.discord|api\.telegram|telegram\.org/bot|"
                   r"pastebin\.com/api|hastebin|requestbin|webhook\.site|ngrok|trycloudflare|glot\.io|paste\.ee|"
                   r"0x0\.st|transfer\.sh|pipedream", re.I)
NET_CALL = re.compile(r"HttpGet|HttpPost|GetAsync|PostAsync|RequestAsync|^request", re.I)
_BRIDGE = None


def has_bridge():
    global _BRIDGE
    if _BRIDGE is None:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".lua", delete=False) as handle:
            handle.write("print(__relua ~= nil and 'relua-bridge' or 'stock')\n")
            probe = Path(handle.name)
        try:
            out = subprocess.run([str(LUAU), str(probe)], capture_output=True, timeout=15).stdout
            _BRIDGE = b"relua-bridge" in out
        except (OSError, subprocess.SubprocessError):
            _BRIDGE = False
        finally:
            probe.unlink(missing_ok=True)
    return _BRIDGE


def _cpu_seconds(pid):
    """utime+stime of a child from /proc (None where /proc isn't available)."""
    try:
        with open("/proc/%d/stat" % pid, "rb") as handle:
            fields = handle.read().rsplit(b")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / float(os.sysconf("SC_CLK_TCK"))
    except (OSError, ValueError, IndexError, AttributeError):
        return None


def _unhex(field):
    return b"" if field == b"-" else bytes.fromhex(field.decode("ascii"))


def _hex(value):
    if isinstance(value, str):
        value = value.encode("utf-8", "surrogateescape")
    return value.hex() if value else "-"


def fetch_bytes(method, url, body, headers):
    data = body if method != "GET" else None
    headers = {k: v for k, v in (headers or {}).items() if k.lower() not in ("host", "content-length")}
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=20) as resp:
            return resp.status, resp.read(), dict(resp.headers.items()), None
    except urllib.error.HTTPError as error:
        return error.code, error.read(), dict(error.headers.items()), None
    except (urllib.error.URLError, OSError) as error:
        return 0, b"", {}, str(error)


class Bridge:
    """Answers __relua.host() calls from the Luau side."""

    def __init__(self, live, net_log):
        self.live = live
        self.net_log = net_log
        self.key_host = None
        self.notes = []

    def note(self, line):
        self.notes.append(line)
        with open(self.net_log, "a", encoding="utf-8", errors="replace") as handle:
            handle.write("[runner] " + line + "\n")

    def handle(self, fields):
        op = fields[0].decode("utf-8", "replace") if fields else ""
        if op != "http" or len(fields) < 4:
            return [b"0"]
        method = fields[1].decode("utf-8", "replace").upper()
        url = fields[2].decode("utf-8", "replace")
        body = fields[3]
        try:
            headers = json.loads(fields[4].decode("utf-8", "replace")) if len(fields) > 4 else {}
            if not isinstance(headers, dict):
                headers = {}
        except ValueError:
            headers = {}
        netloc = urlsplit(url).netloc.lower()
        if "/session/challenge" in url and not self.key_host:
            self.key_host = netloc
        # same policy as before: only the loader's own key server is ever contacted
        if not self.live or not self.key_host or netloc != self.key_host:
            if self.live:
                self.note("not fetched (not the key server): %s %s" % (method, url))
            return [b"0"]
        code, rbody, rheaders, err = fetch_bytes(method, url, body, headers)
        if err:
            self.note("%s %s failed: %s" % (method, url, err))
            return [b"0"]
        self.note("%s %s -> HTTP %d (%d bytes)" % (method, url, code, len(rbody)))
        return [str(code).encode(), rbody, json.dumps(rheaders).encode()]


def run_luau_bridged(wrapper, deadline, out_base, live=False):
    """Run one wrapper under the bridge. Returns (report_text, status, detail, bridge)."""
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".lua", delete=False) as handle:
        wrapper_path = Path(handle.name)
        handle.write(wrapper)
    env = dict(os.environ, RELUA_OUT=str(out_base))
    bridge = Bridge(live, str(out_base) + ".net.log")
    proc = subprocess.Popen([str(LUAU), str(wrapper_path)], cwd=str(TOOLS), env=env,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    lines, errbuf = queue.Queue(), []

    def pump_out():
        for raw in iter(proc.stdout.readline, b""):
            lines.put(raw)
        lines.put(None)

    def pump_err():
        errbuf.append(proc.stderr.read())

    threading.Thread(target=pump_out, daemon=True).start()
    threading.Thread(target=pump_err, daemon=True).start()
    report, size, status = [], 0, "ok"

    # guard-phase lines count too: a build whose end-of-guard signal the mock
    # doesn't recognise still streams there (2.8.1 looked "silent" otherwise)
    progress_paths = [Path(str(out_base) + "." + chan + ".log") for chan in ("trace", "net", "guard")]

    def _progress_size():
        total = 0
        for path in progress_paths:
            try:
                total += path.stat().st_size
            except OSError:
                pass
        return total

    start = time.monotonic()
    last_progress = start
    last_seen = _progress_size()
    last_cpu = _cpu_seconds(proc.pid)
    busy = False
    try:
        while True:
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                status = "timeout"
                break
            # progress is streamed to the trace/net logs, not stdout, so measure it there
            current = _progress_size()
            if current > last_seen:
                last_seen = current
                last_progress = now
            # a stage-2 VM decrypting chunks is silent but burning CPU; that is
            # work, not a stall. Only a process that is both quiet AND idle
            # (blocked on something unmocked) is stopped early. A busy one runs
            # to the Lua/C watchdog, which ends it gracefully with a report.
            cpu = _cpu_seconds(proc.pid)
            if cpu is not None:
                if last_cpu is None:
                    last_cpu = cpu
                elif cpu - last_cpu > 0.5:
                    last_cpu = cpu
                    last_progress = now
                    busy = True
                elif now - last_progress > 5:
                    busy = False
            if now - last_progress > STALL_SECS and now - start > STALL_GRACE:
                status = "stall"
                break
            try:
                raw = lines.get(timeout=min(remaining, 2.0))
            except queue.Empty:
                continue
            if raw is None:
                break
            if raw.startswith(HOST_PREFIX):
                fields = [_unhex(f) for f in raw[len(HOST_PREFIX):].split()]
                reply = bridge.handle(fields)
                try:
                    proc.stdin.write((" ".join(_hex(f) for f in reply) + "\n").encode("ascii"))
                    proc.stdin.flush()
                except (BrokenPipeError, OSError):
                    pass
                last_progress = time.monotonic()  # bridge round-trip counts as progress
                continue
            size += len(raw)
            if size > 50 * 1024 * 1024:
                status = "overflow"
                break
            report.append(raw)
            last_progress = time.monotonic()
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        wrapper_path.unlink(missing_ok=True)
    time.sleep(0.05)
    detail = b"".join(errbuf).decode("utf-8", "replace").strip()
    if status == "ok" and proc.returncode != 0:
        status = "crash"
    if status == "timeout" and busy:
        status = "busy"
    return b"".join(report).decode("utf-8", "replace"), status, detail, bridge


def read_channel(out_base, chan):
    path = Path(str(out_base) + "." + chan + ".log")
    return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""


def reset_channels(out_base):
    for chan in ("trace", "net", "guard", "debug"):
        Path(str(out_base) + "." + chan + ".log").unlink(missing_ok=True)


def salvage(out_base, status, detail, timeout_s):
    """Report built from the streamed trace when the run didn't finish cleanly."""
    trace = read_channel(out_base, "trace").rstrip("\n")
    why = {
        "timeout": "process timed out after %ds and was killed" % timeout_s,
        "stall": ("emulation produced no new trace for %ds and was stopped early "
                  "(likely a compute-bound stage-2 VM or an unmocked blocking call)" % STALL_SECS),
        "busy": ("process was still computing (CPU-bound, no new trace) when the %ds budget ran out; "
                 "raise --timeout to give the stage-2 VM longer" % timeout_s),
        "crash": "luau process crashed",
        "overflow": "output exceeded 50 MB",
    }.get(status, status)
    out = ["-- relua envy logger (salvaged from streamed trace)", ""]
    flagged = False
    for line in trace.splitlines():
        if EXFIL.search(line) and NET_CALL.search(line):
            line += "   -- [!] EXFIL/C2 SUSPECT"
            flagged = True
        out.append(line)
    if not trace:
        guard = read_channel(out_base, "guard").rstrip("\n")
        if guard:
            out.append("-- (nothing reached the payload trace; guard-phase lines follow)")
            out.extend(guard.splitlines()[-4000:])
        else:
            out.append("-- (nothing reached the trace before it stopped)")
    out.append("")
    out.append("-- [runner] %s; everything above was observed before that point" % why)
    if flagged:
        out.append("-- [!] contacts a webhook/paste endpoint — treat as a possible stealer.")
    if detail:
        out.append("-- [runner] stderr: " + detail[-800:].replace("\n", " | "))
    return "\n".join(out) + "\n"


def process_luaq_bridged(source, live, deadline, out_base, opts, timeout_s):
    reset_channels(out_base)
    # Hand the Lua emulation a wall-clock budget a few seconds under the parent
    # deadline so a compute-bound stage-2 VM stops itself gracefully (returning the
    # partial trace via flat_report) instead of being killed by the parent with an
    # empty trace. os.clock() in the bundled luau is a wall-clock timer.
    emu_secs = max(5, int(deadline - time.monotonic()) - 8)
    opts = dict(opts or {}, live=bool(live), emu_secs=emu_secs)
    output, status, detail, bridge = run_luau_bridged(
        luaq_wrapper(source, {}, int(time.time()), opts), deadline, out_base, live)
    output = HTTP_LINE.sub("", output)
    if status != "ok" or not output.strip():
        output = salvage(out_base, status, detail, timeout_s)
    if live and bridge.notes:
        output = output.rstrip("\n") + "\n" + "\n".join("-- [live] " + n for n in bridge.notes) + "\n"
    return output


def process_luaq(source, live, deadline):
    responses, clock, notes = {}, int(time.time()), []
    host = None
    for _ in range(LIVE_ROUNDS if live else 1):
        output = run_luau(luaq_wrapper(source, responses, clock), deadline).decode("utf-8", "replace")
        pending = []
        for match in HTTP_LINE.finditer(output):
            try:
                pending.append(json.loads(match.group(1)))
            except ValueError:
                pass
        output = HTTP_LINE.sub("", output)
        if not live:
            break
        host = host or key_server_host(pending)
        todo = [r for r in pending if host and urlsplit(r.get("url", "")).netloc.lower() == host
                and (r["method"] + " " + r["url"] + "\n" + r.get("body", "")) not in responses]
        if not todo:
            break
        for req in todo:
            resp = fetch(req)
            if resp.get("error"):
                notes.append("-- [live] %s %s failed: %s" % (req["method"], req["url"], resp["error"]))
            else:
                notes.append("-- [live] %s %s -> HTTP %d (%d bytes)" % (req["method"], req["url"], resp["code"], len(resp["body"])))
            responses[req["method"] + " " + req["url"] + "\n" + req.get("body", "")] = resp
    if live and notes:
        output = output.rstrip("\n") + "\n" + "\n".join(notes) + "\n"
    return output


def process(mode, source, live=False, out_base=None, opts=None, timeout_s=None):
    bridged = out_base is not None and has_bridge()
    if timeout_s is None:
        timeout_s = (300 if live else 135) if bridged else (135 if not live else 135 * LIVE_ROUNDS)
    deadline = time.monotonic() + timeout_s
    if mode == "luaq":
        if not LUAQ.search(source):
            raise ValueError("LuaQ Obfuscator (2.5-2.8.x) was not detected in this input.")
        if bridged:
            output = process_luaq_bridged(source, live, deadline, out_base, opts, timeout_s)
        else:
            output = process_luaq(source, live, deadline)
        cleaned = strip_branding(output)
        return cleaned if cleaned.strip() else "No instrumented behavior was observed.\n"
    if mode == "luwave":
        report = run_luau(luwave_wrapper(source), deadline)
        markers = list(PAYLOAD_MARKER.finditer(report))
        if not markers:
            return strip_branding(report.decode("utf-8", "replace"))
        marker = markers[0]
        payload_length = int(marker.group(1))
        payload = report[marker.end():marker.end() + payload_length].decode("utf-8", "replace")
        if not payload.strip():
            return strip_branding(report.decode("utf-8", "replace"))
        if bridged:
            reset_channels(out_base)
            output, status, detail, _ = run_luau_bridged(generic_wrapper(payload), deadline, out_base)
            if status != "ok" or not output.strip():
                output = salvage(out_base, status, detail, timeout_s)
        else:
            output = run_luau(generic_wrapper(payload), deadline).decode("utf-8", "replace")
        cleaned = strip_branding(output)
        return cleaned if cleaned.strip() else "No instrumented behavior was observed.\n"
    raise ValueError("Mode must be 'luaq' or 'luwave'.")


USAGE = ("Usage: python runner.py <luaq|luwave> <input.lua> <output.lua> "
         "[--live] [--guard] [--steps N] [--timeout SECONDS]")


def main(argv):
    args, live, opts, timeout_s = [], False, {}, None
    it = iter(argv[1:])
    for a in it:
        if a == "--live":
            live = True
        elif a == "--guard":
            opts["guard"] = True          # kept for compatibility: the guard phase is now always streamed to .guard.log
        elif a == "--steps":
            opts["steps"] = int(next(it))  # main-loop budget (default 4000 wait()/task.wait() calls)
        elif a == "--timeout":
            timeout_s = int(next(it))
        else:
            args.append(a)
    if len(args) != 3:
        raise ValueError(USAGE)
    mode, input_name, output_name = args
    source = Path(input_name).read_text(encoding="utf-8", errors="replace")
    out_path = Path(output_name).resolve()
    out_base = out_path.with_suffix("") if out_path.suffix else out_path
    output = process(mode, source, live, out_base, opts, timeout_s)
    data = output.encode("utf-8")
    if len(data) > 25 * 1024 * 1024:
        raise RuntimeError("Processor output exceeded the 25 MB attachment limit.")
    Path(output_name).write_bytes(data)


if __name__ == "__main__":
    try:
        main(sys.argv)
    except Exception as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
