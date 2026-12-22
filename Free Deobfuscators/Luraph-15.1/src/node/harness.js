'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');
const { platformBinDir } = require('./platform');

const HERE = __dirname;
const SOURCE_ROOT = path.join(HERE, '..');
const BIN = platformBinDir(SOURCE_ROOT);
const RUNTIME_DIR = path.join(SOURCE_ROOT, 'runtime');

// On Linux, run luau under a hard virtual-memory limit so a runaway trace
// (a loop that balloons the capture tables/buffers) dies with a clean ENOMEM
// instead of being OOM-killed and taking the whole service down with a 502.
// Default 4 GB stays under a typical 6 GB service cgroup with room for node+python.
// DEOB_LUAU_MEM_KB=0 disables it. No-op off Linux (Windows/mac have RAM to spare).
function luauCmd(luau, args) {
  const memKb = process.env.DEOB_LUAU_MEM_KB || '4194304';
  if (process.platform === 'linux' && memKb !== '0') {
    const q = s => "'" + String(s).replace(/'/g, "'\\''") + "'";
    const line = `ulimit -v ${parseInt(memKb, 10)} 2>/dev/null; exec ${[luau, ...args].map(q).join(' ')}`;
    return ['/bin/bash', ['-c', line]];
  }
  return [luau, args];
}
// Protocol constants shared with the Python engine and Luau runtime.
const PROTO = JSON.parse(fs.readFileSync(path.join(SOURCE_ROOT, 'resources', 'protocol.json'), 'utf8'));
const HEARTBEAT = PROTO.heartbeat_seconds;
const STALL = PROTO.stall_seconds;

function protoLua() {
  const ch = PROTO.chunk_hash;
  return `local PROTO = { hash_mult = ${ch.multiplier}, hash_mod = ${ch.modulus}, hash_stride = ${ch.stride}, chunk_min = ${ch.min_len} }`;
}
const PROTO_LINE_RE = /local PROTO = \{[^}]*\}/;

// Per-run protocol nonce: buildHarness generates it and prepends `local
// __MARK` before envlog.luau; every \0 marker the runtime prints carries it.
// The analyzed script never learns it, so it cannot forge protocol lines.
let MARK = '';
function mark(s) { return '\x00' + MARK + s; }

function _ensureExec(p) {
  if (process.platform !== 'win32' && fs.existsSync(p)) {
    try { fs.accessSync(p, fs.constants.X_OK); }
    catch (_) { try { fs.chmodSync(p, 0o755); } catch (_2) {} }
  }
  return p;
}

function findBinary(envName, defaultName) {
  const requested = process.env[envName] || defaultName;
  const hasPath = path.isAbsolute(requested) || requested.includes('/') || requested.includes('\\');
  const local = hasPath ? requested : path.join(BIN, requested);
  if (fs.existsSync(local)) return _ensureExec(local);

  const names = [path.basename(requested)];
  if (process.platform === 'win32' && !path.extname(requested)) names.push(`${names[0]}.exe`);
  for (const dir of (process.env.PATH || '').split(path.delimiter)) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      if (fs.existsSync(candidate)) return _ensureExec(candidate);
    }
  }
  return null;
}

let _luauExe = null;
function findLuau() {
  if (_luauExe) return _ensureExec(_luauExe);
  const exe = process.platform === 'win32' ? 'luau.exe' : 'luau';
  _luauExe = findBinary('LUAU_BIN', exe);
  if (_luauExe) return _luauExe;
  throw new Error(`luau not found: build the patched runtime with tools/build_luau.py or set LUAU_BIN (searched ${BIN})`);
}

function luauAst() {
  const exe = process.platform === 'win32' ? 'luau-ast.exe' : 'luau-ast';
  const found = findBinary('LUAU_AST_BIN', exe);
  if (found) return found;
  throw new Error(`luau-ast not found: build it with tools/build_luau.py or set LUAU_AST_BIN (searched ${BIN})`);
}

function longString(s) {
  let level = 0;
  while (s.includes(']' + '='.repeat(level) + ']')) level++;
  const eq = '='.repeat(level);
  return '[' + eq + '[\n' + s + ']' + eq + ']';
}

function luaValue(v) {
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (Array.isArray(v)) return '{' + v.map(luaValue).join(', ') + '}';
  if (typeof v === 'string')
    return '"' + v.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n').replace(/\r/g, '\\r') + '"';
  if (v === null || v === undefined) return 'nil';
  if (typeof v === 'object')
    return '{' + Object.entries(v).map(([k, val]) => `[${luaValue(k)}] = ${luaValue(val)}`).join(', ') + '}';
  return String(v);
}

function chunkKey(src) {
  const bytes = Buffer.from(src, 'latin1');
  const { multiplier, modulus } = PROTO.chunk_hash;
  const mask = modulus - 1;
  const maskable = modulus > 0 && modulus <= 0x80000000 && Number.isInteger(Math.log2(modulus));
  let h = 0;
  for (const b of bytes) {
    const next = h * multiplier + b;
    h = maskable ? (next & mask) : (next % modulus);
  }
  return `${bytes.length}_${h}`;
}

const P2D_CACHE = new Map();

function p2dCachePath(inputPath) {
  return inputPath.replace(/\.(luau?|txt)?$/, '.path2d');
}

function loadP2dCache(inputPath) {
  const cp = p2dCachePath(inputPath);
  P2D_CACHE.clear();
  if (fs.existsSync(cp)) {
    const lines = fs.readFileSync(cp, 'utf8').split('\n');
    for (const line of lines) {
      const tab = line.indexOf('\t');
      if (tab > 0) P2D_CACHE.set(line.slice(0, tab), line.slice(tab + 1));
    }
    process.stderr.write(`[*] replaying ${P2D_CACHE.size} recorded Path2D results from ${cp}\n`);
  }
  return cp;
}

function takeP2d(body) {
  const p2d = [];
  body = body.replace(new RegExp(mark('P2D ') + '([^\\t\\n]+)\\t([^\\n]*)\\n', 'g'), (_, k, v) => {
    p2d.push([k, v]);
    return '';
  });
  const nmodel = p2d.filter(([, v]) => v.endsWith('\tmodel')).length;
  if (nmodel) process.stderr.write(`[*] ${nmodel} Path2D answers computed by the offline engine model\n`);
  return body;
}

function p2dMiss(body, cachePath) {
  if (!body.includes(mark('P2DMISS'))) return body;
  process.stderr.write(`[!] Path2D call outside the offline model; replay data can be read from ${cachePath}\n`);
  return body.replace(new RegExp(mark('P2DMISS') + '\\n', 'g'), '');
}

// The analyzed script can climb the Lua stack with getfenv(2+) from inside any
// callback the harness calls into (and from the runner coroutine body), so
// every harness closure it can reach must not carry the real globals: a shield
// environment (stdlib only, no loadstring/getfenv/setfenv/_G) is set on the
// function wrapping the runtime below. Sensitive values (__MARK, __SOURCE, ...)
// are parameters of that wrapper, i.e. upvalues -- getfenv only hands out
// environment tables, so they stay invisible. The outer chunk's own frames are
// unreachable: getfenv levels cannot cross the coroutine resume boundary.
const SHIELD_STDLIB = `{
        string = string, math = math, table = table, os = os, debug = debug,
        coroutine = coroutine, bit32 = bit32, buffer = buffer, utf8 = utf8, vector = vector,
        type = type, typeof = typeof, pairs = pairs, ipairs = ipairs, next = next,
        select = select, rawget = rawget, rawset = rawset, rawequal = rawequal,
        rawlen = rawlen, setmetatable = setmetatable, getmetatable = getmetatable,
        tostring = tostring, tonumber = tonumber, error = error, assert = assert, print = print,
        pcall = pcall, xpcall = xpcall, unpack = table.unpack, newproxy = newproxy,
}`;

let runtimeCode;
function getRuntimeCode() {
  if (runtimeCode !== undefined) return runtimeCode;
  const runtimeFile = path.join(RUNTIME_DIR, 'envlog.luau');
  let runtime = fs.readFileSync(runtimeFile, 'utf8').replace('--!nocheck', '');

  // PROTO constants: always inject the current protocol.json values so the
  // runtime can never drift from the drivers.
  if (!PROTO_LINE_RE.test(runtime)) {
    throw new Error("runtime/envlog.luau lost its `local PROTO = {...}` line; restore it (see protocol.json)");
  }
  runtime = runtime.replace(PROTO_LINE_RE, protoLua());

  const unicodeFile = path.join(RUNTIME_DIR, 'unicode_data.luau');
  const robloxFile = path.join(RUNTIME_DIR, 'roblox_api.luau');
  const dtypesFile = path.join(RUNTIME_DIR, 'datatypes.luau');

  const udata = fs.existsSync(unicodeFile) ? fs.readFileSync(unicodeFile, 'ascii').replace('--!nocheck', '') : '';
  const rdata = fs.existsSync(robloxFile) ? fs.readFileSync(robloxFile, 'ascii').replace('--!nocheck', '') : '';
  const dtypes = fs.existsSync(dtypesFile) ? fs.readFileSync(dtypesFile, 'utf8').replace('--!nocheck', '') : '';
  // EncodingService's Zstd/Base64 (zstd.luau), computed for real
  const zstdFile = path.join(RUNTIME_DIR, 'zstd.luau');
  const zstd = fs.existsSync(zstdFile) ? fs.readFileSync(zstdFile, 'utf8').replace('--!nocheck', '') : '';

  runtimeCode = (
    'local __STDLIB = ' + SHIELD_STDLIB + '\n' +
    'local __SHIELD = setmetatable({}, { __index = __STDLIB })\n' +
    'local __UNICODE = (function()\n' + udata + '\nend)()\n' +
    'local __ROBLOX = (function()\n' + rdata + '\nend)()\n' +
    '__ROBLOX.datatypes = (function()\n' + dtypes + '\nend)()\n' +
    (zstd ? '__ROBLOX.zstd = (function()\n' + zstd + '\nend)()\n' : '') +
    'local __RAW = { getfenv = getfenv, setfenv = setfenv, loadstring = loadstring, collectgarbage = collectgarbage }\n' +
    'local __RUN = function(__MARK, __SOURCE, __CONFIG, __P2D, __CHUNKS, __UNICODE, __ROBLOX, __RAW)\n' +
    runtime + '\n' +
    'end\n' +
    'setfenv(__RUN, __SHIELD)\n'
  );
  return runtimeCode;
}

function buildHarness(source, cfg, chunks = {}) {
  MARK = crypto.randomBytes(PROTO.nonce_hex_bytes).toString('hex');
  const chunksLua = '{' + Object.entries(chunks).map(([key, value]) =>
    `[${luaValue(key)}] = ${longString(value)},\n`).join('') + '}';
  const p2dLua = luaValue(Object.fromEntries(P2D_CACHE));
  return getRuntimeCode() + 'return __RUN(' + luaValue(MARK) + ', ' + longString(source) + ', ' +
    luaValue(cfg) + ',\n  ' + p2dLua + ', ' + chunksLua + ', __UNICODE, __ROBLOX, __RAW)\n';
}

let LAST_RAW = '';

async function runOnce(luau, source, cfg, hpath, timeoutSec, keepHarness, chunks = {}) {
  cfg = Object.assign({ heartbeat: HEARTBEAT }, cfg);
  const harness = buildHarness(source, cfg, chunks);
  fs.writeFileSync(hpath, harness, 'latin1');

  const { body, err } = await _communicate([luau, hpath], timeoutSec * 1000, STALL * 1000);

  if (!keepHarness && fs.existsSync(hpath)) {
    try { fs.unlinkSync(hpath); } catch {}
  }

  let stdout = body.replace(new RegExp(mark('HB') + '\\r?\\n {16384}\\r?\\n', 'g'), '').replace(/\r\n/g, '\n');
  LAST_RAW = stdout + err;
  // DEOB_RAW=<file>: keep the harness's whole output (debug prints outside the trace)
  if (process.env.DEOB_RAW) { try { fs.appendFileSync(process.env.DEOB_RAW, LAST_RAW, 'latin1'); } catch {} }
  const m = new RegExp(mark('ENVLOG-BEGIN') + '\\n([\\s\\S]*?)' + mark('ENVLOG-END')).exec(stdout);
  if (!m) {
    return { body: null, err: stdout.slice(-3000) + '\n' + err.slice(-3000) };
  }
  let result = m[1];
  for (const hp of [hpath, hpath.replace(/\\/g, '/')]) {
    if (result.includes(hp + ':')) {
      result = result.replace(new RegExp(hp.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + ':\\d+: ', 'g'), '');
    }
  }
  return { body: result, err: null };
}

function _communicate(cmd, timeoutMs, stallMs) {
  return new Promise((resolve) => {
    const [c0, cargs] = luauCmd(cmd[0], cmd.slice(1));
    const proc = spawn(c0, cargs, { stdio: ['ignore', 'pipe', 'pipe'] });
    const outBufs = [], errBufs = [];
    let lastOutput = Date.now();
    let done = false;

    function finish() {
      if (done) return;
      done = true;
      clearInterval(watchdog);
      resolve({
        body: Buffer.concat(outBufs).toString('utf8', 0, undefined),
        err: Buffer.concat(errBufs).toString('utf8', 0, undefined),
      });
    }

    proc.stdout.on('data', b => { outBufs.push(b); lastOutput = Date.now(); });
    proc.stderr.on('data', b => { errBufs.push(b); lastOutput = Date.now(); });
    proc.on('close', finish);
    proc.on('error', err => { errBufs.push(Buffer.from(err.message)); finish(); });

    const start = Date.now();
    const watchdog = setInterval(() => {
      const now = Date.now();
      if (now - start > timeoutMs || (stallMs && now - lastOutput > stallMs)) {
        proc.kill('SIGKILL');
        errBufs.push(Buffer.from(`\ntimed out after ${Math.round((now - start) / 1000)}s`));
        finish();
      }
    }, 200);
  });
}

function takeChunks(body) {
  const found = [];
  const incomplete = [];
  const segmented = new Map();
  const kept = [];
  const legacyPrefix = mark('CHUNK ');
  const dataPrefix = mark('CHUNKDATA ');
  if (!body.includes(legacyPrefix) && !body.includes(dataPrefix)) return { chunks: found, incomplete, body };
  const lines = body.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    if (line.startsWith(legacyPrefix)) {
      const fields = line.slice(legacyPrefix.length).trim().split(/\s+/);
      if (fields.length === 3 &&
          /^\d+$/.test(fields[1]) && /^\d+$/.test(fields[2])) {
        const expectedBytes = Number(fields[1]);
        const expectedParts = Number(fields[2]);
        if (!Number.isSafeInteger(expectedBytes) || expectedBytes < 0 ||
            !Number.isSafeInteger(expectedParts) || expectedParts < 1 || expectedParts > 100000) {
          incomplete.push({ key: fields[0], reason: 'invalid chunk header' });
          continue;
        }
        segmented.set(fields[0], {
          expectedBytes,
          expectedParts,
          parts: new Array(expectedParts),
        });
        continue;
      }

      // Backward compatibility with the previous single-line hex protocol.
      if (fields.length === 1 && i + 1 < lines.length) {
        const hex = lines[i + 1];
        if (/^[0-9a-f]*$/i.test(hex) && hex.length % 2 === 0) {
          found.push([fields[0], Buffer.from(hex, 'hex').toString('latin1')]);
          i++;
          continue;
        }
        incomplete.push({ key: fields[0], reason: 'legacy hex payload was truncated or malformed' });
        continue;
      }
    }

    if (line.startsWith(dataPrefix)) {
      const payload = line.slice(dataPrefix.length);
      const match = payload.match(/^(\S+) (\d+) ([0-9a-f]+)$/i);
      if (!match) {
        incomplete.push({ key: 'unknown', reason: 'malformed chunk data record' });
        continue;
      }
      const entry = segmented.get(match[1]);
      const part = Number(match[2]);
      if (!entry || !Number.isSafeInteger(part) || part < 1 || part > entry.expectedParts) {
        incomplete.push({ key: match[1], reason: 'chunk data arrived without a matching header' });
        continue;
      }
      if (entry.parts[part - 1] !== undefined) {
        incomplete.push({ key: match[1], reason: 'duplicate chunk data record ' + part });
        continue;
      }
      entry.parts[part - 1] = match[3];
      continue;
    }

    kept.push(line);
  }

  for (const [key, entry] of segmented) {
    const missing = [];
    for (let i = 0; i < entry.parts.length; i++) {
      if (entry.parts[i] === undefined) missing.push(i + 1);
    }
    if (missing.length) {
      incomplete.push({ key, reason: 'missing chunk data record(s): ' + missing.slice(0, 12).join(', ') });
      continue;
    }
    const hex = entry.parts.join('');
    if (hex.length % 2 !== 0) {
      incomplete.push({ key, reason: 'chunk data ended on a partial byte' });
      continue;
    }
    const bytes = Buffer.from(hex, 'hex');
    if (bytes.length !== entry.expectedBytes) {
      incomplete.push({
        key,
        reason: 'captured ' + bytes.length + ' bytes, expected ' + entry.expectedBytes,
      });
      continue;
    }
    found.push([key, bytes.toString('latin1')]);
  }

  return { chunks: found, incomplete, body: kept.join('\n') };
}

function traceText(body) {
  body = body.replace(/\x00[0-9a-f]{8,32}[^\n]*\n?/g, '');
  body = body.replace(/(?<=[ \t])(?=\S)(?:[A-Za-z]:)?[^:\n]*?\.luau:/g, 'harness:');
  body = body.replace(/harness:\d+: /g, '');
  body = body.replace(/"(?:[^"\\\n]|\\.)*"/g, '""');
  // the sign too: random offsets trace as "-3" in one run and "5" in the next
  // (must match src/python/engine/harness.py trace_text: both harnesses compare)
  return body.replace(/-?\d+(?:\.\d+)?(?:e[-+]?\d+)?/g, '0');
}

class Runner {
  constructor(job, luau) {
    this.job = job;
    this.luau = luau || findLuau();
    this.hpath = job.tracePath + '.harness.luau';
  }

  async run(source, cfg, chunks = {}) {
    return runOnce(this.luau, source, cfg, this.hpath, this.job.args.timeout, this.job.args.keepHarness, chunks);
  }

}

module.exports = {
  findLuau, luauAst, chunkKey, longString, luaValue,
  buildHarness, runOnce, takeChunks, takeP2d, p2dMiss,
  loadP2dCache, p2dCachePath, traceText,
  Runner,
  getMark: () => MARK,
  useMark: value => { MARK = value; },
  getP2dCache: () => Object.fromEntries(P2D_CACHE),
  mark,
  HEARTBEAT, STALL,
};
