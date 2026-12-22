# voltdeob: Voltfuscator deobfuscator

Python 3.10+ and the Luau CLI tools (`luau`, `luau-ast`; Linux x86-64 builds are in `bin/`).
Nothing in the protected file runs on your machine directly. The protected file, or pieces of it,
only ever runs inside the Luau sandbox (`mockenv.lua`), with a fake Roblox environment.

```
python3 voltdeob.py <file-or-folder> -o out/ [--jobs 8] [--inner-only | --devirt-only | --run-only]
python3 nyx.py <protected.lua> <out.lua>          # bytecode-VM decompiler on its own
```

For each input it writes:

| file | contents |
|---|---|
| `X.source.lua` | **the user's script decompiled from Voltfuscator's bytecode VM** (7.6 Nyx, classic 7.7, 7.7 Nyx classic, v8.0, v8.1 classic-VM) |
| `X.devirt.lua` | the flattened VM turned back into structured, compilable Lua |
| `X.recovered.lua` | the user's script: a stage-2 source captured from `loadstring` (original text), or a loader rebuilt from what it did in the sandbox (clearly marked) |
| `X.payload.N.lua` | raw strings the program passed to `loadstring`/`load` |
| `X.trace.txt` | sandbox trace: HttpGet/request URLs, console output, how the run ended |
| `summary.json` | machine-readable status |

To use other Luau builds, set `VOLTDEOB_LUAU` / `VOLTDEOB_LUAU_AST`, or build them from luau-lang/luau
(`cmake --build . --target Luau.Repl.CLI Luau.Ast.CLI`).

## How Voltfuscator works (what this tool undoes)

1. **Outer wrapper.** It checks the environment (C014, C090-C092, C094: real `game`/`workspace`/`getgenv`,
   `debug.info` line checks, a client RunService, `identifyexecutor`), decrypts its string table
   (ascii85 plus an LCG stream cipher, CRC-checked, C052), and decrypts a ChaCha20-sealed constant pool.
2. **Flattened state-machine VM.** The program is compiled into one huge `while state do ... end`
   loop. Each block is three-address Lua over shared registers:
   - Next states are Feistel-encrypted (`state, key = decode(HA[n], key)`) in 7.7+ and dsc.gg v7.6.
     They are plain numbers in v7.5.
   - Blocks are guarded by `if state ~= X or not seal(k, key) then return (nil)() end`.
   - Constants are fetched through `NA(a, b, key)` or wrapper tables `T.m(a, b, key)`.
   - Captured locals live in refcounted boxes (`wU[yF[i]]`). Closures come from arity-specific builders.
   - Extra registers spill into a table (`Mh[k]`).
3. **Inner bytecode (7.7 / 7.7 Nyx / 7.8 / 8.0, and 7.6 Nyx).** In these builds the flattened program
   is Voltfuscator's own *runtime*: an LZ-compressed bytecode loader with chained per-instruction
   encryption, integrity seals and in-order fetch enforcement (C004/C062). The user's script is a small
   bytecode blob that this runtime interprets. 7.6 Nyx, some 7.7 builds and 8.0 skip layer 2 and use a
   classic plain-Lua interpreter instead.

### inner engine (bytecode VM to Lua): `nyx.py`, `peval.py`, `noracle.py`, `oracle_nyx.lua`

Used for every build whose user code is bytecode run by a plain-Lua interpreter function
(`function(desc, ctor, ups, env, ...)` with a `while` dispatch loop).

- `survey.py`/`nyx.Model` locate the interpreter and assign roles to its locals: constant table, child
  protos, upvalue cells, environment, register file (direct, or scrambled through an index table plus
  pre-bound index locals), varargs, the fetch function, the frame closure and the "fused"
  superinstruction handlers.
- `noracle.py` + `oracle_nyx.lua` run the protected file in the sandbox and stop it at the interpreter
  entry. A REPL process then serves fetch, slot, constant and child-proto queries. Voltfuscator checks
  that every query comes with the exact VM "frame" (pc, opcode, operands, flags) and, in v8.0/7.7 Nyx,
  each instruction's operand slots can be read once only and the decryption key rolls forward with
  every fetch and slot read. `V8Session` therefore keeps a mirror of the live instance's history
  and replays it when the decoder goes back to a different path, remapping runtime handle identities.
- `peval.py` partially evaluates the handler's Lua AST with the concrete operands. It forks into IR
  blocks on symbolic conditions, including truth tests hidden inside runtime closures: these are probed
  with true/false and turned into a branch when the results differ. It also folds opaque predicates
  (`__volt_predicate_*`), resolves helper calls such as encrypted global lookups (`Qv(env, k)`), and
  models closures, multret/top-of-stack, varargs and SETLIST tails.
- The resulting register IR goes through the same backend as devirt (webs, propagation, structuring,
  naming).

### devirt engine (layer 2 to Lua)

- `cff.py` / `cff_old.py` find the executor, its registers, guards, builders, wrapper tables,
  constant fetcher and transition table. They handle all three dispatch styles: guarded, range-identified
  and plain-number.
- `harness.py` + `oracle.lua` turn **the file's own decryptors into an oracle**. A hook is spliced into
  the executor and the patched file runs in the sandbox. The hook walks the state graph breadth-first,
  starting from the main entry and every closure entry, and records each block's key, every resolved
  transition and every decrypted constant.
- `lift.py` turns blocks into IR. It removes guards and VM bookkeeping, resolves boxes, upvalues,
  closures (child upvalue names come from the parent's captures), pack/unpack and varargs, and
  recognises terminators (goto, conditional, return, and exit-by-falsy-state).
- `passes.py` does reaching-definitions webs (register reuse becomes separate variables), copy and
  expression propagation with an effect model, constant folding (removes opaque predicates),
  short-circuit recovery (`a and b`, `x = a or b`), liveness and dead-code removal.
- `structure.py` uses dominators, post-dominators and natural loops to emit
  `if`/`while`/`repeat`/numeric `for`/`break`/`continue`. Irreducible regions fall back to a balanced
  state machine.
- `finalize.py` adds method-call sugar, `local` placement (loop-carried variables are hoisted),
  `local function`, and naming (`game:GetService("X")` locals are named after X).

**Validation:** for the dsc.gg builds the devirtualized output is the whole program. Run in the
sandbox, it behaves the same as the original on all 12 runnable samples: same HttpGet URLs, same
console output, and byte-identical stage-2 payloads.

### run engine

`dynrun.py` runs the original in the sandbox with a fairly complete Roblox mock (Instances, services,
HttpService JSON, Vector3/UDim2, task, …) that passes Voltfuscator's checks. It logs network calls and
captures `loadstring`/`load` arguments. Captured chunks are compiled but *not* executed (they become
stubs). If a capture is itself Voltfuscator-protected, it is processed again.

## Coverage on the supplied samples

| build | layer-1 devirt | user source |
|---|---|---|
| dsc.gg v7.5 | yes | full original source captured (stage-2 `loadstring`) for 45, 52, 53. 54 detects the sandbox (deliberate stack overflow) |
| dsc.gg v7.6 | yes | user code is compiled straight into the VM, so the devirt output *is* the script. String literals stay behind a runtime decryptor (`T[k] or T[dec(...)]`). Loaders also reconstructed |
| 7.6 Nyx, classic-VM 7.7, 7.7 Nyx with classic VM, v8.0 (`script.lua` style) | not applicable | **decompiled to source** by the inner engine (`*.source.lua`) |
| 7.7 Nyx / 7.8 / v8.0 "opaque handler" builds (1, 2, 3, 4, 6, 11, 13, 14, 16, 21, 22, protected) | yes (the Voltfuscator runtime) | **not decompiled.** Loader targets recovered from sandbox behaviour |

## Voltfuscator v8.1

8.1 adds a per-function dispatcher that picks, for each function body, between the classic
bytecode VM and an **opaque-handler VM**. Consequences:

- **Classic-VM 8.1 files decompile fully** to source (same engine as v8.0), e.g. the Nauru Hub
  key-system loaders in the sample set.
- When a file's **main** function is compiled to the opaque-handler VM, that body cannot be
  decompiled. The tool decompiles whatever classic functions it can reach and replaces each
  opaque body with an `error("... opaque-handler VM ...")` stub, so the output still compiles and
  shows the structure. Fully-opaque files report this and fall back to the sandbox reconstruction.
- The opaque-handler VM is the same unsolved wall as the v8.0 "opaque handler" builds: every real
  instruction is a one-shot runtime closure called as `FX(LH, 1, LR)`, with registers behind a
  protected table. `ci/symtrace.lua` is the prototype for cracking it; it is not finished.

## Not done yet

- **"Opaque handler" builds** (samples 1, 2, 3, 4, 6, 11, 13, 14, 16, 21, 22, protected.lua.txt). Here the
  interpreter loop has only 3-4 dispatch classes and every real handler is a closure produced by the
  runtime (`handler(arg, 1, state)`). Registers are a raw table behind a protected metatable, and each
  handler can be run once per fetch. The next step is to trace handlers with symbolic proxy values:
  `ci/symtrace.lua` is a prototype. For sample 2 it already recovers
  `loadstring(game:HttpGet("https://gist.githubusercontent.com/exe-scripts677/.../Exe.duels"))()`. It still
  needs fork detection for truth tests and a lifter to IR.
- **Runtime string decryptor in dsc.gg v7.6 output.** This could be resolved by running the decryptor
  calls in the sandbox.
- Decompiled code still carries some register-allocation noise (copies like `v4 = game_2`) and can
  repeat a closure body when the same closure is both called and stored.
- The Roblox mock is good enough for Voltfuscator's checks. Game-specific scripts still stop where
  they touch real game objects.
