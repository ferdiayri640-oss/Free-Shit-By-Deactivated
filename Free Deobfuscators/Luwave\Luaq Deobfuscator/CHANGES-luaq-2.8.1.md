# LuaQ 2.8.1 support

Symptom: `-- (nothing reached the trace before it stopped)` followed by a 75 s
stall after `/v4/session/open`.

What was wrong and what changed:

1. **Guard-end signal (main cause).** The mock only starts logging payload
   lines after the protector destroys its probe ScreenGui (2.5/2.7). The 2.8.1
   guard only probes a FloatCurve, so that never happened and every payload
   line was dropped. The guard now also ends at the first key-server handshake
   request (a stream build can't open a session before passing its guard).
   Guard-phase lines are always written to `.guard.log` and shown in the report
   if no end signal is ever seen.
2. **False "stall".** Nothing was logged, so the 75 s no-output detector killed
   a run that was still working. Stall detection now also counts `.guard.log`
   growth and the child's CPU time (from /proc): a busy, quiet VM is left running
   until the watchdog stops it with a report. A quiet, idle process is still
   stopped early.
3. **Native SHA-256.** 2.8 won't run without a "native" digest
   (`crypt.hash` / `EncodingService:ComputeStringHash`) and sends every
   chunk MAC through it. The pure-Lua digest was most of the runtime.
   `__relua.sha256` is now done in C.
4. **Watchdog.** `__relua.deadline` / `__relua.abort` / `__relua.handler` use
   the VM interrupt hook, so the time/step budget also stops pure-compute loops
   and can't be swallowed by a payload's `pcall`.
5. **Step budget.** LuaQ's cooperative-yield helper calls `task.wait()` every
   16 ms of decrypt work, and that used up the 4000-wait budget after about 64 s.
   Waits spaced more than 10 ms apart now count as 1/4 of a step.
6. **Clock.** `tick()` / `os.time()` were pinned, so `repeat ... until tick()-t > n`
   hung. They now follow a deterministic virtual clock that waits move forward.
7. **`LUAQ_SEAL_RESOLVE`.** 2.8.1 probes this global. The mock used to return a
   truthy proxy for it; `LUAQ*` globals now read as nil, like on a real executor.

The bundled `luau` is rebuilt (statically) from `relua_bridge_Repl.patch` with
`build_luau.sh`. Without the new natives the mock falls back to the Lua paths.
