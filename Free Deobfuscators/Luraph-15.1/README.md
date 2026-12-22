# Fast Luraph v15.1 Deobfuscator

Offline Luau analysis for supported Luraph v14, v15, and v15.1 scripts. It can recover readable Luau when the format is supported, or emit a behavior trace when full recovery is not available. Use it only with scripts you own or are authorized to analyze. This is an independent project and is not affiliated with Roblox or Luraph.

## Run it

### Requirements

- Python 3.10 or newer
- Rust stable with Cargo
- Git, CMake, and a C++ compiler (MSVC on Windows, Xcode Command Line Tools on macOS, or GCC/Clang on Linux)
- Node.js 18+ only if you want to use the reference CLI or run `npm test`

### Build

Run these from the repository root. The Luau builder compiles the patched `luau` and `luau-ast` programs for the current machine and places them under `src/bin/<os>-<arch>/`.

```sh
python tools/build_luau.py --portable --jobs 4
cargo build --locked --release --manifest-path src/native/Cargo.toml
```

On macOS/Linux, the executable is:

```sh
src/native/target/release/luraph-deob
```

On Windows PowerShell, use:

```powershell
.\src\native\target\release\luraph-deob.exe
```

### Analyze a file

macOS/Linux:

```sh
src/native/target/release/luraph-deob path/to/input.lua -o path/to/output.luau
```

Windows PowerShell:

```powershell
.\src\native\target\release\luraph-deob.exe .\path\to\input.lua -o .\path\to\output.luau
```

By default, results are written to an `output/` directory next to each input. `-o` sets the output file for a single input. A folder may be supplied instead of a file.

### Common options

```text
--detect             Identify the input format without processing it
--no-devirt          Capture a behavior trace instead of lifting code
--best               Race lifting candidates; may use more CPU and memory
--debug              Keep intermediate files for troubleshooting
--timeout <seconds>  Limit each Luau run (default: 90)
--budget <seconds>   Set the harness time budget (default: 30)
--max-runs <n>       Limit capture attempts (default: 12)
--devirt-rounds <n>  Limit lifting rounds
--help               Show all usage options
```

For example, identify an input without processing it:

```sh
src/native/target/release/luraph-deob path/to/input.lua --detect
```

The CLI can successfully write a behavior trace when it cannot produce a complete lift. Check the output for unresolved markers such as `error("devirt:`; an exit code of zero means an output was written, not necessarily that every block was recovered.

## Reference Node CLI

The Node/Python implementation is also available for comparison:

```sh
node src/node/cli.js path/to/input.lua -o path/to/output.luau
```

Set `PYTHON_BIN` if Python is not discoverable automatically. For example, on macOS:

```sh
PYTHON_BIN="$(command -v python3)" node src/node/cli.js path/to/input.lua
```

## Cross-platform support

The source build and CI matrix target:

| Operating system | Architectures |
|---|---|
| Windows | x86_64 |
| Linux | x86_64 |
| macOS | Intel x86_64, Apple Silicon arm64 |

Build on the target machine; `--portable` avoids host-specific CPU tuning, but does not cross-compile to another operating system or architecture. Set `LUAU_BIN` and `LUAU_AST_BIN` to use custom Luau executables. If PyPy is installed and available on `PATH`, larger lifts can use it automatically; `DEOB_PYPY` overrides its location and `PYTHON_BIN` selects CPython.

## Tests

```sh
cargo fmt --manifest-path src/native/Cargo.toml -- --check
cargo test --locked --manifest-path src/native/Cargo.toml
npm test
```

The checked-in tests are lightweight helper and native unit tests. Larger regression fixtures are not included.

## Repository structure

- `src/native/` — Rust CLI and native graph analysis
- `src/node/` — Node reference CLI and support modules
- `src/python/engine/` — Python symbolic lifting engine
- `src/python/bridge.py` — worker interface used by the CLIs
- `src/runtime/` and `src/resources/` — Luau harness assets and shared protocol
- `tools/` — Luau build, cleanup, and inspection utilities
- `docs/` — usage and integration documentation
- `examples/` — synthetic sample input

See [the usage guide](docs/USAGE.md), [bot integration guide](docs/BOT-INTEGRATION.md), and [third-party notices](docs/legal/THIRD-PARTY-NOTICES.md).