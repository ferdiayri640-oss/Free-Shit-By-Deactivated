import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
LUNE_BIN = SCRIPT_DIR / ("lune.exe" if (SCRIPT_DIR / "lune.exe").is_file() else "lune")
ENGINE_LUAU = SCRIPT_DIR / "engine" / "luraph_core.luau"
DESKTOP_DIR = Path.home() / "Desktop"
DEFAULT_TIMEOUT = 300


def clean_input_path(raw_path: str) -> Path:
    value = raw_path.strip()
    if value.startswith("&"):
        value = value[1:].strip()
    value = value.strip("'\"`").strip()
    path = Path(value).expanduser()
    if path.is_absolute():
        return path
    for base in (SCRIPT_DIR, DESKTOP_DIR):
        candidate = base / path
        if candidate.exists():
            return candidate.resolve()
    return path.resolve()


def _ensure_runtime_executable() -> None:
    if os.name != "nt" and LUNE_BIN.is_file() and not os.access(LUNE_BIN, os.X_OK):
        try:
            LUNE_BIN.chmod(LUNE_BIN.stat().st_mode | 0o111)
        except OSError as error:
            raise RuntimeError(f"bundled Lune is not executable: {LUNE_BIN}: {error}") from error
    if not LUNE_BIN.is_file() or (os.name != "nt" and not os.access(LUNE_BIN, os.X_OK)):
        raise RuntimeError(f"Lune runtime not found or not executable: {LUNE_BIN}")


def dump_single_file(target_path: Path, output_path: Path | None = None, timeout: int = DEFAULT_TIMEOUT) -> bool:
    if not target_path.is_file():
        print(f"[!] Input file not found: {target_path}", file=sys.stderr)
        return False
    if not ENGINE_LUAU.is_file():
        print(f"[!] Engine core not found: {ENGINE_LUAU}", file=sys.stderr)
        return False
    try:
        _ensure_runtime_executable()
    except RuntimeError as error:
        print(f"[!] {error}", file=sys.stderr)
        return False

    output_lua = output_path or target_path.with_name(f"{target_path.stem}-output.lua")
    output_lua = output_lua.resolve()
    temp_json = Path(tempfile.gettempdir()) / f"luraph_dump_{os.getpid()}_{target_path.stem}.json"
    output_lua.unlink(missing_ok=True)
    temp_json.unlink(missing_ok=True)
    output_lua.parent.mkdir(parents=True, exist_ok=True)

    command = [
        str(LUNE_BIN),
        "run",
        str(ENGINE_LUAU),
        str(target_path.resolve()),
        str(temp_json),
        str(output_lua),
    ]
    print(f"[+] Processing: {target_path.name}")
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            cwd=str(SCRIPT_DIR),
            timeout=max(5, int(timeout)),
            check=False,
        )
    except subprocess.TimeoutExpired:
        print(f"[!] Dumper timed out after {timeout} seconds", file=sys.stderr)
        return False
    except OSError as error:
        print(f"[!] Failed to start Lune: {error}", file=sys.stderr)
        return False
    finally:
        temp_json.unlink(missing_ok=True)

    if result.stdout:
        print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
    if result.returncode == 0 and output_lua.is_file() and output_lua.stat().st_size > 0:
        print(f"[+] Output: {output_lua} ({output_lua.stat().st_size:,} bytes)")
        return True
    diagnostic = (result.stderr or result.stdout or "engine exited without output").strip()
    print(f"[!] Failed to deobfuscate {target_path.name}: {diagnostic[-2000:]}", file=sys.stderr)
    return False


def dump_path(target_path: Path, output_path: Path | None = None, timeout: int = DEFAULT_TIMEOUT) -> int:
    if target_path.is_dir():
        candidates = sorted(
            item for pattern in ("*.lua", "*.txt", "*.luau") for item in target_path.glob(pattern)
            if not item.name.endswith("-output.lua")
        )
        if not candidates:
            print(f"[!] No Lua/txt scripts found in folder: {target_path}", file=sys.stderr)
            return 1
        success_count = sum(dump_single_file(item, timeout=timeout) for item in candidates)
        print(f"[+] Batch complete: {success_count}/{len(candidates)} files successfully dumped.")
        return 0 if success_count == len(candidates) else 1
    return 0 if dump_single_file(target_path, output_path=output_path, timeout=timeout) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the local Lua VM dumper")
    parser.add_argument("input")
    parser.add_argument("-o", "--output")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    args = parser.parse_args()
    return dump_path(clean_input_path(args.input), Path(args.output) if args.output else None, args.timeout)


if __name__ == "__main__":
    raise SystemExit(main())
