"""Safe post-capture bytecode analysis and constant recovery.

This module only reads the typed IR and captured bytecode emitted by the
Luraph pipeline. It never executes recovered or protected code.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path
from typing import Any


def _lua_quote(value: str) -> str:
    pieces = ['"']
    for char in value:
        code = ord(char)
        if char == '"':
            pieces.append('\\"')
        elif char == "\\":
            pieces.append('\\\\')
        elif char == "\n":
            pieces.append("\\n")
        elif char == "\r":
            pieces.append("\\r")
        elif char == "\t":
            pieces.append("\\t")
        elif 32 <= code <= 126:
            pieces.append(char)
        else:
            pieces.append(f"\\{code:03d}")
    pieces.append('"')
    return "".join(pieces)


def _decode_cell(cell: str) -> tuple[str, Any] | None:
    if cell == "N":
        return None
    if cell.startswith("S"):
        raw = bytes.fromhex(cell[1:])
        return "string", raw.decode("utf-8", "replace")
    if cell.startswith("D"):
        try:
            return "number", int(cell[1:])
        except ValueError:
            return "number", cell[1:]
    if cell.startswith("P"):
        return "prototype", cell[1:]
    if cell.startswith("B"):
        return "boolean", cell[1:] not in {"0", "false", "False"}
    if cell.startswith("F"):
        try:
            return "number", float(cell[1:])
        except ValueError:
            return "opaque", cell
    return "opaque", cell


def _key(kind: str, value: Any) -> str:
    return json.dumps([kind, value], ensure_ascii=False, sort_keys=True)


def _bytecode_report(data: bytes) -> dict[str, Any]:
    counts = Counter(data)
    size = len(data)
    entropy = 0.0
    if size:
        entropy = -sum((count / size) * math.log2(count / size) for count in counts.values())
    printable = sum(32 <= byte <= 126 or byte in (9, 10, 13) for byte in data)
    return {
        "format_version": 1,
        "size_bytes": size,
        "sha256": hashlib.sha256(data).hexdigest(),
        "unique_byte_values": len(counts),
        "entropy_bits_per_byte": round(entropy, 6),
        "printable_ratio": round(printable / size, 6) if size else 0.0,
        "zero_byte_count": counts.get(0, 0),
        "top_byte_values": [
            {"byte": byte, "count": count}
            for byte, count in counts.most_common(16)
        ],
    }


def analyze_stage(stage: str | Path) -> dict[str, str]:
    """Write analysis artifacts into a completed deobfuscator stage.

    Returns paths relative to ``stage`` for the generated reports.
    """
    root = Path(stage)
    ir_path = root / "artifacts" / "full_ir.tsv"
    bytecode_path = root / "artifacts" / "bytecode.bin"
    if not ir_path.is_file():
        raise FileNotFoundError(f"typed IR not found: {ir_path}")
    if not bytecode_path.is_file():
        raise FileNotFoundError(f"captured bytecode not found: {bytecode_path}")

    occurrences: Counter[str] = Counter()
    values: dict[str, dict[str, Any]] = {}
    prototypes: defaultdict[str, set[int]] = defaultdict(set)
    instruction_count = 0
    prototype_count = 0
    current_proto = -1

    for line in ir_path.read_text(encoding="utf-8", errors="replace").splitlines():
        fields = line.split("\t")
        if not fields:
            continue
        if fields[0] == "P" and len(fields) > 1:
            prototype_count += 1
            try:
                current_proto = int(fields[1])
            except ValueError:
                current_proto = -1
            continue
        if fields[0] != "I":
            continue
        instruction_count += 1
        for cell in fields[2:]:
            decoded = _decode_cell(cell)
            if decoded is None:
                continue
            kind, value = decoded
            if kind in {"prototype", "opaque"}:
                continue
            key = _key(kind, value)
            occurrences[key] += 1
            values.setdefault(key, {"kind": kind, "value": value})
            if current_proto >= 0:
                prototypes[key].add(current_proto)

    constants = []
    for key, item in values.items():
        entry = dict(item)
        entry["uses"] = occurrences[key]
        entry["prototype_count"] = len(prototypes[key])
        entry["prototypes"] = sorted(prototypes[key])[:64]
        if entry["kind"] == "string":
            entry["utf8_length"] = len(entry["value"])
            entry["hex"] = entry["value"].encode("utf-8", "replace").hex()
        constants.append(entry)
    constants.sort(key=lambda item: (-item["uses"], item["kind"], str(item["value"])))

    by_kind = Counter(item["kind"] for item in constants)
    constants_report = {
        "format_version": 1,
        "source": "artifacts/full_ir.tsv",
        "instruction_count": instruction_count,
        "prototype_count": prototype_count,
        "total_constant_occurrences": sum(occurrences.values()),
        "unique_constant_count": len(constants),
        "counts_by_kind": dict(sorted(by_kind.items())),
        "constants": constants,
    }
    bytecode_report = _bytecode_report(bytecode_path.read_bytes())
    bytecode_report.update({
        "source": "artifacts/bytecode.bin",
        "instruction_count": instruction_count,
        "prototype_count": prototype_count,
    })

    constants_json = root / "recovered_constants.json"
    bytecode_json = root / "bytecode_analysis.json"
    constants_lua = root / "recovered_constants.lua"
    constants_json.write_text(json.dumps(constants_report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    bytecode_json.write_text(json.dumps(bytecode_report, indent=2) + "\n", encoding="utf-8")

    lua_lines = [
        "-- Automatically recovered from typed IR; informational data only.",
        "return {",
    ]
    for index, item in enumerate(constants, 1):
        kind = _lua_quote(str(item["kind"]))
        value = item["value"]
        if item["kind"] == "string":
            rendered = _lua_quote(value)
        elif item["kind"] == "number":
            rendered = str(value)
        elif item["kind"] == "boolean":
            rendered = "true" if value else "false"
        else:
            rendered = _lua_quote(str(value))
        lua_lines.append(
            f"  [{index}] = {{ kind = {kind}, value = {rendered}, uses = {item['uses']} }},"
        )
    lua_lines.append("}")
    constants_lua.write_text("\n".join(lua_lines) + "\n", encoding="utf-8")

    return {
        "constants_json": constants_json.relative_to(root).as_posix(),
        "constants_lua": constants_lua.relative_to(root).as_posix(),
        "bytecode_json": bytecode_json.relative_to(root).as_posix(),
    }
