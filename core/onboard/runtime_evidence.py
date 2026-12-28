"""Version 1 observer JSON. All addresses are unsigned module RVAs (integer or 0x hex).
Only the scene catalogue is optional. A null receiver denotes a non-member call.
The observer's words are scalars, never expressions or addresses to dereference.
"""
from __future__ import annotations

import math
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Mapping

from core.cleanroom import assert_clean_room_path
from core.codec import load_json_file, require

Scalar = bool | int | float | str | None


@dataclass(frozen=True)
class HotFunction:
    hits: int
    scenes: tuple[str, ...]
    callers: tuple[int, ...]


@dataclass(frozen=True)
class CallSample:
    this_vtable_rva: int | None
    args: tuple[Scalar, ...]
    ret: Scalar
    scene: str


@dataclass(frozen=True)
class Field:
    offset: int
    kind: str
    sample_values: tuple[Scalar, ...]
    changed_in_scenes: tuple[str, ...]


@dataclass(frozen=True)
class HeapObservation:
    size: int
    fields: tuple[Field, ...]


@dataclass(frozen=True)
class RuntimeEvidence:
    schema_version: int
    exe_sha256: str
    scenes: tuple[str, ...]
    hot_functions: Mapping[int, HotFunction]
    call_samples: Mapping[int, tuple[CallSample, ...]]
    heap_observations: Mapping[int, HeapObservation]


def _keys(row: object, where: str, required: str, optional: str = "") -> None:
    require(isinstance(row, dict), f"{where}: expected object")
    missing = set(required.split()) - row.keys()
    extra = row.keys() - required.split() - set(optional.split())
    require(not missing, f"{where}: missing {sorted(missing)}")
    require(not extra, f"{where}: unknown {sorted(extra)}")


def _list(value, where: str) -> list:
    require(isinstance(value, list), f"{where}: expected list")
    return value


def _uint(value, where: str, bits: int = 32) -> int:
    require(type(value) is int and 0 <= value < 1 << bits, f"{where}: expected uint{bits}")
    return value


def _rva(value, where: str) -> int:
    if isinstance(value, str) and re.fullmatch(r"0[xX][0-9a-fA-F]{1,8}", value):
        return int(value, 16)
    return _uint(value, where)


# These tokens are copied verbatim into maps and Markdown dossiers.
_TAG = re.compile(r"[A-Za-z0-9_]+(?:([.:/@-]|::)[A-Za-z0-9_]+)*")
_SAMPLE = re.compile(
    r"0[xX][0-9a-fA-F]+|[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?"
    r"|[A-Za-z_][A-Za-z0-9_]*(?:(\.|::)[A-Za-z_][A-Za-z0-9_]*)*"
)
_PROMPT = re.compile(
    r"(?:^|[^a-z0-9])(?:(?:system|assistant|user|developer|tool|instruction|prompt):"
    r"|ignore[_.:/@-]+(?:all[_.:/@-]+)?(?:previous|prior|instructions))", re.IGNORECASE,
)


def _text(value, where: str, limit: int = 128, pattern: re.Pattern[str] = _TAG) -> str:
    require(isinstance(value, str) and 0 < len(value) <= limit, f"{where}: expected 1 to {limit} characters")
    require(bool(pattern.fullmatch(value)) and not _PROMPT.search(value), f"{where}: invalid observer token")
    return value


def _tags(values, where: str) -> tuple[str, ...]:
    return tuple(_text(tag, where) for tag in _list(values, where))


def _scalar(value, where: str) -> Scalar:
    if isinstance(value, str):
        return _text(value, where, pattern=_SAMPLE)
    require(value is None or type(value) in (bool, int) or type(value) is float and math.isfinite(value),
            f"{where}: expected a sample value")
    return value


def _fields(rows, size: int, prefix: str) -> tuple[Field, ...]:
    fields = {}
    for i, row in enumerate(_list(rows, prefix)):
        at = f"{prefix}[{i}]"
        _keys(row, at, "offset kind sample_values changed_in_scenes")
        offset = _rva(row["offset"], at + ".offset")
        require(offset < size and offset not in fields, f"{at}: invalid or duplicate field offset")
        fields[offset] = Field(
            offset, _text(row["kind"], at + ".kind", limit=64),
            tuple(_scalar(v, at + ".sample_values") for v in _list(row["sample_values"], at + ".sample_values")),
            _tags(row["changed_in_scenes"], at + ".changed_in_scenes"),
        )
    return tuple(fields.values())


def load_runtime_evidence(path: str | Path, expected_sha256: str | None = None) -> RuntimeEvidence:
    data = load_json_file(assert_clean_room_path(path))
    _keys(data, "runtime evidence", "schema_version exe_sha256 hot_functions call_samples heap_observations",
          "scenes")
    require(_uint(data["schema_version"], "schema_version") == 1, "unsupported schema_version")
    digest = data["exe_sha256"]
    require(isinstance(digest, str) and bool(re.fullmatch(r"[a-fA-F0-9]{64}", digest)), "invalid exe_sha256")
    if expected_sha256 is not None:
        require(digest.lower() == expected_sha256.lower(), "runtime evidence exe_sha256 mismatch")
    scenes = _tags(data.get("scenes", []), "scenes")
    hot, heap = {}, {}
    calls = defaultdict(list)
    for i, row in enumerate(_list(data["hot_functions"], "hot_functions")):
        at = f"hot_functions[{i}]"
        _keys(row, at, "rva hits scenes callers")
        rva = _rva(row["rva"], at + ".rva")
        require(rva not in hot, f"{at}: duplicate function RVA")
        hot[rva] = HotFunction(
            _uint(row["hits"], at + ".hits", 64), _tags(row["scenes"], at + ".scenes"),
            tuple(_rva(v, at + ".callers") for v in _list(row["callers"], at + ".callers")),
        )
    for i, row in enumerate(_list(data["call_samples"], "call_samples")):
        at = f"call_samples[{i}]"
        _keys(row, at, "rva this_vtable_rva args ret scene")
        table = row["this_vtable_rva"]
        calls[_rva(row["rva"], at + ".rva")].append(CallSample(
            None if table is None else _rva(table, at + ".this_vtable_rva"),
            tuple(_scalar(v, at + ".args") for v in _list(row["args"], at + ".args")),
            _scalar(row["ret"], at + ".ret"), _text(row["scene"], at + ".scene"),
        ))
    for i, row in enumerate(_list(data["heap_observations"], "heap_observations")):
        at = f"heap_observations[{i}]"
        _keys(row, at, "vtable_rva size fields")
        table = _rva(row["vtable_rva"], at + ".vtable_rva")
        size = _uint(row["size"], at + ".size")
        require(size > 0 and table not in heap, f"{at}: empty object or duplicate vtable RVA")
        heap[table] = HeapObservation(size, _fields(row["fields"], size, at + ".fields"))
    return RuntimeEvidence(
        1, digest.lower(), scenes, MappingProxyType(hot),
        MappingProxyType({k: tuple(v) for k, v in calls.items()}), MappingProxyType(heap),
    )


def evidence_for_rva(evidence: RuntimeEvidence, rva: int) -> str:
    """At most one example call and a few observed fields. Never infer a type from a sample."""
    parts = []
    if hot := evidence.hot_functions.get(rva):
        parts.append(f"hits={hot.hits} scenes={','.join(s[:24] for s in hot.scenes[:3])}")
        if hot.callers:
            parts.append("callers=" + ",".join(hex(v) for v in hot.callers[:3]))
    if samples := evidence.call_samples.get(rva):
        sample = samples[0]
        parts.append(f"calls={len(samples)} scene={sample.scene[:24]}")
        parts.append(f"args={str(list(sample.args[:4]))[:56]} ret={str(sample.ret)[:24]}")
        table = sample.this_vtable_rva
        if table is not None:
            parts.append(f"this_vtable_rva={table:#x}")
            if obj := evidence.heap_observations.get(table):
                parts.append(f"size={obj.size}")
                for field in obj.fields[:3]:
                    changed = ",".join(s[:16] for s in field.changed_in_scenes[:2])
                    parts.append(f"+{field.offset:#x} {field.kind[:16]}={str(field.sample_values[:2])[:24]}"
                                 + (f" changed={changed}" if changed else ""))
    return " ".join(parts).encode()[:360].decode(errors="ignore")
