"""Typed records for project, state and config JSON, with strict decoding.

`Record.from_json` rejects unknown keys, missing keys and wrong types, naming the exact field.
Rules that span fields live in each record's `__post_init__`, so they also hold for records built
in code.
"""
from __future__ import annotations

import base64
import binascii
import dataclasses
import json
import math
import os
import re
import types
import typing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Self

PROJECT_SCHEMA = "decompile-pipeline-project/1"
CONFIG_SCHEMA = "decompile-pipeline-config/1"
MAX_FILE_LINES = 400
CLEAN_ROOM_MARKER = "CLEANROOM.md"

Mode = Literal["mode_a", "mode_b", "mode_c"]

_IDENTIFIER = re.compile(r"[a-z0-9_]+")
_SHA1 = re.compile(r"[0-9a-f]{40}")
_HEX = re.compile(r"0x[0-9A-Fa-f]+")
_REMOTE = re.compile(r"[A-Za-z0-9_-]{2,}:")  # two or more characters: not a drive letter


class SchemaError(ValueError):
    """A record does not follow its schema."""


class CleanRoomViolation(PermissionError):
    """A path lies inside a repository marked as test truth only."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SchemaError(message)


def _decode(expected: Any, value: Any, where: str) -> Any:
    """Convert a JSON value to the annotated type `expected`, or raise SchemaError."""
    origin, args = typing.get_origin(expected), typing.get_args(expected)
    if origin in (types.UnionType, typing.Union):  # only `X | None` is used
        inner = next(arg for arg in args if arg is not type(None))
        return None if value is None else _decode(inner, value, where)
    if origin is Literal:
        _require(value in args, f"{where}: {value!r} is not one of {', '.join(args)}")
        return value
    if origin is tuple:
        _require(isinstance(value, (list, tuple)), f"{where}: expected a list")
        return tuple(_decode(args[0], item, f"{where}[{i}]") for i, item in enumerate(value))
    if origin is dict:
        _require(isinstance(value, dict), f"{where}: expected an object")
        return {key: _decode(args[1], item, f"{where}.{key}") for key, item in value.items()}
    if dataclasses.is_dataclass(expected):
        return expected.from_json(value, where)
    if expected is float and type(value) is int:
        value = float(value)
    # Exact type match, so that true/false is not accepted as an integer.
    _require(
        type(value) is expected,
        f"{where}: expected {expected.__name__}, got {type(value).__name__}",
    )
    _require(expected is not float or math.isfinite(value), f"{where}: must be finite")
    return value


def _encode(value: Any) -> Any:
    if isinstance(value, Record):
        return value.to_json()
    if isinstance(value, (list, tuple)):
        return [_encode(item) for item in value]
    if isinstance(value, dict):
        return {key: _encode(item) for key, item in value.items()}
    return value


class Record:
    """Base for every JSON record; subclasses are frozen dataclasses."""

    def to_json(self) -> dict[str, Any]:
        """JSON-ready dict; optional fields that are None are omitted."""
        pairs = ((f.name, getattr(self, f.name)) for f in dataclasses.fields(self))
        return {name: _encode(value) for name, value in pairs if value is not None}

    @classmethod
    def from_json(cls, data: Any, where: str | None = None) -> Self:
        where = where or cls.__name__
        _require(isinstance(data, dict), f"{where}: expected an object")
        fields = {f.name: f for f in dataclasses.fields(cls)}
        unknown = sorted(set(data) - set(fields))
        _require(not unknown, f"{where}: unknown keys {unknown}")
        missing = [
            name
            for name, f in fields.items()
            if name not in data
            and f.default is dataclasses.MISSING
            and f.default_factory is dataclasses.MISSING
        ]
        _require(not missing, f"{where}: missing keys {missing}")
        hints = typing.get_type_hints(cls)
        values = {name: _decode(hints[name], data[name], f"{where}.{name}") for name in data}
        try:
            return cls(**values)
        except SchemaError as error:
            raise SchemaError(f"{where}: {error}") from error


def _decode_b64(text: str, name: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as error:
        raise SchemaError(f"{name} is not valid base64") from error


# --- project.json -----------------------------------------------------------------------------


@dataclass(frozen=True)
class PchSpec(Record):
    header: str
    pch_name: str


@dataclass(frozen=True)
class BinarySpec(Record):
    name: str
    path: str
    sha1: str | None = None

    def __post_init__(self) -> None:
        _require(bool(self.name and self.path), "binary needs a name and a path")
        _require(
            self.sha1 is None or bool(_SHA1.fullmatch(self.sha1)),
            f"sha1 of {self.name} must be 40 lowercase hex digits",
        )


@dataclass(frozen=True)
class BuildSpec(Record):
    id: str
    role: Literal["target", "reference"]
    format: str
    arch: str
    binaries: tuple[BinarySpec, ...]
    default_compiler: str | None = None
    unit_compiler_overrides: dict[str, str] = field(default_factory=dict)
    base_cflags: tuple[str, ...] = ()
    pch: PchSpec | None = None
    symbols_hint: str | None = None

    def __post_init__(self) -> None:
        _require(bool(self.id), "build id is empty")
        _require(bool(self.binaries), f"build {self.id} lists no binaries")
        for name in ("format", "arch"):
            value = getattr(self, name)
            _require(bool(_IDENTIFIER.fullmatch(value)), f"build {self.id}: bad {name} {value!r}")


@dataclass(frozen=True)
class ProjectConfig(Record):
    schema: str
    name: str
    adapter: str
    primary_build: str
    builds: tuple[BuildSpec, ...]
    default_mode: Mode = "mode_a"
    sdk_libraries: tuple[str, ...] = ()
    symbol_priors: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require(self.schema == PROJECT_SCHEMA, f"schema must be {PROJECT_SCHEMA!r}")
        _require(bool(self.name), "project name is empty")
        _require(bool(_IDENTIFIER.fullmatch(self.adapter)), f"bad adapter {self.adapter!r}")
        roles = {build.id: build.role for build in self.builds}
        _require(len(roles) == len(self.builds), "build ids must be unique")
        _require(
            roles.get(self.primary_build) == "target",
            f"primary_build {self.primary_build!r} must name a build with role 'target'",
        )

    def local_inputs(self) -> list[str]:
        """Every local file or folder the project names; `host:path` priors are remote."""
        paths = list(self.sdk_libraries)
        paths += [prior for prior in self.symbol_priors if not _REMOTE.match(prior)]
        for build in self.builds:
            paths += [binary.path for binary in build.binaries]
            if build.pch:
                paths.append(build.pch.header)
            if build.symbols_hint:
                paths.append(build.symbols_hint)
        return paths


def load_project(project_json: str | os.PathLike[str]) -> ProjectConfig:
    """Read a workspace's project.json, refusing any input inside a clean-room repository."""
    path = assert_clean_room_path(project_json)
    project = ProjectConfig.from_json(json.loads(path.read_text(encoding="utf-8")))
    for local_input in project.local_inputs():
        assert_clean_room_path(path.parent / local_input)
    return project


# --- matching state ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RelocSite(Record):
    offset: int
    kind: str
    target_kind: str
    target_name: str
    addend: int = 0
    target_const_bytes_b64: str | None = None

    def __post_init__(self) -> None:
        _require(self.offset >= 0, "relocation offset is negative")
        if self.target_const_bytes_b64 is not None:
            _decode_b64(self.target_const_bytes_b64, "target_const_bytes_b64")


@dataclass(frozen=True)
class SliceRecord(Record):
    build_id: str
    binary_id: str
    symbol_id: str
    va: int
    size: int
    section: str
    raw_bytes_b64: str
    relocs: tuple[RelocSite, ...] = ()
    frame_bytes: int = 0
    saved_regs: tuple[str, ...] = ()
    compiler_fingerprint: str | None = None

    def __post_init__(self) -> None:
        _require(self.va >= 0 and self.frame_bytes >= 0, "va and frame_bytes must be >= 0")
        actual = len(self.raw_bytes)
        _require(actual == self.size, f"size is {self.size} but raw_bytes_b64 holds {actual}")
        for reloc in self.relocs:
            _require(reloc.offset < self.size, f"relocation at {reloc.offset} is past the end")

    @property
    def raw_bytes(self) -> bytes:
        return _decode_b64(self.raw_bytes_b64, "raw_bytes_b64")


@dataclass(frozen=True)
class FastVerifyResult(Record):
    build_id: str
    symbol_id: str
    exact_bytes: bool
    exact_relocs: bool
    verified: bool
    match_ratio: float
    compiled_size: int
    target_size: int
    frame_delta: int = 0
    saved_reg_diff: tuple[str, ...] = ()
    reloc_mismatches: tuple[str, ...] = ()
    diff_shapes: tuple[str, ...] = ()
    elapsed_ms: float = 0.0

    def __post_init__(self) -> None:
        _require(0.0 <= self.match_ratio <= 1.0, "match_ratio must be within 0..1")
        _require(self.compiled_size >= 0 and self.target_size >= 0, "sizes must be >= 0")
        exact = (
            self.exact_bytes
            and self.exact_relocs
            and self.compiled_size == self.target_size
            and self.frame_delta == 0
            and not self.saved_reg_diff
            and not self.reloc_mismatches
        )
        _require(exact or not self.verified, "verified is true but the result lists differences")


@dataclass(frozen=True)
class ChangeEvidence(Record):
    build_id: str
    va: str
    insn: str | None = None
    mac_sym: str | None = None

    def __post_init__(self) -> None:
        _require(bool(_HEX.fullmatch(self.va)), f"evidence va {self.va!r} is not 0x-hex")


@dataclass(frozen=True)
class HeaderChangeRequest(Record):
    request_id: str
    unit: str
    function: str
    kind: Literal["add_struct_field", "fix_vtable_slot", "decl_count_window"]
    target_type: str
    proposed_c_decl: str
    evidence: tuple[ChangeEvidence, ...]
    byte_offset: str | None = None

    def __post_init__(self) -> None:
        _require(bool(self.evidence), "a header change needs evidence")
        if self.byte_offset is None:
            _require(self.kind == "decl_count_window", f"{self.kind} needs a byte_offset")
        else:
            _require(bool(_HEX.fullmatch(self.byte_offset)), "byte_offset is not 0x-hex")


@dataclass(frozen=True)
class ProvenanceRecord(Record):
    """Where a recovered name came from; `stream` follows the five-stream precedence."""

    build_id: str
    symbol_id: str
    name: str
    stream: Literal[
        "debug_info", "embedded_metadata", "sdk_library", "cross_build", "cross_game"
    ]
    source: str
    confidence: float
    evidence: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require(bool(self.name and self.source), "provenance needs a name and a source")
        _require(0.0 <= self.confidence <= 1.0, "confidence must be within 0..1")


# --- config.json ------------------------------------------------------------------------------


@dataclass(frozen=True)
class PipelineConfig(Record):
    schema: str
    worker_limits: dict[str, int]
    ram_brake_pct: int
    short_tmp_root: str
    max_stalled_attempts: int
    output_token_cap: int
    default_mode: Mode
    max_file_lines: int

    def __post_init__(self) -> None:
        _require(self.schema == CONFIG_SCHEMA, f"schema must be {CONFIG_SCHEMA!r}")
        _require(bool(self.worker_limits), "worker_limits is empty")
        for name, limit in self.worker_limits.items():
            _require(limit >= 1, f"worker_limits.{name} must be >= 1")
        _require(1 <= self.ram_brake_pct <= 100, "ram_brake_pct must be within 1..100")
        _require(self.max_stalled_attempts >= 1, "max_stalled_attempts must be >= 1")
        _require(self.output_token_cap >= 1, "output_token_cap must be >= 1")
        _require(
            1 <= self.max_file_lines <= MAX_FILE_LINES,
            f"max_file_lines must be within 1..{MAX_FILE_LINES}",
        )


def load_config(path: str | os.PathLike[str]) -> PipelineConfig:
    return PipelineConfig.from_json(json.loads(Path(path).read_text(encoding="utf-8")), "config")


# --- clean-room guard -------------------------------------------------------------------------


def assert_clean_room_path(path: str | os.PathLike[str]) -> Path:
    """Return the absolute path, or raise if it or any parent holds a CLEANROOM.md.

    The path is checked both as written and with links resolved. Errors other than "not there"
    propagate, so an unreadable folder is refused rather than allowed.
    """
    absolute = Path(os.path.abspath(path))
    for start in {absolute, Path(os.path.realpath(path))}:
        for folder in (start, *start.parents):
            try:
                os.stat(folder / CLEAN_ROOM_MARKER)
            except (FileNotFoundError, NotADirectoryError):
                continue
            raise CleanRoomViolation(f"{path} is inside clean-room repository {folder}")
    return absolute
