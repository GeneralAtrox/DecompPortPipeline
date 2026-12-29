"""`dp.py onboard`: stage 1 reads every binary of a project and names its compilers.

Stage 2 is in `core.onboard_symbols`. Output goes to `<workspace>/.work/onboard/`. Binaries are
only ever read. The files hold no times or machine paths, so equal inputs give equal bytes.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import struct
import sys
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any

from arch import ArchError
from compilers.catalogue import CATALOGUE
from compilers.fingerprint import fingerprint_image, fingerprint_object
from compilers.registry import CompilerRegistry, load_registry
from core.cleanroom import assert_clean_room_path
from core.codec import SchemaError, require
from core.filelock import FileLock, lock_path_for, read_json, write_json
from core.onboard.units import (
    fingerprint_units,
    group_units,
    guessed_functions,
    read_splits,
    splits_beside,
)
from core.process_share import share
from core.project_files import require_files
from core.schema import BinarySpec, BuildSpec, ProjectConfig, load_project, project_path
from formats import XexUnsupportedError, load_binary, load_object
from formats.apple_pef import parse_pef, pef_member
from formats.base import BinaryImage, FormatError
from formats.object_unit import ObjectUnit
from symbols.readers.debug_model import DebugExtraction, DebugFormatError, DebugSymbol
from symbols.readers.debug_readers import read_debug_file
from symbols.function_starts import SH4_ARCHES, adapter_arch, flat_image

INGEST_SCHEMA = "onboard-ingest/1"
OUTPUT = Path(".work", "onboard")
REPO = Path(__file__).resolve().parents[2]
TOOL_FOLDERS = ("arch", "compilers", "core", "formats", "symbols")
_LARGE_BYTES = 4 << 20  # of all binaries together, below which one process is enough
DREAMCAST_BASE = 0x8C010000  # where the console loads 1ST_READ.BIN
_UNPLACEABLE = ("va is an offset", "no section headers")


@dataclass
class Binary:
    """One file of a build. `key` is what its symbol claims are filed under."""

    key: str
    build: BuildSpec
    spec: BinarySpec
    path: Path
    data: bytes
    primary: bool
    part: str = ""
    indexed: dict[int, dict] | None = None
    pe_tables: object = None

    @cached_property
    def parsed(self) -> tuple[BinaryImage | None, ObjectUnit | None]:
        """A linked program, or an object file. Neither for an encrypted Xbox 360 program."""
        if self.spec.pef_member:
            return parse_pef(self.data, self.spec.name, self.key), None
        if self.build.format == "flat":
            is_known = self.build.arch in SH4_ARCHES
            require(is_known, f"{self.key}: only sh4 has a known load address")
            return flat_image(self.data, DREAMCAST_BASE, self.build.arch, self.key), None
        try:
            return load_binary(self.path, self.key), None
        except XexUnsupportedError:
            return None, None
        except FormatError as not_program:
            try:
                return None, load_object(self.path, self.key)
            except FormatError as not_object:
                raise FormatError(f"{not_program}; as an object: {not_object}") from None

    @property
    def image(self) -> BinaryImage | None:
        return self.parsed[0]


@dataclass
class Workspace:
    root: Path
    project_path: Path
    project: ProjectConfig
    binaries: list[Binary]
    hints: dict[str, Path] = field(default_factory=dict)  # binary key -> symbols
    splits: dict[str, Path] = field(default_factory=dict)  # binary key -> splits

    @property
    def output(self) -> Path:
        return self.root / OUTPUT

    def debug_info(self, binary: Binary) -> list[tuple[str, DebugExtraction]]:
        """Stream 1: the build's symbols_hint, then what the file itself carries.

        A hint that cannot be read is an error. A binary without debug information is not.
        """
        found = []
        if hint := self.hints.get(binary.key):
            found.append((hint.name, read_debug_file(hint)))
        if binary.build.format != "flat" and not binary.spec.pef_member:
            try:
                found.append((binary.spec.name, read_debug_file(binary.path)))
            except DebugFormatError:
                pass  # stripped
        return found


def binary_key(build: BuildSpec, index: int) -> str:
    return build.id if len(build.binaries) == 1 else f"{build.id}/{build.binaries[index].name}"


def open_binary(root: Path, build: BuildSpec, index: int) -> Binary:
    spec, key = build.binaries[index], binary_key(build, index)
    file = assert_clean_room_path(root / spec.path)
    data = pef_member(file.read_bytes(), spec.sha1) if spec.pef_member else file.read_bytes()
    if spec.sha1 and hashlib.sha1(data).hexdigest() != spec.sha1:
        raise SchemaError(f"{key}: {spec.path} has another sha1 than the project gives")
    return Binary(key, build, spec, file, data, index == 0)


def open_workspace(project_json: str | Path) -> Workspace:
    path = project_path(project_json)
    project = load_project(path)
    root = path.parent
    require_files(root, project)
    from core.onboard.indexed_inputs import open_build
    binaries = [b for build in project.builds for b in open_build(root, build)]
    require(len({b.key for b in binaries}) == len(binaries), "two binaries of a build share a name")
    hints, splits = {}, {}
    for b in binaries:
        if hint := b.spec.symbols_path or (b.build.symbols_hint if b.primary else None):
            hints[b.key] = assert_clean_room_path(root / hint)
            if beside := splits_beside(hints[b.key]):
                splits[b.key] = beside
        if b.spec.splits_path:
            splits[b.key] = assert_clean_room_path(root / b.spec.splits_path)
    return Workspace(root, path, project, binaries, hints, splits)


def _pe_base(data: bytes) -> int | None:
    if not data.startswith(b"MZ") or len(data) < 0x40:
        return None
    optional = struct.unpack_from("<I", data, 0x3C)[0] + 24
    if optional + 32 > len(data):
        return None
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic == 0x10B:
        return struct.unpack_from("<I", data, optional + 28)[0]
    return struct.unpack_from("<Q", data, optional + 24)[0] if magic == 0x20B else None


def placed(
    extraction: DebugExtraction, binary: Binary
) -> tuple[list[tuple[int, DebugSymbol]], str | None]:
    """Each symbol with its address in the program. The text says what was left out and why."""
    image = binary.image
    if image is None:
        return [], f"{binary.key}: no program to place symbols in"
    base = 0
    if "va is an RVA" in extraction.warnings:
        base = _pe_base(binary.data)
    if base is None or any(w.startswith(_UNPLACEABLE) for w in extraction.warnings):
        return [], f"{binary.key}: the addresses of {extraction.format_name} cannot be placed"
    ranges = [(s.va, s.va + s.size) for s in image.sections]
    inside, outside = [], 0
    for symbol in extraction.symbols:
        va = base + symbol.va
        if any(low <= va < high for low, high in ranges):
            inside.append((va, symbol))
        else:
            outside += 1
    note = f"{binary.key}: {outside} symbols of {extraction.format_name} are outside the program"
    return inside, note if outside else None


def _tool_stamp() -> str:
    """The content of the code that makes the verdicts, so that a changed rule is run again."""
    digest = hashlib.sha256()
    for folder in TOOL_FOLDERS:
        for path in sorted((REPO / folder).rglob("*.py")):
            content = path.read_bytes()
            digest.update(f"{path.relative_to(REPO).as_posix()}\0{len(content)}\0".encode())
            digest.update(content)
    return digest.hexdigest()


def _hashes(files: dict[str, Path]) -> dict[str, str]:
    return {build: hashlib.sha256(path.read_bytes()).hexdigest() for build, path in files.items()}


def ingest_key(workspace: Workspace, registry: CompilerRegistry) -> str:
    """Everything that stage 1 depends on."""
    facts = {
        "schema": INGEST_SCHEMA,
        "project": hashlib.sha256(workspace.project_path.read_bytes()).hexdigest(),
        "binaries": {b.key: hashlib.sha256(b.data).hexdigest() for b in workspace.binaries},
        "indexed": {b.key: b.indexed for b in workspace.binaries if b.indexed is not None},
        "hints": _hashes(workspace.hints),
        "splits": _hashes(workspace.splits),
        "compilers": {name: registry.is_available(name) for name in CATALOGUE},
        "tool": _tool_stamp(),
    }
    return hashlib.sha256(json.dumps(facts, sort_keys=True).encode()).hexdigest()


def _declared(build: BuildSpec, registry: CompilerRegistry) -> dict[str, Any]:
    """The compilers that the project names, each capped where it is not to be had."""
    named = dict(build.unit_compiler_overrides)
    if build.default_compiler:
        named["*"] = build.default_compiler
    found = {}
    for unit, compiler in sorted(named.items()):
        available = registry.is_available(compiler)
        reason = None if available else f"no compiler {compiler} is in the registry"
        found[unit] = {
            "compiler_id": compiler,
            "available": available,
            "mode_cap": None if available else "mode_b",
            "compiler_gap_reason": reason,
        }
    return found


def _units(
    workspace: Workspace, binary: Binary, program, registry: CompilerRegistry, warnings: list[str]
) -> dict[str, Any]:
    """A fingerprint for each translation unit, as far as they can be told apart."""
    image = binary.image
    functions: dict[int, DebugSymbol] = {}
    for _, extraction in workspace.debug_info(binary):
        symbols, note = placed(extraction, binary)
        warnings += [note] if note else []
        for va, symbol in symbols:
            if symbol.kind == "func" and symbol.size > 0:
                known = functions.get(va)
                if known is None or symbol.unit and not known.unit:
                    functions[va] = dataclasses.replace(symbol, va=va)
    if not functions and image.arch == "x86_32" and len(program.linked or ()) > 1:
        functions = guessed_functions(image)  # several compilers, so it matters which made what
    splits = workspace.splits.get(binary.key)
    ranges = read_splits(splits) if splits else ()
    groups = group_units(image, functions, ranges, binary.build.unit_compiler_overrides)
    found, unread = fingerprint_units(image, functions, groups, program, registry.is_available)
    warnings += [f"{binary.key}: {text}" for text in unread]
    return found


def _ingest_binary(
    workspace: Workspace, binary: Binary, registry: CompilerRegistry
) -> tuple[dict[str, Any], list[str]]:
    """The binary's part of ingest.json, and what is to be warned of."""
    warnings: list[str] = []
    image, unit = binary.parsed
    units = {}
    if unit is not None:
        found = fingerprint_object(unit, None, registry.is_available, data=binary.data)
    else:
        found = fingerprint_image(binary.data, image, registry.is_available)
        if image is not None and binary.indexed is None:
            units = _units(workspace, binary, found, registry, warnings)
    loaded = image or unit
    if loaded is not None and loaded.arch != adapter_arch(binary.build.arch):
        warnings.append(f"{binary.key}: the project says {binary.build.arch}, not {loaded.arch}")
    return {
        "key": binary.key,
        "build": binary.build.id,
        "role": binary.build.role,
        "name": binary.spec.name,
        "path": binary.spec.path,
        "sha256": hashlib.sha256(binary.data).hexdigest(),
        **({"part": binary.part, "file_sha256": hashlib.sha256((workspace.root / binary.spec.path).read_bytes()).hexdigest()} if binary.part else {}),
        "size": len(binary.data),
        "format": loaded.format_name if loaded else binary.build.format,
        "arch": loaded.arch if loaded else binary.build.arch,
        "fingerprint": found.to_json(),
        "declared": _declared(binary.build, registry),
        "units": units,
    }, warnings


def _gaps(binaries: list[dict]) -> list[dict[str, str]]:
    """Every compiler that is missing, by the unit that needs it."""
    found = []
    for binary in binaries:
        own = binary["fingerprint"]
        # The program's own gap stands for all units that its compiler made.
        verdicts = [("", own)]
        verdicts += [
            (name, unit)
            for name, unit in binary["units"].items()
            if unit["compiler_id"] != own["compiler_id"]
        ]
        verdicts += [(f"declared {unit}", value) for unit, value in binary["declared"].items()]
        for unit, verdict in verdicts:
            if cap := verdict.get("mode_cap"):  # `to_json` leaves out what is None
                found.append({
                    "binary": binary["key"],
                    "unit": unit,
                    "compiler_id": verdict["compiler_id"],
                    "mode_cap": cap,
                    "compiler_gap_reason": verdict.get("compiler_gap_reason"),
                })
    return found


def write_outputs(folder: Path, files: dict[str, Any]) -> None:
    """Replace each file atomically, all under one lock so that a set stays together."""
    with FileLock(lock_path_for(folder / "onboard")):
        for name, content in files.items():
            write_json(folder / name, content)


def ingest(workspace: Workspace) -> tuple[dict[str, Any], bool]:
    """Stage 1. Returns ingest.json's content, and whether the file on disk was already current."""
    registry = load_registry(workspace.root)
    key = ingest_key(workspace, registry)
    target = workspace.output / "ingest.json"
    try:
        known = read_json(target)
    except ValueError:
        known = None  # damaged, so made again
    if isinstance(known, dict) and known.get("key") == key:
        return known, True
    # Another process gets one file, and not what was parsed of it here.
    bare = dataclasses.replace(workspace, binaries=[])
    rows = [(bare, dataclasses.replace(b), registry) for b in workspace.binaries]
    is_long = sum(len(b.data) for b in workspace.binaries) >= _LARGE_BYTES
    found = list(share(_ingest_binary, rows, is_long=is_long))
    binaries = [content for content, _ in found]
    warnings = [warning for _, several in found for warning in several]
    content = {
        "schema": INGEST_SCHEMA,
        "key": key,
        "project": workspace.project.name,
        "primary_build": workspace.project.primary_build,
        "binaries": binaries,
        "gaps": _gaps(binaries),
        "warnings": list(dict.fromkeys(warnings)),
    }
    write_outputs(workspace.output, {"ingest.json": content})
    return content, False


# --- the command -------------------------------------------------------------------------------


def _print_ingest(content: dict, reused: bool) -> None:
    for binary in content["binaries"]:
        found = binary["fingerprint"]
        cap = f", capped at {found['mode_cap']}" if found.get("mode_cap") else ""
        print(
            f"{binary['key']}: {binary['format']} {binary['arch']}, {found['compiler_id']} "
            f"({found['confidence']:.2f}){cap}, {len(binary['units'])} units"
        )
    state = "already current" if reused else "written"
    print(f"ingest.json {state}: {len(content['gaps'])} compiler gaps")


def run_onboard(project: str, until: str, as_json: bool) -> int:
    """0 when the stage is done, 2 when the project or one of its files cannot be used."""
    from core.headers.snapshot import SnapshotError
    from core.onboard.headers import freeze_headers, print_headers
    from core.onboard.symbols import unify
    from matching.multi_ver import CompileError

    headers = None
    try:
        workspace = open_workspace(project)
        content, reused = ingest(workspace)
        symbols = unify(workspace, content["key"]) if until != "ingest" else None
        if until == "headers":
            headers, kept = freeze_headers(workspace, content["key"])
    except (OSError, ValueError, ArchError, SnapshotError, CompileError) as error:
        print(f"onboard: {error}", file=sys.stderr)
        return 2
    if as_json:
        print(json.dumps(headers or symbols or content, indent=2))
        return 0
    _print_ingest(content, reused)
    if symbols:
        counts = ", ".join(f"{name} {n}" for name, n in symbols["claims_by_stream"].items())
        names = sum(len(build["names"]) for build in symbols["builds"].values())
        print(f"symbols.json written: {names} names; claims: {counts}")
        for warning in symbols["warnings"]:
            print(f"  warning: {warning}")
    if headers:
        print_headers(headers, kept)
    return 0
