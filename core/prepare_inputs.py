"""What `dp.py prepare` works on: each named function of each build, cut out of its program.

Names come from `symbols.json`, sizes from debug information, the program's symbol table or else
the look of the code. A name that a build gives to two functions is left out of that build: which
one is meant cannot be told.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from arch import ArchError
from core.codec import SchemaError
from core.filelock import read_json
from core.onboard import Binary, Workspace, placed
from core.onboard_symbols import SYMBOLS_SCHEMA, unify
from core.onboard_units import read_splits
from core.schema import SliceRecord
from formats.base import BinaryImage, FormatError
from symbols.function_ranges import LostFunctionsError, function_ranges
from symbols.neutral_names import neutral_name

NO_UNIT = "_unassigned"


@dataclass(frozen=True)
class Function:
    name: str  # as the symbols give it, mangled where they do
    va: int
    unit: str
    source_file: str | None
    binary: Binary
    record: SliceRecord


class ProgramNames(dict[int, str]):
    """Symbol addresses with the backing image for reading referenced constants."""

    def __init__(self, image: BinaryImage, names: dict[int, str]):
        super().__init__(names)
        self.image = image


@dataclass
class Program:
    """One linked program of a build, with what could be named in it."""

    binary: Binary
    functions: dict[str, Function] = field(default_factory=dict)  # by name
    names: dict[int, str] = field(default_factory=dict)  # every name, functions and data
    callers: dict[int, list[str]] = field(default_factory=dict)  # by the callee's address


def current_symbols(workspace: Workspace, ingest_key: str) -> dict[str, Any]:
    """`symbols.json`, made again unless the one on disk is from the same inputs. SDK libraries and
    priors are not in the ingest key, so a project that names some is always unified again."""
    project = workspace.project
    if not (project.sdk_libraries or project.symbol_priors):
        try:
            known = read_json(workspace.output / "symbols.json")
        except ValueError:
            known = None
        if isinstance(known, dict) and known.get("schema") == SYMBOLS_SCHEMA:
            if known.get("ingest_key") == ingest_key:
                return known
    return unify(workspace, ingest_key)


def load_programs(
    workspace: Workspace, symbols: dict[str, Any], warnings: list[str]
) -> list[Program]:
    """A program for each build's binary that is one, in the project's order. LostFunctionsError if
    a target's known functions would all be left out."""
    found = []
    for binary in workspace.binaries:
        entry = symbols["builds"].get(binary.key, {})
        if binary.image is None:
            if binary.build.role == "target":
                warnings.append(f"{binary.key}: not a linked program, so it has no packets")
            continue
        try:
            found.append(_program(workspace, binary, entry, warnings))
        except (FormatError, ArchError) as error:
            if isinstance(error, LostFunctionsError) and binary.build.role == "target":
                raise LostFunctionsError(f"{binary.key}: {error}") from error
            warnings.append(f"{binary.key}: its functions could not be read: {error}")
    return found


def _debug_functions(workspace: Workspace, binary: Binary):
    """Sizes and units of the functions that debug information bounds, the addresses that it says
    hold data, and those of the functions that it gives no size."""
    sizes, units, data, unsized = {}, {}, set(), set()
    for _, extraction in workspace.debug_info(binary):
        for va, symbol in placed(extraction, binary)[0]:
            if symbol.kind != "func":
                data.add(va)
                continue
            if symbol.size > 0:
                sizes[va] = max(sizes.get(va, 0), symbol.size)
            else:
                unsized.add(va)
            if symbol.unit:
                units.setdefault(va, symbol.unit)
    return sizes, units, data - sizes.keys(), unsized - sizes.keys()


def _program(
    workspace: Workspace, binary: Binary, entry: dict, warnings: list[str]
) -> Program:
    image = binary.image
    program = Program(binary)
    program.names = ProgramNames(image, {int(row["symbol_id"], 16): row["name"] for row in entry.get("names", ())})
    sizes, units, data, unsized = _debug_functions(workspace, binary)
    ranges = dict(function_ranges(image, sizes, unsized))
    if unsized and not sizes and unsized.isdisjoint(ranges):
        warnings.append(
            f"{binary.key}: none of its {len(unsized)} known functions has a size, and no function "
            "was found where they begin; left out"
        )
    splits = workspace.splits.get(binary.key)
    splits = read_splits(splits) if splits else []
    details = entry.get("functions", {})
    wanted = {va: name for va, name in program.names.items() if va in ranges and va not in data}
    seen = Counter(wanted.values())
    if doubled := sum(count > 1 for count in seen.values()):
        warnings.append(f"{binary.key}: {doubled} names are of more than one function; left out")
    callers: dict[int, dict[str, None]] = defaultdict(dict)
    unread = 0
    for va, name in sorted(wanted.items()):
        if seen[name] > 1:
            continue
        try:
            record = image.slice_va(va, ranges[va], name)
        except (FormatError, ArchError, SchemaError):
            unread += 1
            continue
        unit = units.get(va) or next((u for low, high, u in splits if low <= va < high), None)
        source = details.get(f"0x{va:08X}", {}).get("source_file")
        program.functions[name] = Function(
            name, va, unit or scope_of(name) or NO_UNIT, source, binary, record
        )
        for reloc in record.relocs:
            if reloc.target_kind == "address" and (target := int(reloc.target_name, 16)) != va:
                callers[target][name] = None
    if unread:
        warnings.append(f"{binary.key}: {unread} functions could not be cut out")
    program.callers = {va: list(found) for va, found in callers.items()}
    return program


def scope_of(name: str) -> str:
    """The class or namespace of a member, or empty."""
    return (neutral_name(name) or name).rpartition("::")[0]
