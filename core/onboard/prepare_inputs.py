"""What `dp.py prepare` works on: each named function of each build, cut out of its program.

Names come from `symbols.json`, sizes from debug information, the program's symbol table or else
the look of the code. A name that a build gives to two functions is left out of that build: which
one is meant cannot be told.
"""
from __future__ import annotations

from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Any, Sequence

from arch import ArchError
from core.broker_zword import vet_binary
from core.codec import SchemaError
from core.filelock import read_json
from core.onboard.onboard import Binary, Workspace, placed
from core.onboard.symbols import SYMBOLS_SCHEMA, sdk_key, unify
from core.onboard.units import read_splits
from core.wave.orch_support import read_ledger
from core.schema import SliceRecord
from core.stamp import slug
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
    """`symbols.json`, made again unless the one on disk is from the same inputs. Donor priors
    can change independently, so they still require fresh unification."""
    project = workspace.project
    if not project.symbol_priors:
        try:
            known = read_json(workspace.output / "symbols.json")
        except ValueError:
            known = None
        if isinstance(known, dict) and known.get("schema") == SYMBOLS_SCHEMA:
            if known.get("ingest_key") == ingest_key and known.get("sdk_key", "") == sdk_key(workspace):
                return known
    return unify(workspace, ingest_key)


def matches_unit(name: str, unit: str, wanted: str) -> bool:
    scope = scope_of(name)
    path = PureWindowsPath(unit)
    labels = (unit, path.name, path.stem, scope, scope.rpartition("::")[2])
    return any(label and wanted.casefold() == label.casefold() for label in labels)


def _units(workspace: Workspace, binary: Binary, entry: dict) -> dict[int, str]:
    """Map split ranges once, including functions with no debug unit."""
    by_va = {int(va, 16): row["unit"] for va, row in entry.get("functions", {}).items() if "unit" in row}
    if path := workspace.splits.get(binary.key):
        order = sorted(int(row["symbol_id"], 16) for row in entry.get("names", ()))
        for low, high, unit in read_splits(path):
            for va in order[bisect_left(order, low):bisect_left(order, high)]:
                by_va.setdefault(va, unit)
    return by_va


def _selection(workspace: Workspace, symbols: dict, unit: str) -> set[str]:
    # Keep every build of a selected name even if a different unit owns the other copy.
    # The idiom index also needs all proven examples to refresh its cross-unit entries.
    selected = {name for name, row in read_ledger(workspace.root).functions.items() if row.is_match}
    for binary in workspace.binaries:
        if binary.build.role != "target":
            continue
        entry = symbols["builds"].get(binary.key, {})
        units = _units(workspace, binary, entry)
        for row in entry.get("names", ()):
            name = row["name"]
            owner = units.get(int(row["symbol_id"], 16)) or scope_of(name) or NO_UNIT
            if matches_unit(name, owner, unit):
                selected.add(name)
    return selected


def load_programs(
    workspace: Workspace, symbols: dict[str, Any], warnings: list[str], *,
    targets: set[str] | None = None, unit: str | None = None,
) -> list[Program]:
    """A program for each build's binary that is one, in the project's order. LostFunctionsError if
    a target's known functions would all be left out."""
    found = []
    selected = _selection(workspace, symbols, unit) if unit else targets
    neutral = {neutral_name(name) or name for name in selected or ()} if unit else set()
    for binary in workspace.binaries:
        if targets is not None and binary.build.role != "target":
            continue
        entry = symbols["builds"].get(binary.key, {})
        if binary.image is None:
            if binary.build.role == "target":
                warnings.append(f"{binary.key}: not a linked program, so it has no packets")
            continue
        try:
            names = selected
            if unit and binary.build.role == "reference":
                names = {r["name"] for r in entry.get("names", ())
                         if (neutral_name(r["name"]) or r["name"]) in neutral}
            found.append(_program(workspace, binary, entry, warnings, names))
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
    workspace: Workspace, binary: Binary, entry: dict, warnings: list[str], targets: set[str] | None
) -> Program:
    image = binary.image
    program = Program(binary)
    program.names = ProgramNames(image, {int(row["symbol_id"], 16): row["name"] for row in entry.get("names", ())})
    if binary.indexed is not None:
        sizes, units, data, unsized = {}, {}, set(), set()
        ranges = {va: row["size"] for va, row in binary.indexed.items()}
    else:
        sizes, units, data, unsized = _debug_functions(workspace, binary)
        ranges = dict(function_ranges(image, sizes, unsized))
    if unsized and not sizes and unsized.isdisjoint(ranges):
        warnings.append(
            f"{binary.key}: none of its {len(unsized)} known functions has a size, and no function "
            "was found where they begin; left out"
        )
    units = _units(workspace, binary, entry) | units
    details = entry.get("functions", {})
    wanted = {va: name for va, name in program.names.items() if va in ranges and va not in data}
    seen = Counter(wanted.values())
    if doubled := sum(count > 1 for count in seen.values()):
        warnings.append(f"{binary.key}: {doubled} names are of more than one function; left out")
    callers: dict[int, dict[str, None]] = defaultdict(dict)
    unread = 0
    for va, name in sorted(wanted.items()):
        if seen[name] > 1 or (targets is not None and name not in targets):
            continue
        try:
            record = image.slice_va(va, ranges[va], name)
        except (FormatError, ArchError, SchemaError):
            unread += 1
            continue
        unit = units.get(va)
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


def unit_manifest(folder: Path, unit: str) -> Path:
    """Simple units keep their spelling. Paths, qualified names and devices use safe slugs."""
    plain = unit.isidentifier() and not PureWindowsPath(unit).is_reserved() and len(unit) <= 80
    return folder / "units" / f"{unit if plain else slug(unit.casefold())}.json"


@dataclass
class Reference:
    """Look up an exact or unambiguous neutral name in each reference, in project order."""

    builds: list[tuple[Program, dict[str, Function], bool]]

    @classmethod
    def of(cls, programs: Sequence[Program]) -> Reference | None:
        builds = []
        for program in programs:
            if program.binary.build.role != "reference" or not program.functions:
                continue
            seen: dict[str, list[Function]] = defaultdict(list)
            for name, function in program.functions.items():
                seen[neutral_name(name) or name].append(function)
            unique = {key: found[0] for key, found in seen.items() if len(found) == 1}
            try:
                vet_binary(program.binary.path)
                usable = True
            except FormatError:
                usable = False
            builds.append((program, unique, usable))
        return cls(builds) if builds else None

    def find(self, name: str) -> Function | None:
        key, fallback = neutral_name(name) or name, None
        for program, unique, usable in self.builds:
            if found := program.functions.get(name) or unique.get(key):
                if usable:
                    return found
                fallback = fallback or found
        return fallback

    def owner(self, ref: Function) -> tuple[Program, bool]:
        return next((p, ok) for p, _, ok in self.builds if p.binary is ref.binary)
