"""Which functions of a linked program came from one source file, for the compiler verdicts.

Debug information says so. Without it these answer, in this order, each for the functions that are
still open: the `splits.txt` beside a symbol map, the units that the project names, the source
paths that asserts leave in the code, and last plain runs of functions, since the linker keeps the
code of an object file together. A run is named by its addresses.
"""
from __future__ import annotations

import bisect
import re
from collections import defaultdict
from pathlib import Path, PureWindowsPath
from typing import Iterable, Mapping

from arch import ArchError
from compilers.fingerprint import CompilerFingerprint, IsAvailable, fingerprint_functions
from core.cleanroom import assert_clean_room_path
from core.codec import SchemaError
from formats.base import BinaryImage, FormatError
from symbols.readers.debug_model import DebugSymbol
from symbols.function_facts import function_bounds
from symbols.function_starts import find_starts
from symbols.neutral_names import neutral_name
from symbols.readers.rtc_rtti_asserts import source_references

RUN = 32  # functions; enough for a unit's habits to show, too few for two or three to hide them
SPLITS = "splits.txt"
_RANGE = re.compile(r"\s+\S+\s.*?start:0x([0-9A-Fa-f]+)\s+end:0x([0-9A-Fa-f]+)")
_HEADERS = (".h", ".hpp", ".hxx", ".inl")
_MIN_MEMBERS = 3

Functions = Mapping[int, DebugSymbol]
Groups = dict[str, list[int]]


def splits_beside(hint: Path) -> Path | None:
    path = hint.with_name(SPLITS)
    return assert_clean_room_path(path) if path.is_file() and path != hint else None


def read_splits(path: Path) -> list[tuple[int, int, str]]:
    """(start, end, unit) of every range that a dtk `splits.txt` gives to a unit."""
    unit, found = "", []
    for line in path.read_text("utf-8", errors="replace").splitlines():
        if line and not line[0].isspace():
            unit = line.rstrip().removesuffix(":")
        elif unit != "Sections" and (match := _RANGE.match(line)):
            found.append((int(match[1], 16), int(match[2], 16), unit))
    return sorted(found)


def guessed_functions(image: BinaryImage) -> dict[int, DebugSymbol]:
    """Functions by the look of the code, where nothing names them."""
    bounds = function_bounds(image, sorted(find_starts(image)))
    return {va: DebugSymbol("", va, size, "func") for va, size in bounds}


def group_units(
    image: BinaryImage,
    functions: Functions,
    splits: Iterable[tuple[int, int, str]] = (),
    named: Iterable[str] = (),
) -> Groups:
    """Every function of `functions` under the name of its unit. `named` are the units that the
    project speaks of."""
    order = sorted(functions)
    unit_of = {va: symbol.unit for va, symbol in functions.items() if symbol.unit}

    def give(low: int, high: int, unit: str) -> None:
        for va in order[bisect.bisect_left(order, low) : bisect.bisect_left(order, high)]:
            unit_of.setdefault(va, unit)

    for low, high, unit in splits:
        give(low, high, unit)
    known = {_stem(unit) for unit in unit_of.values()}
    for unit in named:
        if _stem(unit) not in known and (span := _class_span(functions, order, _stem(unit))):
            give(*span, unit)
    if len(unit_of) < len(order):
        for low, high, unit in _file_spans(image, order):
            give(low, high, unit)
    groups: Groups = defaultdict(list)
    for va in order:
        if va in unit_of:
            groups[unit_of[va]].append(va)
    for run in _runs(order, unit_of):
        last = functions[run[-1]]
        groups[f"0x{run[0]:08X}-0x{last.va + last.size:08X}"] = run
    return dict(groups)


def fingerprint_units(
    image: BinaryImage,
    functions: Functions,
    groups: Groups,
    program: CompilerFingerprint,
    is_available: IsAvailable,
) -> tuple[dict[str, dict], list[str]]:
    """The verdict on each unit, as JSON, and what could not be read."""
    names = {va: symbol.name for va, symbol in functions.items() if symbol.name}
    found, unread = {}, []
    for unit, members in sorted(groups.items()):
        records = []
        for va in members:
            try:
                name = names.get(va) or f"0x{va:08X}"
                records.append(image.slice_va(va, functions[va].size, name))
            except (FormatError, ArchError, SchemaError):
                continue
        if len(records) < len(members):
            unread.append(f"{len(members) - len(records)} functions of {unit} could not be read")
        if records:
            verdict = fingerprint_functions(records, program, is_available, names=names)
            found[unit] = verdict.to_json()
    return found, unread


def _stem(unit: str) -> str:
    return PureWindowsPath(unit).stem.casefold()


def _class_span(functions: Functions, order: list[int], stem: str) -> tuple[int, int] | None:
    """Where the members of the class that a unit is named after lie, if they lie together."""
    places = []
    for index, va in enumerate(order):
        name = functions[va].name
        if stem in name.casefold():
            scope = (neutral_name(name) or name).casefold()
            if scope.startswith(f"{stem}::"):
                places.append(index)
    if len(places) < _MIN_MEMBERS or 2 * len(places) < places[-1] - places[0] + 1:
        return None
    return order[places[0]], order[places[-1]] + 1


def _file_spans(image: BinaryImage, order: list[int]) -> list[tuple[int, int, str]]:
    """From the first to the last of the functions in a row that name the same source file."""
    files: dict[int, str] = {}
    for reference in source_references(image, order):
        if reference.source_file and not reference.source_file.lower().endswith(_HEADERS):
            files.setdefault(reference.function_va, reference.source_file)
    spans: list[tuple[int, int, str]] = []
    for va, file in sorted(files.items()):
        if spans and spans[-1][2] == file:
            spans[-1] = spans[-1][0], va + 1, file
        else:
            spans.append((va, va + 1, file))
    return spans


def _runs(order: list[int], unit_of: Mapping[int, str]) -> list[list[int]]:
    """The functions that have no unit, in runs that no unit interrupts."""
    runs: list[list[int]] = []
    is_open = False
    for va in order:
        if va in unit_of:
            is_open = False
        elif is_open and len(runs[-1]) < RUN:
            runs[-1].append(va)
        else:
            runs.append([va])
            is_open = True
    return runs
