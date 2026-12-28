"""Compare a list of functions with what a build's own symbols or DWARF 1 say.

The list is made without them. A bound that is wrong and not marked as unsure is the fault that
must not happen; the others show how much is left to look at.
"""
from __future__ import annotations

import bisect
import os
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Iterable, Mapping

from elftools.elf.elffile import ELFFile

from core.cleanroom import assert_clean_room_path
from formats.ps2 import Ps2Part, Ps2Program, symbol_image
from symbols.readers.debug_model import Collector
from symbols.readers.dwarf1 import read_dwarf1
from symbols.ps2.functions import Ps2Function

RIGHT, WRONG_START, WRONG_END, MISSED, LABEL, OTHER = (
    "right", "wrong start", "wrong end", "missed", "without a size", "not in the symbols",
)  # fmt: skip
_RETURN = 0x03E00008


@dataclass(frozen=True)
class Truth:
    """`sizes` by (part, start); 0 for a name without a size. `names` are all names at an address."""

    sizes: Mapping[tuple[str, int], int]
    names: Mapping[tuple[str, int], frozenset[str]] = field(default_factory=dict)
    left_out: int = 0  # functions of which nobody can say in which overlay they are


@dataclass
class Score:
    counts: Counter
    wrong: list[tuple[str, int, str]]  # (part, start, what), of the sure ones

    @property
    def passed(self) -> bool:
        return not self.wrong and bool(self.counts[RIGHT, "sure"])


def truth_of(path: str | os.PathLike[str], program: Ps2Program) -> Truth:
    """From the symbol table if there is one, else from DWARF 1."""
    sizes: dict[tuple[str, int], int] = {}
    names: dict[tuple[str, int], set[str]] = defaultdict(set)
    main = program.main.name
    for symbol in symbol_image(path).symbols:
        if symbol.section and symbol.name and symbol.storage_class != "section":
            key = main, symbol.va
            names[key].add(symbol.name.strip())
            if symbol.is_function:
                sizes[key] = max(sizes.get(key, 0), symbol.size)
            else:
                sizes.setdefault(key, 0)
    if any(sizes.values()):
        return Truth(sizes, {key: frozenset(found) for key, found in names.items()})
    return _from_dwarf(path, program)


def _from_dwarf(path: str | os.PathLike[str], program: Ps2Program) -> Truth:
    with open(assert_clean_room_path(path), "rb") as file:
        elf = ELFFile(file)
        debug, line = (elf.get_section_by_name(name) for name in (".debug", ".line"))
        if debug is None:
            raise ValueError(f"{path} has neither symbols nor DWARF 1")
        found = _Functions()
        read_dwarf1(debug.data(), line.data() if line else b"", True, found)
    sizes, names, left_out = {}, {}, 0
    for functions in found.units:
        part = _part_of(program, functions)
        if part is None:
            left_out += len(functions)
            continue
        for name, va, size in functions:
            sizes[part.name, va], names[part.name, va] = size, frozenset((name,))
    return Truth(sizes, names, left_out)


class _Functions(Collector):
    """The functions of each compile unit, in the order in which DWARF has them."""

    def __init__(self) -> None:
        super().__init__()
        self.units: list[list[tuple[str, int, int]]] = [[]]

    def unit(self, name: str) -> None:
        self.units.append([])

    def symbol(self, symbol) -> None:
        if symbol.kind == "func" and symbol.size:
            self.units[-1].append((symbol.name, symbol.va, symbol.size))

    def type(self, found) -> None:
        pass


def _part_of(program: Ps2Program, functions: list[tuple[str, int, int]]) -> Ps2Part | None:
    """The part in which code ends at each end of a unit's functions, and right before their starts.
    Several overlays have its addresses, so the one where most of this holds has the unit; if it
    holds as often in two, nobody can say. The list of functions has no say in it."""
    ranked = []
    for part in program.parts:
        if all(va in part and va + size <= part.stored_end for _, va, size in functions):
            ends = sum(_ends(part, va + size, 0) for _, va, size in functions)
            if 2 * ends > len(functions):
                ranked.append((ends + sum(_ends(part, va, 12) for _, va, _ in functions), part))
    ranked.sort(key=lambda item: -item[0])
    if not functions or not ranked or len(ranked) > 1 and ranked[0][0] == ranked[1][0]:
        return None
    return ranked[0][1]


def _ends(part: Ps2Part, va: int, fill: int) -> bool:
    """Whether a return or a jump and its delay slot end at `va`, or before zeros of up to `fill` bytes."""
    for zeros in range(0, fill + 4, 4):
        if va - zeros - 8 < part.va or zeros and part.words(va - zeros, va - zeros + 4)[0]:
            return False
        word = part.words(va - zeros - 8, va - zeros - 4)[0]
        if word == _RETURN or word >> 26 == 2:
            return True
    return False


def score(functions: Iterable[Ps2Function], truth: Truth) -> Score:
    counts: Counter = Counter({("left out", ""): truth.left_out})
    wrong, seen = [], set()
    starts: dict[str, list[int]] = defaultdict(list)
    for (part, va), size in sorted(truth.sizes.items()):
        if size:
            starts[part].append(va)
    for function in functions:
        key, state = (function.part, function.start), "sure" if function.sure else "unsure"
        seen.add(key)
        size = truth.sizes.get(key)
        if size:
            what = RIGHT if size == function.size else WRONG_END
        else:
            at = bisect.bisect_right(starts[function.part], function.start) - 1
            before = starts[function.part][at] if at >= 0 else 0
            inside = at >= 0 and function.start < before + truth.sizes[function.part, before]
            what = WRONG_START if inside else OTHER if size is None else LABEL
        counts[what, state] += 1
        if function.sure and what in (WRONG_START, WRONG_END):
            wrong.append((function.part, function.start, what))
    counts[MISSED, ""] = sum(bool(size) and key not in seen for key, size in truth.sizes.items())
    return Score(counts, wrong)
