"""Check that a compiled PlayStation 2 function is, byte for byte, the one in the program.

The object says which fields the linker fills in. Every other bit must be equal. Every filled-in
field is read back from the program and must lead where the source says: to the function itself, to
a known name, to constants with the same content, or, for a name that nobody knows yet, always to
the same place. Such names are listed. Nothing is passed over in silence.
"""
from __future__ import annotations

import struct
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from arch.mips_r5900 import GP, MEMORY, constants, jump_target
from formats.base import FormatError, SymbolDef
from formats.object_unit import ObjectUnit
from formats.ps2 import Ps2Part, Ps2Program

EXACT, MISMATCH, REFUSED = "MATCH_EXACT", "MISMATCH", "LINT_REFUSED"
SIZE, INSTRUCTION, FIELD, TARGET, CONTENT = "size", "instruction", "field", "target", "content"
JUMP, HIGH, LOW = "R_MIPS_26", "R_MIPS_HI16", "R_MIPS_LO16"
SMALL = ("R_MIPS_GPREL16", "R_MIPS_LITERAL")
WORD = "R_MIPS_32"
_MASKS = {JUMP: 0x03FFFFFF, HIGH: 0xFFFF, LOW: 0xFFFF, **dict.fromkeys(SMALL, 0xFFFF)}
# The instructions that have a field of each kind. Anywhere else a relocation would hide code.
_OPCODES = {JUMP: {2, 3}, HIGH: {15}, LOW: {8, 9, 13, 24, 25, *MEMORY}}
_OPCODES.update(dict.fromkeys(SMALL, {8, 9, 24, 25, *MEMORY}))
_ANONYMOUS = "@"  # Metrowerks' names for constants begin with it


@dataclass(frozen=True)
class Problem:
    kind: str
    offset: int
    message: str


@dataclass(frozen=True)
class Verdict:
    verdict: str
    name: str
    part: str
    va: int
    size: int
    problems: tuple[Problem, ...] = ()
    unproven: Mapping[str, int] = field(default_factory=dict)  # names tied by their use alone

    @property
    def accepted(self) -> bool:
        return self.verdict == EXACT

    @property
    def kinds(self) -> frozenset[str]:
        return frozenset(problem.kind for problem in self.problems)


class _Check:
    def __init__(
        self, unit: ObjectUnit, name: str, program: Ps2Program, part: Ps2Part, va: int, size: int,
        known: Mapping[str, frozenset[int]],
    ) -> None:  # fmt: skip
        self.unit, self.program, self.part, self.va, self.size, self.known = unit, program, part, va, size, known
        self.symbol = unit.symbol(name)
        if self.symbol.section_index is None or not self.symbol.is_function:
            raise FormatError(f"the object does not define the function {name}")
        self.sections = {section.index: section for section in unit.sections}
        self.at_address: dict[int, set[str]] = {}
        for other, places in known.items():
            for place in places:
                self.at_address.setdefault(place, set()).add(other)
        self.bound: dict[str, int] = {}
        self.compared: set[str] = {name}
        self.problems: list[Problem] = []

    def _say(self, kind: str, offset: int, message: str) -> None:
        self.problems.append(Problem(kind, offset, message))

    def run(self) -> None:
        start, size = self.symbol.offset, self.symbol.size
        if size != self.size:
            self._say(SIZE, 0, f"{size} bytes, and the program has {self.size}")
        code = self.sections[self.symbol.section_index].data[start : start + size]
        count = min(size, self.size) // 4
        ours = list(struct.unpack(f"<{count}I", code[: 4 * count]))
        theirs = self.part.words(self.va, self.va + 4 * count)
        fields = {
            site.offset - start: site
            for site in self.unit.relocs_by_section.get(self.symbol.section_index, ())
            if start <= site.offset < start + size
        }
        for at, (one, other) in enumerate(zip(ours, theirs)):
            site = fields.get(4 * at)
            if site and one >> 26 not in _OPCODES.get(site.kind, ()):
                self._say(FIELD, 4 * at, f"{site.kind} has no place in {one:08x}")
            elif (one ^ other) & ~(_MASKS[site.kind] if site else 0):
                self._say(INSTRUCTION, 4 * at, f"{one:08x}, and the program has {other:08x}")
        for offset in fields:
            if offset % 4 or offset + 4 > 4 * count:
                self._say(FIELD, offset, "a field outside the code that both have")
        if not self.problems:
            self._fields(ours, theirs, fields)
        self._overlaps()

    def _fields(self, ours: list[int], theirs: list[int], fields: Mapping[int, object]) -> None:
        mine, original = ({c.low: c for c in constants(words)} for words in (ours, theirs))
        used = set()
        for offset, site in sorted(fields.items()):
            one, other = ours[offset // 4], theirs[offset // 4]
            if site.kind == JUMP:
                place = jump_target(other, self.va + offset) - ((one & 0x03FFFFFF) << 2)
            elif site.kind in SMALL:
                if self.program.gp is None or not one >> 21 & 31 == other >> 21 & 31 == GP:
                    self._say(FIELD, offset, "an offset from $gp whose value is not known")
                    continue
                place = self.program.gp + _signed(other) - _signed(one)
            elif site.kind == LOW:
                pair, other_pair = mine.get(offset), original.get(offset)
                high = fields.get(pair.high) if pair else None
                if not high or not other_pair or other_pair.high != pair.high:
                    self._say(FIELD, offset, "a lower half without its upper half")
                    continue
                if high.kind != HIGH or high.target_name != site.target_name:
                    self._say(FIELD, offset, f"halves of {high.target_name} and {site.target_name}")
                    continue
                used.add(pair.high)
                place = other_pair.value - pair.value
            else:
                continue
            self._bind(offset, site.target_name, place & 0xFFFFFFFF)
        for offset, site in fields.items():
            if site.kind == HIGH and offset not in used:
                self._say(FIELD, offset, "an upper half without a lower half")

    def _bind(self, offset: int, name: str, place: int) -> None:
        """The program has what the source calls `name` at `place`."""
        first = self.bound.setdefault(name, place)
        if first != place:
            self._say(TARGET, offset, f"{name} is at {place:#x} here and at {first:#x} before")
            return
        symbol = self.unit.symbol(name)
        if name == self.symbol.name:
            if place != self.va:
                self._say(TARGET, offset, f"the function is at {self.va:#x}, and this leads to {place:#x}")
            return
        if symbol.storage_class == "section":
            if symbol.section_index == self.symbol.section_index and place + self.symbol.offset == self.va:
                return
            if self.sections[symbol.section_index].executable:
                self._say(TARGET, offset, f"code of another function of the source, at {place:#x}")
                return
        elif not name.startswith(_ANONYMOUS):
            places, there = self.known.get(name), self.at_address.get(place)
            if places is not None and place not in places:
                self._say(TARGET, offset, f"{name} is at {_list(places)}, and this leads to {place:#x}")
                return
            if places is None and there:
                self._say(TARGET, offset, f"{name} is unknown, and {place:#x} is {', '.join(sorted(there))}")
                return
        if not self._holds(place):
            if symbol.section_index is not None or not self._in_overlay(offset, place):
                self._say(TARGET, offset, f"{name} would be at {place:#x}, outside the program")
            return
        self._content(offset, name, symbol, place)

    def _holds(self, place: int) -> bool:
        return place in self.part or place in self.program.main

    def _in_overlay(self, offset: int, place: int) -> bool:
        """The main program uses overlays too, and nothing there says which one is loaded. So such a
        name stays unproven, and a call has to lead to code."""
        if self.part is not self.program.main:
            return False
        calls = self.part.words(self.va + offset, self.va + offset + 4)[0] >> 26 in _OPCODES[JUMP]
        return any(
            place in part and (not calls or part.text is None or part.text[0] <= place < part.text[1])
            for part in self.program.overlays
        )

    def _content(self, offset: int, name: str, symbol: SymbolDef, place: int) -> None:
        """Data that the source defines must be the same in the program."""
        section = self.sections.get(symbol.section_index)
        if name in self.compared or section is None or section.executable:
            return
        self.compared.add(name)
        start = 0 if symbol.storage_class == "section" else symbol.offset
        size = section.size if symbol.storage_class == "section" else symbol.size
        part = self.part if place in self.part else self.program.main
        if place + size > part.end:
            self._say(CONTENT, offset, f"{name} does not fit into the program at {place:#x}")
            return
        ours = bytearray(section.data[start : start + size].ljust(size, b"\0"))
        theirs = bytearray(part.read(place, size))
        for site in self.unit.relocs_by_section.get(section.index, ()):
            at = site.offset - start
            if not 0 <= at < size:
                continue
            if site.kind != WORD or at + 4 > size:
                self._say(CONTENT, offset, f"{site.kind} in {name} cannot be checked")
                continue
            (one,), (other,) = struct.unpack_from("<I", ours, at), struct.unpack_from("<I", theirs, at)
            self._bind(offset, site.target_name, (other - one) & 0xFFFFFFFF)
            ours[at : at + 4] = theirs[at : at + 4] = bytes(4)
        if ours != theirs:
            at = next(i for i, (a, b) in enumerate(zip(ours, theirs)) if a != b)
            self._say(CONTENT, offset, f"{name} differs from the program at {place + at:#x}")

    def _overlaps(self) -> None:
        """Two things of the source cannot be in one place."""
        spans = sorted(
            (place, max(self.unit.symbol(name).size, 1), name) for name, place in self.bound.items()
            if self.unit.symbol(name).storage_class != "section"
        )  # fmt: skip
        for (place, size, name), (after, _, other) in zip(spans, spans[1:]):
            both = self.known.get(name, frozenset()) & self.known.get(other, frozenset())
            if place + size > after and after not in both and not name.startswith(_ANONYMOUS):
                self._say(TARGET, 0, f"{name} at {place:#x} and {other} at {after:#x} overlap")


def _signed(word: int) -> int:
    return (word & 0xFFFF ^ 0x8000) - 0x8000


def _list(places: Iterable[int]) -> str:
    return " or ".join(f"{place:#x}" for place in sorted(places)[:4])


def verify_function(
    unit: ObjectUnit, name: str, program: Ps2Program, va: int, size: int,
    known: Mapping[str, frozenset[int]] | None = None, part: str = "",
) -> Verdict:  # fmt: skip
    """Compare a function of an object with the program's at `va`. `known` has the addresses that a
    name may have; `part` says which overlay is meant."""
    known = known or {}
    place = program.at(va, part)
    check = _Check(unit, name, program, place, va, size, known)
    if name in known and va not in known[name]:
        check._say(TARGET, 0, f"{name} is at {_list(known[name])}, not at {va:#x}")
    check.run()
    unproven = {
        other: at for other, at in check.bound.items()
        if other not in known and other not in check.compared and unit.symbol(other).storage_class != "section"
    }  # fmt: skip
    return Verdict(MISMATCH if check.problems else EXACT, name, place.name, va, size, tuple(check.problems), unproven)


def known_names(program_symbols: Iterable[SymbolDef]) -> dict[str, frozenset[int]]:
    """Every address of each name in a build with symbols; two files may each have a static one."""
    found: dict[str, set[int]] = {}
    for symbol in program_symbols:
        if symbol.name and symbol.section and symbol.storage_class != "section":
            found.setdefault(symbol.name.strip(), set()).add(symbol.va)
    return {name: frozenset(places) for name, places in found.items()}

