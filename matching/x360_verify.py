"""Check that compiled Xbox 360 code is, byte for byte, the original function.

The original has no relocations, so the compiled code says which bits the linker filled in. All
other bits must be equal, and every filled-in one must lead to the right place: branches to the
right function, halves of addresses to the right variable, constants to the same value, cases of a
`switch` to the same case. The unwind record must agree too. Nothing is waived: what cannot be
shown to be right is refused.
"""
from __future__ import annotations

import struct
from collections.abc import Mapping, Set
from dataclasses import dataclass, field, replace

from formats.base import FormatError
from formats.coff_ppc import (
    ADDR32, DS_OPCODES, REFHI, REFLO, REFLO_DS, REL14, REL24, TLS_KINDS, halves, split_address,
)  # fmt: skip
from formats.xenon_pe import XenonImage
from matching.x360_binding import (
    ADDRESS, CALLEE, CASE, DS_FORM, INSTRUCTION, UNWIND, Binder, KnownNames, Problem,
)  # fmt: skip
from matching.x360_code_map import CODE, PADDING, TABLE, UNREACHED, map_code
from matching.x360_code import CompiledFunction, Field, Target
from matching.x360_escape import BOUNDS, ESCAPES, Routine, use_of
from matching.x360_flow import signed, upper_halves
from matching.x360_unit import CompiledCode

EXACT, HARNESS, MISMATCH, REFUSED = "MATCH_EXACT", "MATCH_LTCG_HARNESS", "MISMATCH", "LINT_REFUSED"
_MASKS = {REL24: 0x03FFFFFC, REL14: 0xFFFC, REFHI: 0xFFFF, REFLO: 0xFFFF, REFLO_DS: 0xFFFC,
          ADDR32: 0xFFFFFFFF, **{kind: 0xFFFC if kind.endswith("_DS") else 0xFFFF for kind in TLS_KINDS}}  # fmt: skip
_READS = {32: 4, 34: 1, 40: 2, 42: 2, 48: 4, 50: 8, 58: 8}  # bytes that an opcode reads
_ADDI, _LWA, _VECTOR = 14, (58, 2), 16
_BASED = frozenset({_ADDI, *range(32, 56), *DS_OPCODES})  # with a register and a displacement
# The instructions that have a field of each kind. Anywhere else a relocation would hide code.
_OPCODES = {REL24: {18}, REL14: {16}, REFHI: {15}, REFLO: {12, 13, _ADDI, *range(32, 56)},
            REFLO_DS: set(DS_OPCODES)}  # fmt: skip
_SHOWN = 8  # differences to list


@dataclass(frozen=True)
class Verdict:
    verdict: str
    name: str
    va: int
    size: int
    problems: tuple[Problem, ...] = ()
    unproven: Mapping[str, int] = field(default_factory=dict)  # names tied by their place alone
    evidence: Mapping[str, object] = field(default_factory=dict)

    @property
    def accepted(self) -> bool:
        return self.verdict in (EXACT, HARNESS)

    @property
    def kinds(self) -> frozenset[str]:
        return frozenset(problem.kind for problem in self.problems)


def verify_function(
    code: CompiledCode, name: str, image: XenonImage, va: int, size: int, known: KnownNames | None = None
) -> Verdict:
    """Compare one function with the original at `va`, which is `size` bytes long there. Raises
    KeyError if the compiled code does not have it."""
    function = code.function(name)
    known = known or KnownNames(image)
    check = _Check(code, function, image, va, known)
    problems = check.run(size)
    passed = HARNESS if code.is_ltcg else EXACT
    evidence = {}
    if problems and code.is_ltcg:
        # Other files can change what the linker generates for this one. That is no excuse.
        evidence = {"ltcg_cross_module": f"{problems[0].offset:#x}: {problems[0].message}"}
    return Verdict(
        MISMATCH if problems else passed, name, va, size, tuple(problems), check.binder.unproven, evidence
    )


def _bytes_read(word: int) -> int:
    """How much of a constant an instruction reads, at the most: `addi` only makes the address."""
    opcode = word >> 26
    if (opcode, word & 3) == _LWA:
        return 4
    return _VECTOR if opcode == _ADDI else _READS.get(opcode, 0)


class _Check:
    def __init__(
        self, code: CompiledCode, function: CompiledFunction, image: XenonImage, va: int, known: KnownNames
    ) -> None:
        self._code, self._function, self._image = code, function, image
        self._start = va - function.entry
        self.binder = Binder(known, code, function, self._start)

    def run(self, size: int) -> list[Problem]:
        function, binder = self._function, self.binder
        length = len(function.code)
        if size not in (length - function.entry, function.body_size):
            binder.report(
                INSTRUCTION, function.entry,
                f"the function has {size:#x} bytes, and compiled code {length - function.entry:#x}",
            )  # fmt: skip
        try:
            original = self._image.read_va(self._start, length)
            in_code = self._image.section_at(self._start).executable
        except FormatError as error:
            in_code, original = False, b""
            binder.report(INSTRUCTION, function.entry, str(error))
        if not in_code:
            binder.report(INSTRUCTION, function.entry, f"there is no code at {self._start:#x}")
            return binder.problems
        self._words = struct.unpack(f">{length // 4}I", original[: length // 4 * 4])
        self._own = struct.unpack(f">{length // 4}I", function.code[: length // 4 * 4])
        self._compare_unwind()
        if self._compare_words():
            self._compare_fields()
            binder.compare_contents()
        return binder.problems

    def _compare_unwind(self) -> None:
        start, end = self._start, self._start + len(self._function.code)
        theirs = [(row.begin_va - start, *row.shape) for row in self._image.pdata.within(start, end)]
        own = [(row.begin_va, *row.shape) for row in self._function.unwind]
        around = self._image.pdata.covering(start)
        if around and around.begin_va < start:
            self.binder.report(UNWIND, 0, f"{start:#x} is inside the function at {around.begin_va:#x}")
        elif theirs != own:
            self.binder.report(
                UNWIND, self._function.entry,
                "(start, prolog bytes, function bytes, 32-bit, exceptions): "
                f"the original has {theirs}, and compiled code {own}",
            )  # fmt: skip

    def _compare_words(self) -> bool:
        """The bits that no relocation fills in."""
        fields = {place.offset: place for place in self._function.fields}
        wrong = 0
        for index, (theirs, own) in enumerate(zip(self._words, self._own)):
            offset = 4 * index
            place = fields.get(offset)
            differing = theirs ^ own
            if place:
                if place.kind not in _MASKS:
                    self.binder.report(INSTRUCTION, offset, f"{place.kind} is not understood")
                    wrong += 1
                    continue
                if place.kind in _OPCODES and own >> 26 not in _OPCODES[place.kind]:
                    self.binder.report(INSTRUCTION, offset, f"{own:08x} has no field for {place.kind}")
                    wrong += 1
                    continue
                differing &= ~_MASKS[place.kind]
            if not differing:
                continue
            wrong += 1
            if wrong <= _SHOWN:
                is_form = theirs >> 26 in DS_OPCODES and not differing & ~3
                kind = DS_FORM if is_form else INSTRUCTION
                self.binder.report(kind, offset, f"the original has {theirs:08x}, compiled code {own:08x}")
        return not wrong

    def _compare_fields(self) -> None:
        highs, lows, cases = {}, {}, 0
        if any(place.kind in (ADDR32, REFHI, REFLO, REFLO_DS) for place in self._function.fields):
            self._map_code()
        for place in self._function.fields:
            offset, target, word = place.offset, place.target, self._words[place.offset // 4]
            if place.kind in (REL24, REL14):
                self._branch(place, word)
            elif place.kind == ADDR32:
                if not self._may_be_address(place):
                    self.binder.report(
                        INSTRUCTION, offset, f"the original has the instruction {word:08x}, not an address"
                    )
                    continue
                is_case = target.kind == "self"
                cases = cases + 1 if is_case else 0
                before = len(self.binder.problems)
                self.binder.lead(CASE if is_case else ADDRESS, target, word, offset)
                if is_case and len(self.binder.problems) > before:
                    last = self.binder.problems.pop()
                    self.binder.problems.append(Problem(CASE, last.offset, f"case {cases - 1} {last.message}"))
            elif place.kind == REFHI:
                highs[offset // 4] = place
            elif place.kind in TLS_KINDS:
                self.binder.report(ADDRESS, offset, f"{target.label}: thread variables cannot be checked")
            else:
                lows[offset // 4] = place
        self._halves(highs, lows)

    def _branch(self, place: Field, word: int) -> None:
        is_long = place.kind == REL24
        distance = signed(word & 0x03FFFFFC, 26) if is_long else signed(word & 0xFFFC, 16)
        self.binder.lead(CALLEE, place.target, self._start + place.offset + distance, place.offset)

    def _may_be_address(self, place: Field) -> bool:
        """Whether a whole word can be an address: an exception handler's before a function, or a
        case of a `switch`. A table whose jump is not understood still has nothing but cases."""
        if place.offset in self._handlers:
            return True
        return place.target.kind == "self" and (place.offset in self._slots or place.offset in self._unreached)

    def _map_code(self) -> None:
        """Find which words are code, where control comes in and where each `bctr` leads, and also
        which words are handlers, entries of tables, and reached by nothing."""
        function, is_code, entries, jumps = self._function, [False] * len(self._words), [], {}
        self._is_code, self._entries, self._jumps = is_code, entries, jumps
        self._slots: set[int] = set()
        self._unreached: set[int] = set()
        self._handlers = {
            row.begin_va - before for row in function.unwind if row.exception_flag for before in (8, 4)
        }
        relocated = {place.offset for place in function.fields if place.kind == ADDR32}
        pieces = {function.entry: function.body_size}
        pieces.update((row.begin_va, row.function_bytes) for row in function.unwind)
        for begin, size in sorted(pieces.items()):
            found = map_code(self._image.read_va, self._start + begin, size)
            first = begin // 4
            entries.append(first)
            before = CODE
            self._unreached.update(begin + at for mark in (UNREACHED, PADDING) for at in found.offsets(mark))
            for index, mark in enumerate(found.marks, first):
                is_code[index] = mark not in (TABLE, PADDING) and 4 * index not in relocated
                if mark == UNREACHED != before and is_code[index]:
                    entries.append(index)  # code that nothing leads to, which /Od leaves in
                before = mark
            for table in found.tables:
                targets = [(target - self._start) // 4 for target in table.targets]
                jumps[(table.jump_va - self._start) // 4] = targets
                at = table.table_va - self._start
                inside = 0 <= at < len(function.code) and table.entry_size == 4 and table.is_bounded
                if inside or table.entry_size == 4:
                    self._slots.update(range(at, at + table.size, 4))
                missing = set(range(at, at + table.size, 4)) - relocated if inside else ()
                if missing:
                    self.binder.report(CASE, min(missing), "the original has an address here")

    def _halves(self, highs: dict[int, Field], lows: dict[int, Field]) -> None:
        """Addresses that two instructions make together."""
        if not highs and not lows:
            return
        bases = {index: self._words[index] >> 16 & 31 for index in lows}
        pairs = upper_halves(self._words, self._is_code, highs, bases, self._entries, self._jumps)
        used, later, bases = set(), [], {}
        for index, low in lows.items():
            found = pairs[index]
            if not found or any(high not in highs for high in found):
                later.append(low)
                continue
            theirs = {self._joined(self._words, high, index) for high in found}
            targets = {self._target(low, high, index) for high in found}
            if len(theirs) != 1 or len(targets) != 1:
                later.append(low)
                continue
            used |= found
            others = {highs[high].target for high in found} - targets
            if others and not self._code.is_ltcg:
                self.binder.report(
                    ADDRESS, low.offset,
                    f"the lower half is of {low.target.label}, the upper one of {others.pop().label}",
                )  # fmt: skip
                continue
            reads = _bytes_read(self._words[index])
            target, address = targets.pop(), theirs.pop()
            self.binder.lead(ADDRESS, target, address, low.offset, reads)
            if target.kind == "data" and self._words[index] >> 26 == _ADDI:
                bases[index] = target, address
        if bases:
            self._follow(bases, highs.keys() | lows.keys())
        for place in [*later, *(highs[index] for index in highs.keys() - used)]:
            self._half(place)

    def _follow(self, bases: dict[int, tuple[Target, int]], linked: Set[int]) -> None:
        """Check the variables that code reaches by their distance from another one, which it does
        without a relocation. `bases` are the instructions that make an address: what of, and where."""
        words, is_code = self._words, self._is_code
        uses = {
            index: word >> 16 & 31 for index, word in enumerate(words)
            if is_code[index] and index not in linked and word >> 26 in _BASED and word >> 16 & 31
        }  # fmt: skip
        made = {index: base for index, base in uses.items() if words[index] >> 26 == _ADDI}
        while made:
            pairs = upper_halves(words, is_code, bases, made, self._entries, self._jumps)
            found = {}
            for index, origins in pairs.items():
                places = {bases[origin] for origin in origins}
                if len(places) == 1:
                    (target, address), distance = places.pop(), signed(words[index] & 0xFFFF, 16)
                    found[index] = replace(target, offset=target.offset + distance), address + distance
                    del made[index]
            if not found:
                break
            bases = bases | found
        self._check_limits(bases, uses.keys() & bases.keys())
        used = {index: base for index, base in uses.items() if words[index] >> 26 != _ADDI}
        # A pointer that a loop moves is where it was made at least once, so that place counts too.
        pairs = upper_halves(words, is_code, bases, used, self._entries, self._jumps, is_partial=True)
        for index, origins in pairs.items():
            word = words[index]
            distance = signed(word & (0xFFFC if word >> 26 in DS_OPCODES else 0xFFFF), 16)
            for target, address in {bases[origin] for origin in origins}:
                if other := self._code.beside(target, distance, self._function):
                    self.binder.lead(ADDRESS, other, address + distance, 4 * index, _bytes_read(word))

    def _check_limits(self, bases: Mapping[int, tuple[Target, int]], made: Set[int]) -> None:
        """Check the addresses that were made from that of a variable and are not in it."""
        routine = self._routine()
        for index in sorted(made):
            target, address = bases[index]
            other = self._code.beside(target, 0, self._function)
            own = {base for base, (origin, _) in bases.items() if origin.name == target.name}
            if other and not self._is_limit(routine, index, own - {index}, target, other):
                self.binder.lead(ADDRESS, other, address, 4 * index, _VECTOR)

    def _is_limit(
        self, routine: Routine, index: int, own: Set[int], target: Target, other: Target
    ) -> bool:
        """Whether an address is only where a loop over `target` starts or stops, or the like, and
        not the address of `other`, which is there."""

        def is_inside(more: int) -> bool:
            return target.offset + more >= 0 and self._code.beside(target, more, self._function) is None

        is_before = target.offset < 0
        use = use_of(routine, index, own, is_inside, is_before and other.offset != 0)
        if use in (ESCAPES, BOUNDS):
            return use == BOUNDS
        # It is compared with something that comes from elsewhere. Then its place has to tell.
        return is_before or other.offset == 0 and is_inside(-1)

    def _routine(self) -> Routine:
        function, callees = self._function, {}
        entry = function.entry // 4
        for index, word in enumerate(self._words):
            if word >> 26 == 18 and word & 1 and index + signed(word & 0x03FFFFFC, 26) // 4 == entry:
                callees[index] = function.name
        for place in function.fields:
            if place.kind in (REL24, REL14) and place.target.kind != "self":
                callees[place.offset // 4] = "" if place.target.offset else place.target.name
        return Routine(self._words, self._is_code, self._entries, self._jumps, callees, function.name, entry)

    def _joined(self, words: tuple[int, ...], high: int, low: int) -> int:
        mask = 0xFFFC if words[low] >> 26 in DS_OPCODES else 0xFFFF
        return split_address(words[high] & 0xFFFF, words[low] & mask)

    def _target(self, low: Field, high_index: int, low_index: int):
        if low.target.name or low.target.kind == "self":
            return low.target
        return self._code.target(self._joined(self._own, high_index, low_index), self._function)

    def _half(self, place: Field) -> None:
        """A half without its counterpart, which only an address that is already settled proves."""
        address = self.binder.address(place.target) if place.target.name else None
        if address is None:
            message = f"nothing shows which address this half of {place.target.label or 'it'} is from"
            self.binder.report(ADDRESS, place.offset, message)
            return
        if place.kind == REFLO_DS and address & 3:
            self.binder.report(ADDRESS, place.offset, f"{place.target.label} ({address:#x}) is not on a 4-byte boundary")
            return
        high, low = halves(address)
        mask = _MASKS[place.kind]
        wanted = high if place.kind == REFHI else low & mask
        if self._words[place.offset // 4] & mask != wanted:
            self.binder.report(ADDRESS, place.offset, f"this is not half of {place.target.label} ({address:#x})")
            return
        # What is at the address has to be right as well.
        reads = 0 if place.kind == REFHI else _bytes_read(self._words[place.offset // 4])
        self.binder.lead(ADDRESS, place.target, address, place.offset, reads)
