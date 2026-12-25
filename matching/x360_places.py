"""Which variable each instruction reaches that makes or uses an address from that of a variable.

An address is that of a variable only while it is in it. What is before or behind it belongs to
something else, which has to be proven like any other variable, and if the unit has nothing there
the code is refused. Only a limit, which is compared and never used, may lie outside.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence, Set
from dataclasses import replace

from formats.coff_ppc import DS_OPCODES, REL14, REL24
from matching.x360_binding import ADDRESS, Binder
from matching.x360_code import CompiledFunction, Target
from matching.x360_escape import BOUNDS, ESCAPES, Routine, use_of
from matching.x360_flow import signed, upper_halves
from matching.x360_unit import CompiledCode

ADDI, _ADDIS, _ROTATE, _ORI, _ORIS = 14, 15, 21, 24, 25
_MAKES = frozenset({ADDI, _ADDIS})
_ADD, _SUBTRACT, _CARRY = 266, 40, 136  # of two registers; the last one of one and itself gives 0 or -1
_MOST_NUMBERS = 64  # that one register is followed with
_LWA, _VECTOR = (58, 2), 16
_READS = {32: 4, 34: 1, 40: 2, 42: 2, 48: 4, 50: 8, 58: 8}  # bytes that an opcode reads
_WIDTHS = {**dict.fromkeys((32, 33, 36, 37, 48, 49, 52, 53), 4), **dict.fromkeys((34, 35, 38, 39), 1),
           **dict.fromkeys(range(40, 46), 2), **dict.fromkeys((50, 51, 54, 55, 58, 62), 8)}  # fmt: skip
_BASED = frozenset({*_MAKES, *range(32, 56), *DS_OPCODES})  # with a register and a displacement
# Those that add two registers. The last two kinds use the bytes around the address: all 16 of its
# line, or those of the line before it, of which there can be none.
_LINE, _BEFORE = "line", "before"
_INDEXED: dict[int, int | str] = {
    **dict.fromkeys((20, 23, 55, 71, 150, 151, 183, 199, 341, 373, 534, 535, 567, 662, 663, 695, 983), 4),
    **dict.fromkeys((7, 87, 119, 135, 215, 247, 519, 647, 775, 903), 1),
    **dict.fromkeys((39, 167, 279, 311, 343, 375, 407, 439, 790, 918), 2),
    **dict.fromkeys((21, 53, 84, 149, 181, 214, 532, 599, 631, 660, 727, 759), 8),
    **dict.fromkeys((103, 231, 359, 487), _LINE), **dict.fromkeys((551, 679, 807, 935), _BEFORE),
}
_INDEXED_128 = {131: 4, 387: 4, 195: _LINE, 451: _LINE, 707: _LINE, 963: _LINE, 1027: 1, 1283: 1, 1539: 1,
                1795: 1, 1091: _BEFORE, 1347: _BEFORE, 1603: _BEFORE, 1859: _BEFORE}  # fmt: skip

Place = tuple[Target, int]  # what of, and where the original has it


def bytes_read(word: int) -> int:
    """How much of a constant an instruction reads, at the most: `addi` only makes the address."""
    opcode = word >> 26
    if (opcode, word & 3) == _LWA:
        return 4
    return _VECTOR if opcode in _MAKES else _READS.get(opcode, 0)


def _width(word: int) -> int:
    opcode = word >> 26
    if opcode in (46, 47):  # lmw, stmw
        return 4 * (32 - (word >> 21 & 31))
    return 4 if (opcode, word & 3) == _LWA else _WIDTHS.get(opcode, 1)


def _indexed(word: int) -> int | str | None:
    if word >> 26 == 31:
        return _INDEXED.get(word >> 1 & 0x3FF)
    return _INDEXED_128.get(word & 0x7F3) if word >> 26 == 4 else None


def _number(before: int, word: int) -> int:
    """What `addi`, `addis`, `ori`, `oris` or `rlwinm` makes of a number, as an address counts it."""
    opcode, low = word >> 26, word & 0xFFFF
    if opcode in _MAKES:
        made = before + (signed(low, 16) << 16 * (opcode == _ADDIS))
    elif opcode in (_ORI, _ORIS):
        made = before | low << 16 * (opcode == _ORIS)
    else:
        shift, first, last = word >> 11 & 31, word >> 6 & 31, word >> 1 & 31
        inner = ((1 << 32 - first) - 1) ^ ((1 << 31 - last) - 1)
        mask = inner if first <= last else ~inner
        value = before & 0xFFFFFFFF
        made = (value << shift | value >> 32 - shift) & mask
    return signed(made & 0xFFFFFFFF, 32)


class Places:
    """The variables that one compiled function reaches. `words` is the original code."""

    def __init__(
        self, code: CompiledCode, function: CompiledFunction, binder: Binder, words: Sequence[int],
        flow: tuple[Sequence[bool], Sequence[int], Mapping[int, Sequence[int]]],
    ) -> None:  # fmt: skip
        self._code, self._function, self._binder, self._words = code, function, binder, words
        self._is_code, self._entries, self._jumps = flow

    def lead(self, target: Target, address: int, index: int) -> None:
        """An instruction with the lower half of an address, which is the whole of what it uses."""
        word = self._words[index]
        self._binder.lead(ADDRESS, target, address, 4 * index, bytes_read(word))
        if word >> 26 != ADDI and not self._is_in(target, 0, _width(word)):
            self._outside(target, 0, address, index)

    def lead_indexed(self, target: Target, address: int, index: int) -> None:
        """The same with an index that is added. That can be what brings an address below the
        variable into it, as in `s_a[i - 1]`, but nothing brings back one behind it."""
        self._binder.lead(ADDRESS, target, address, 4 * index, bytes_read(self._words[index]))
        size = self._binder.size_of(target)
        if self._words[index] >> 26 == ADDI:
            self.check_limits({index: (target, address)}, {index})
        elif size is not None and (target.offset >= size or target.offset < 0 and self._is_named(target, address)):
            self._outside(target, 0, address, index)

    def _is_in(self, target: Target, distance: int, width: int) -> bool:
        size = self._binder.size_of(target)
        if size is None:
            return True
        first = target.offset + distance
        return first >= 0 and first + width <= size

    def _is_named(self, target: Target, address: int) -> bool:
        """Whether the project knows something else that starts there."""
        return bool(self._binder.known.others(target.name, address))

    def _outside(self, target: Target, distance: int, address: int, index: int, used: int | None = None) -> None:
        """The original has something other than `target` so far from it: what the unit has there."""
        used = bytes_read(self._words[index]) if used is None else used
        if other := self._binder.beside(target, distance):
            self._binder.lead(ADDRESS, other, address + distance, 4 * index, used)
            return
        label = replace(target, offset=target.offset + distance).label
        size = self._binder.size_of(target)
        self._binder.report(
            ADDRESS, 4 * index,
            f"{label} is outside {target.name}, which has {size:#x} bytes, and the source has nothing there",
        )  # fmt: skip

    def follow(self, bases: dict[int, Place], linked: Set[int]) -> None:
        """Check the variables that code reaches by their distance from another one, which it does
        without a relocation. `bases` are the instructions that make an address."""
        words, is_code, first = self._words, self._is_code, bases.keys()
        numbers = self._numbers(linked)
        uses = {
            index: word >> 16 & 31 for index, word in enumerate(words)
            if is_code[index] and index not in linked and word >> 26 in _BASED and word >> 16 & 31
        }  # fmt: skip
        steps = {index: (base, _number(0, words[index])) for index, base in uses.items() if words[index] >> 26 in _MAKES}
        steps |= self._sums(numbers)
        made = {index: base for index, (base, _) in steps.items()}
        while made:
            pairs = upper_halves(words, is_code, bases, made, self._entries, self._jumps)
            found = {}
            for index, origins in pairs.items():
                places = {bases[origin] for origin in origins}
                if len(places) == 1:
                    (target, address), distance = places.pop(), steps[index][1]
                    found[index] = replace(target, offset=target.offset + distance), address + distance
                    del made[index]
            if not found:
                break
            bases = bases | found
        self.check_limits(bases, first | steps.keys() & bases.keys())
        used = {index: base for index, base in uses.items() if index not in steps}
        # A pointer that a loop moves is where it was made at least once, so that place counts too.
        pairs = upper_halves(words, is_code, bases, used, self._entries, self._jumps, is_partial=True)
        for index, origins in pairs.items():
            word = words[index]
            distance = signed(word & (0xFFFC if word >> 26 in DS_OPCODES else 0xFFFF), 16)
            for target, address in {bases[origin] for origin in origins}:
                if not self._is_in(target, distance, _width(word)):
                    self._outside(target, distance, address, index)
        self._follow_indexed(bases, numbers)

    def _held(self, origins: Set[int], registers: Mapping[int, int], is_partial: bool = False) -> dict[int, frozenset[int]]:
        return upper_halves(self._words, self._is_code, origins, registers, self._entries, self._jumps, is_partial)

    def _numbers(self, linked: Set[int]) -> dict[int, frozenset[int]]:
        """The numbers that an instruction can make, for each that makes nothing else: `li`, `lis`,
        and what follows them to make one that is too large for either."""
        found, later = {}, {}
        for index, word in enumerate(self._words):
            opcode, base = word >> 26, word >> 16 & 31
            if not self._is_code[index] or index in linked:
                continue
            if opcode in _MAKES and not base:
                found[index] = frozenset({_number(0, word)})
            elif opcode == 31 and word >> 1 & 0x1FF == _CARRY and base == word >> 11 & 31:
                found[index] = frozenset({0, -1})  # how 16.00 chooses between two numbers
            elif opcode in (*_MAKES, _ORI, _ORIS, _ROTATE):
                later[index] = base if opcode in _MAKES else word >> 21 & 31
        while found and later:
            more = {
                index: frozenset(_number(own, self._words[index]) for origin in origins for own in found[origin])
                for index, origins in self._held(found.keys(), later).items() if origins
            }  # fmt: skip
            found |= {index: values for index, values in more.items() if len(values) <= _MOST_NUMBERS}
            later = {index: base for index, base in later.items() if index not in more}
            if not more:
                break
        return found

    def _sums(self, numbers: Mapping[int, frozenset[int]]) -> dict[int, tuple[int, int]]:
        """(the other register, what is added to it) of each `add` and `subf` with a number."""
        kinds = {
            index: word >> 1 & 0x1FF for index, word in enumerate(self._words)
            if self._is_code[index] and word >> 26 == 31 and word >> 1 & 0x1FF in (_ADD, _SUBTRACT)
        }  # fmt: skip
        if not kinds or not numbers:
            return {}
        found = {}
        for shift, other in ((16, 11), (11, 16)):
            held = self._held(numbers.keys(), {index: self._words[index] >> shift & 31 for index in kinds})
            for index, origins in held.items():
                values = {own for origin in origins for own in numbers[origin]}
                if len(values) == 1 and (kinds[index] == _ADD or shift == 16):  # `subf` takes the first one off
                    value = values.pop()
                    found[index] = self._words[index] >> other & 31, value if kinds[index] == _ADD else -value
        return found

    def _follow_indexed(self, bases: Mapping[int, Place], numbers: Mapping[int, frozenset[int]]) -> None:
        """The same for an index that is a number, such as the 16 of `lvx v0, r11, r10`. A first
        register 0 is not r0 but the number 0, as in `lvx v0, 0, r11`; a second one is r0."""
        words, is_code = self._words, self._is_code
        uses = {i: word for i, word in enumerate(words) if is_code[i] and _indexed(word) is not None}
        if not uses:
            return

        def held(origins: Set[int], shift: int) -> dict[int, frozenset[int]]:
            registers = {index: word >> shift & 31 for index, word in uses.items() if shift == 11 or word >> 16 & 31}
            return self._held(origins, registers, is_partial=True)

        first, second = ((held(bases.keys(), shift), held(numbers.keys(), shift)) for shift in (16, 11))
        for index, word in uses.items():
            for (places, _), (_, counts) in ((first, second), (second, first)):
                origins = places.get(index, frozenset())
                distances = {own for number in counts.get(index, ()) for own in numbers[number]}
                if index not in counts:  # the first register is the number 0
                    distances = {0}
                pairs = {(bases[origin], distance) for origin in origins for distance in distances}
                wrong = [pair for pair in pairs if not self._touches(*pair, _indexed(word))]
                # Of several addresses with several numbers not every pair has to be possible.
                if len(wrong) == len(pairs) or min(len(origins), len(distances)) == 1:
                    for (target, address), distance in sorted(wrong, key=lambda pair: (pair[0][1], pair[1])):
                        self._outside(target, distance, address, index, _VECTOR)

    def _touches(self, place: Place, distance: int, width: int | str) -> bool:
        target, address = place
        size = self._binder.size_of(target)
        if not isinstance(width, str) or size is None:
            return self._is_in(target, distance, 1 if isinstance(width, str) else width)
        at = target.offset + distance
        if width == _BEFORE:
            return 0 <= at <= size
        line = at - (address + distance) % _VECTOR
        return line < size and line + _VECTOR > 0

    def check_limits(self, bases: Mapping[int, Place], made: Set[int]) -> None:
        """Check the addresses that were made from that of a variable and are not in it."""
        routine = self._routine()
        for index in sorted(made):
            target, address = bases[index]
            if self._is_in(target, 0, 1):
                continue
            own = {base for base, (origin, _) in bases.items() if origin.name == target.name}
            if not self._is_limit(routine, index, own - {index}, target, address):
                self._outside(target, 0, address, index)

    def _is_limit(self, routine: Routine, index: int, own: Set[int], target: Target, address: int) -> bool:
        """Whether an address is only where a loop over `target` starts or stops, or the like, and
        not the address of what is there."""

        def is_inside(more: int) -> bool:
            return self._is_in(target, more, 1)

        is_before = target.offset < 0
        if is_before:
            other = self._binder.beside(target)
            is_start = other.offset == 0 if other else self._is_named(target, address)
        use = use_of(routine, index, own, is_inside, is_before and not is_start)
        if use in (ESCAPES, BOUNDS):
            return use == BOUNDS
        # It is compared with something that comes from elsewhere. Then its place has to tell.
        return is_before or is_inside(-1)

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
