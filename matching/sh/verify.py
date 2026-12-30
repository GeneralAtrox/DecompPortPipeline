"""Is a compiled SuperH file, byte for byte, what the game has at its place?

The file is linked where the game has it, and then every byte of its code, constants, switch
tables, padding and data must be the same. No byte is masked. An error says what kind of thing
differs and which functions use it, since two functions may share one constant.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Collection, Mapping, NamedTuple

from arch.sh import KINDS
from arch.sh_insns import NOP, SH2_ONLY, halfwords
from formats import BinaryImage, FormatError, ObjectUnit, SymbolDef
from formats.sh_unit import SWITCH_WIDTHS, ShObjectUnit, holds_data
from matching.delay_slots import sh_illegal_slots
from matching.sh.link import LinkedObject, LinkedSection, filled, link
from matching.sh.pool import CodeMap, build_sh_code_map, literal_errors, text_constants
from matching.sh.storage import storage_errors

CPU = "ERR_SH_FORBIDDEN_OPCODE"
OPCODE = "ERR_SH_OPCODE_MISMATCH"
POOL32 = "ERR_SH_POOL32_VALUE_MISMATCH"
POOL16 = "ERR_SH_POOL16_VALUE_MISMATCH"
ILLEGAL_SLOT = "ERR_SH_ILLEGAL_DELAY_SLOT"
RELOC = "ERR_SH_RELOC_RESOLVED_VA_MISMATCH"
LAYOUT = "ERR_SH_SECTION_LAYOUT_MISMATCH"
JUMPTABLE = "ERR_SH_JUMPTABLE_ENTRY_MISMATCH"
ENDIAN = "ERR_SH_ENDIAN_MISMATCH"
SIZE = "ERR_SH_TU_SIZE_MISMATCH"
PADDING = "ERR_SH_PADDING_MISMATCH"
UNMAPPED = "ERR_LINT_UNMAPPED_SYMBOL"
_BY_KIND = {
    "CODE": (OPCODE, 2), "POOL16": (POOL16, 2), "POOL32": (POOL32, 4), "PAD": (PADDING, 2),
    "JUMPTABLE8": (JUMPTABLE, 1), "JUMPTABLE16": (JUMPTABLE, 2), "JUMPTABLE32": (JUMPTABLE, 4),
    "UNKNOWN": (OPCODE, 2), "RODATA_IN_TEXT": ("ERR_SH_TEXT_MISMATCH", 1),
}  # fmt: skip
_ARCHES = {"big": "sh2_be", "little": "sh4_le"}


class ShFunction(NamedTuple):
    name: str
    va: int
    size: int = 0  # 0 where it is not known


@dataclass(frozen=True)
class ShTu:
    """Where the game has one source file. `places` maps the names of its sections, such as
    `.data`, to addresses; the code goes to `va_start`. `bss_size` counts the bytes of `.bss` and
    common symbols, not those between them, and settles one size; `symbol_sizes` has the others.
    `fill` is what the linker put into the gaps of the code, if not what the object says.

    Every section with bytes needs its size too, or a shorter one would pass: that of `.rodata` and
    `.data` as `rodata_size` and `data_size`, that of a section with another name in `sizes`."""

    va_start: int
    va_end: int
    functions: tuple[ShFunction, ...]
    places: Mapping[str, int] = field(default_factory=dict)
    bss_size: int | None = None
    fill: int | None = None
    rodata_size: int | None = None
    data_size: int | None = None
    sizes: Mapping[str, int] = field(default_factory=dict)
    symbol_sizes: Mapping[str, int] = field(default_factory=dict)

    def size_of(self, section: str) -> int | None:
        known = {".rodata": self.rodata_size, ".data": self.data_size}
        size = known.get(section)
        return self.sizes.get(section) if size is None else size

    def __post_init__(self) -> None:
        starts = [function.va for function in self.functions]
        if self.va_start % 2 or self.va_end <= self.va_start or not self.functions:
            raise ValueError("a file needs functions and an even range of addresses")
        if starts != sorted(set(starts)) or not self.va_start <= starts[0] <= starts[-1] < self.va_end:
            raise ValueError("the functions must be in order and inside the file")
        if len({function.name for function in self.functions}) != len(starts):
            raise ValueError("two functions have the same name")
        for function, after in zip(self.functions, [*starts[1:], self.va_end]):
            if function.size < 0 or function.va + function.size > after:
                raise ValueError(f"{function.name} runs into what follows it")


class ShIssue(NamedTuple):
    code: str
    va: int
    text: str
    functions: tuple[str, ...] = ()

    def __str__(self) -> str:
        users = f" [{', '.join(self.functions)}]" if self.functions else ""
        return f"{self.code} at {self.va:#010x}: {self.text}{users}"


@dataclass(frozen=True)
class ShReport:
    """`standins` names the functions whose bytes were taken from the game: they prove nothing, so
    a report with any is not a proof of the whole file."""

    issues: tuple[ShIssue, ...]
    functions: tuple[str, ...]
    checked_bytes: int = 0
    kinds: Mapping[str, int] = field(default_factory=dict)
    standins: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def verified(self) -> bool:
        return not self.issues and self.checked_bytes > 0

    @property
    def is_whole_file(self) -> bool:
        return self.verified and not self.standins

    @property
    def codes(self) -> frozenset[str]:
        return frozenset(issue.code for issue in self.issues)

    def function_verified(self, name: str) -> bool:
        """False for a stand-in, and while anything is wrong that no function is known to use."""
        if name not in self.functions or name in self.standins or not self.checked_bytes:
            return False
        return all(issue.functions and name not in issue.functions for issue in self.issues)


def verify_sh_tu(
    unit: ObjectUnit,
    image: BinaryImage,
    tu: ShTu,
    symbols: Mapping[str, int],
    *,
    standins: Collection[str] = (),
    flags: Collection[str] = (),
) -> ShReport:
    """`symbols` has the game's address of every name that the file uses or defines."""
    names = tuple(function.name for function in tu.functions)

    def failed(code: str, text: str) -> ShReport:
        return ShReport((ShIssue(code, tu.va_start, text),), names, standins=tuple(standins))

    if unit.endianness != image.endianness or unit.arch != image.arch:
        return failed(ENDIAN, f"the object is {unit.arch}, the game {image.arch}")
    if unit.arch != _ARCHES[unit.endianness]:
        return failed(ENDIAN, f"{unit.arch} is no SuperH variant that is supported")
    code = [section for section in unit.sections if section.executable and section.size]
    if len(code) != 1:
        return failed(LAYOUT, f"the object has {len(code)} sections with code instead of one")
    linked = link(filled(unit, tu.fill), {**tu.places, code[0].name: tu.va_start}, symbols)
    text = linked.sections[code[0].name]
    issues = [ShIssue(RELOC, error.address, error.text) for error in linked.errors]
    issues += _layout(linked, tu, symbols)
    code_map, wrong = _mapped(linked, text, tu)
    issues += wrong
    for at, width, reason in literal_errors(code_map, linked):
        issues.append(ShIssue({0: LAYOUT, 2: POOL16, 4: POOL32}[width], at, reason))
    if text.section.size != tu.va_end - tu.va_start:
        size = tu.va_end - tu.va_start
        issues.append(ShIssue(SIZE, tu.va_start, f"the code has {text.section.size:#x} bytes, not {size:#x}"))
    checked = 0
    try:
        size = min(text.section.size, tu.va_end - tu.va_start)
        retail = image.read_va(tu.va_start, size)
        checked += size
        issues += _compare_code(text, code_map, retail, linked.endian)
        for place in linked.sections.values():
            if place is not text and place.section.size and not place.section.bss:
                there = image.read_va(place.va, place.section.size)
                checked += len(there)
                issues += _compare_data(place, there)
    except FormatError as error:
        issues.append(ShIssue(LAYOUT, tu.va_start, str(error)))
        checked = 0
    compiled = _code_of(code_map, tu, standins)
    issues += [
        ShIssue(ILLEGAL_SLOT, address, f"{what} is in a delay slot")
        for address, what in sh_illegal_slots(compiled, code_map.word_at)
    ]
    if "-m1" in flags or "-cpu=sh1" in flags:
        for address in compiled:
            word = code_map.word_at(address)
            for name, (mask, value) in SH2_ONLY.items():
                if word & mask == value:
                    issues.append(ShIssue(CPU, address, f"{name} ({word:#06x}) requires SH-2"))
    issues += unmapped_code(linked, code_map, tu, standins)
    owners = {function.va: function.name for function in tu.functions}
    named = [_with_users(issue, code_map, owners) for issue in issues]
    return ShReport(
        tuple(sorted(set(named), key=lambda issue: (issue.va, issue.code))), names, checked,
        code_map.counts(), tuple(standins),
        tuple(f"{a:#x}: {n}" for a, n in code_map.issues if code_map.base <= a < code_map.end),
    )  # fmt: skip


def unmapped_in(unit: ObjectUnit, tu: ShTu) -> list[ShIssue]:
    """The functions of an object that the file does not list, without looking at the game. Data may
    have the address of one, so all sections are linked, at made-up places where `tu` has none."""
    code = [section for section in unit.sections if section.executable and section.size]
    places = {**tu.places, **{section.name: tu.va_start for section in code[:1]}}
    free = max([tu.va_end, *tu.places.values()]) + sum(section.size for section in unit.sections)
    for section in unit.sections:
        if section.name not in places and not section.executable:
            places[section.name], free = free, free + section.size
    linked = link(unit, places, {})
    if len(code) != 1:
        return [ShIssue(LAYOUT, tu.va_start, f"{len(code)} sections with code instead of one")]
    return unmapped_code(linked, _mapped(linked, linked.sections[code[0].name], tu)[0], tu)


def _mapped(linked: LinkedObject, text: LinkedSection, tu: ShTu) -> tuple[CodeMap, list[ShIssue]]:
    entries, wrong = _entries(linked, text, tu)
    marked, padding = _marked(linked.unit, text)
    return (
        build_sh_code_map(text.data, text.va, linked.endian, entries, data=marked, padding=padding,
                          text_data=text_constants(linked.unit, text)),
        wrong,
    )


def _layout(linked: LinkedObject, tu: ShTu, symbols: Mapping[str, int]) -> list[ShIssue]:
    """The object's sections and symbols against the places that they should have."""
    found = []
    names = {section.name for section in linked.unit.sections if section.size}
    for section in linked.unit.sections:
        if section.size and section.name not in linked.sections:
            text = f"{section.name} has {section.size:#x} bytes, but no address is given for it"
            found.append(ShIssue(LAYOUT, tu.va_start, text))
    for name in sorted(set(tu.places) - names):
        found.append(ShIssue(LAYOUT, tu.places[name], f"the object has nothing in {name}"))
    placed = sorted((p for p in linked.sections.values() if p.section.size), key=lambda p: p.va)
    for first, second in zip(placed, placed[1:]):
        if first.end > second.va:
            text = f"{second.section.name} begins inside {first.section.name}"
            found.append(ShIssue(LAYOUT, second.va, text))
    for place in placed:
        section, wanted = place.section, tu.size_of(place.section.name)
        if section.alignment and place.va % section.alignment:
            found.append(ShIssue(LAYOUT, place.va, f"{section.name} requires alignment {section.alignment}"))
        if section.executable or section.bss or section.size == wanted:
            continue
        text = f"{section.name} has {section.size:#x} bytes, "
        text += "but no size is given for it" if wanted is None else f"not {wanted:#x}"
        found.append(ShIssue(LAYOUT, place.va, text))
    for va, text in storage_errors(linked, tu.bss_size, symbols, tu.symbol_sizes):
        found.append(ShIssue(LAYOUT, tu.va_start if va is None else va, text))
    functions = {function.name for function in tu.functions}
    kinds = {symbol.name: symbol for symbol in linked.unit.symbols}
    for name, va in linked.defined().items():
        if name in symbols and symbols[name] != va:
            text = f"{name} comes to {va:#x}, but the game has it at {symbols[name]:#x}"
            found.append(ShIssue(LAYOUT, va, text))
        elif name not in symbols and name not in functions:
            if kinds[name].storage_class == "external" and not kinds[name].is_function:
                text = f"the game's symbols do not have the variable {name}"
                found.append(ShIssue(LAYOUT, va, text))
    return found


def _entries(linked: LinkedObject, text: LinkedSection, tu: ShTu) -> tuple[set[int], list[ShIssue]]:
    """Where functions start in the object, and those of `tu` that it has elsewhere or not at all.
    SHC gives no names to static functions; the other formats name every function."""
    found, defined = [], linked.defined()
    for function in tu.functions:
        at = defined.get(function.name)
        if at is None and linked.unit.format_name != "sysrof":
            text_ = f"the object has no function {function.name}"
            found.append(ShIssue(LAYOUT, function.va, text_, (function.name,)))
        elif at is not None and at != function.va:
            text_ = f"{function.name} comes to {at:#x} instead"
            found.append(ShIssue(LAYOUT, function.va, text_, (function.name,)))
    starts = {function.va for function in tu.functions}
    starts |= {defined[symbol.name] for symbol in _functions(linked)}
    return {start for start in starts if text.va <= start < text.end}, found


def _functions(linked: LinkedObject) -> list[SymbolDef]:
    return [s for s in linked.unit.symbols if s.is_function and s.section in linked.sections]


def _marked(
    unit: ObjectUnit, text: LinkedSection
) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """The address ranges that the object calls constants, and those it leaves to the linker."""
    found = [(f.address, f.address + f.width) for f in text.fields if holds_data(f.site.kind)]
    if not isinstance(unit, ShObjectUnit):
        return found, []
    marks = unit.marks.get(text.section.index, ())
    found += [
        (text.va + mark.offset, text.va + mark.offset + SWITCH_WIDTHS[mark.kind])
        for mark in marks
        if mark.kind in SWITCH_WIDTHS
    ]
    changes = [mark for mark in marks if mark.kind in ("code", "data")]
    words = halfwords(text.data, ">" if unit.endianness == "big" else "<")
    for mark, after in zip(changes, [*(m.offset for m in changes[1:]), text.section.size]):
        while mark.kind == "data" and after > mark.offset and words[after // 2 - 1] in (0, NOP):
            after -= 2  # the padding in front of the next function counts as data there
        if mark.kind == "data" and after > mark.offset:
            found.append((text.va + mark.offset, text.va + after))
    holes = unit.holes.get(text.section.index, ())
    return found, [(text.va + first, text.va + stop) for first, stop in holes]


def _compare_code(
    text: LinkedSection, code_map: CodeMap, retail: bytes, endian: str
) -> list[ShIssue]:
    data, found, order = text.data[: len(retail)], {}, "big" if endian == ">" else "little"
    if data == retail:
        return []
    fields = {at: f for f in text.fields for at in range(f.address, f.address + f.width)}
    plain = [i for i in range(len(data)) if text.va + i not in fields]
    swapped = swap_halfwords(data)
    if plain and all(swapped[i] == retail[i] for i in plain) and data != swapped:
        return [ShIssue(ENDIAN, text.va, "every halfword has its bytes the other way round")]
    for index, (ours, theirs) in enumerate(zip(data, retail)):
        if ours == theirs:
            continue
        address = text.va + index
        code, width = _BY_KIND[code_map.kind_at(address)] if address < code_map.end else (OPCODE, 1)
        first, target = address & -width, fields.get(address)
        if target:
            first, width = target.address, target.width
        start = max(first - text.va, 0)
        here, there = (int.from_bytes(d[start : start + width], order) for d in (data, retail))
        detail = f"{here:#0{2 * width + 2}x} instead of {there:#0{2 * width + 2}x}"
        if target and not (here ^ there) & ~KINDS[target.site.kind][2]:
            name = f"{target.site.target_name}+{target.site.addend:#x}"
            code, detail = RELOC, f"{name} gives {detail}"
            if target.value is None:
                continue  # reported as a name without an address
        found[first] = ShIssue(code, first, detail)
    return list(found.values())


def swap_halfwords(data: bytes) -> bytes:
    swapped = bytearray(data)
    even = len(data) & ~1
    swapped[0:even:2], swapped[1:even:2] = data[1:even:2], data[0:even:2]
    return bytes(swapped)


def _compare_data(place: LinkedSection, retail: bytes) -> list[ShIssue]:
    found, plain = {}, []
    for index, (ours, theirs) in enumerate(zip(place.data, retail)):
        if ours == theirs:
            continue
        target = place.field_at(place.va + index)
        if target is None:
            plain.append(place.va + index)
        elif target.value is not None:
            text = f"{target.site.target_name}+{target.site.addend:#x} is not what the game has"
            found[target.address] = ShIssue(RELOC, target.address, text)
    if plain:
        text = f"{len(plain)} bytes of {place.section.name} are not what the game has there"
        found[-1] = ShIssue(LAYOUT, plain[0], text)
    return list(found.values())


def _code_of(code_map: CodeMap, tu: ShTu, standins: Collection[str]) -> set[int]:
    """The instructions of all functions that were compiled."""
    copied = {function.va for function in tu.functions if function.name in standins}
    return {at for entry, reach in code_map.reaches.items() if entry not in copied for at in reach.code}


def unmapped_code(
    linked: LinkedObject, code_map: CodeMap, tu: ShTu, standins: Collection[str] = ()
) -> list[ShIssue]:
    """Functions and other code in the object that the list of functions does not have."""
    declared = {function.va: function.name for function in tu.functions}
    names, defined, found = set(declared.values()), linked.defined(), {}
    copied = [
        (function.va, after)
        for function, after in zip(tu.functions, [*(f.va for f in tu.functions[1:]), tu.va_end])
        if function.name in standins
    ]
    for symbol in _functions(linked):
        if symbol.name not in names:
            va = defined[symbol.name]
            found[va] = ShIssue(UNMAPPED, va, f"the file does not list the function {symbol.name}")
    for entry in code_map.reaches:
        if entry not in declared and entry not in found:
            found[entry] = ShIssue(UNMAPPED, entry, "code that is called, but is no listed function")
    named = {f.value for place in linked.sections.values() for f in place.fields}
    for first, stop in code_map.unreached():
        before = max((entry for entry in code_map.reaches if entry <= first), default=None)
        if before is None or stop > max(code_map.reaches[before].code):
            if before is not None and first not in named and code_map.is_dead_end(before, first, stop):
                continue
            found[first] = ShIssue(UNMAPPED, first, f"{stop - first:#x} bytes that no function uses")
    return [
        issue for va, issue in found.items() if not any(first <= va < stop for first, stop in copied)
    ]


def _with_users(issue: ShIssue, code_map: CodeMap, names: Mapping[int, str]) -> ShIssue:
    if issue.functions or not code_map.base <= issue.va < code_map.end:
        return issue
    users = [names[entry] for entry in code_map.owners(issue.va) if entry in names]
    return issue._replace(functions=tuple(users))
