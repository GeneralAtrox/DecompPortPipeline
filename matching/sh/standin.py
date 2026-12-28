"""Judge some functions of a SuperH file before its other functions are decompiled.

A function's constants may stand behind a later function of the file and be shared with it. So the
functions that are missing get stand-ins: the game's own bytes, with symbols where a constant is a
known address. The compiled functions are laid over them. A load of a constant behind its function is
led to the constant that the game's load reads, since the missing functions decide where that is.
The constant itself comes from the compiled object, so a wrong one is still found. All else in a
compiled function's place comes from the object and stays where it is: code, the constants between
it, and padding. Where the object has nothing, that is an error and not filled in from the game.
Stand-ins prove nothing, and the report names them.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Collection, Mapping

from arch.sh import KINDS
from arch.sh_insns import PoolLoad, pool_load
from core.schema import RelocSite
from formats import BinaryImage, ObjectUnit, SectionView, SymbolDef
from formats.sh_unit import ShObjectUnit
from matching.sh.link import LinkedObject, LinkedSection, link
from matching.sh.pool import CodeMap, build_sh_code_map
from matching.sh.verify import (
    LAYOUT,
    OPCODE,
    PADDING,
    SIZE,
    UNMAPPED,
    ShFunction,
    ShIssue,
    ShReport,
    ShTu,
    filled,
    unmapped_code,
    verify_sh_tu,
)


class StandinError(ValueError):
    """The compiled functions do not fit between the stand-ins."""


@dataclass
class _Canvas:
    """The file's code as it is put together; `owner` has the bytes that come from the object."""

    tu: ShTu
    content: bytearray
    owner: dict[int, tuple[int, RelocSite | None]] = field(default_factory=dict)
    sites: dict[int, RelocSite] = field(default_factory=dict)

    def put(self, va: int, data: bytes, site: RelocSite | None = None) -> None:
        offset = va - self.tu.va_start
        if offset < 0 or offset + len(data) > len(self.content):
            raise StandinError(f"{va:#x} is outside the file")
        for index, value in enumerate(data):
            if self.owner.setdefault(va + index, (value, site)) != (value, site):
                raise StandinError(f"two functions need different constants at {va:#x}")
        self.content[offset : offset + len(data)] = data
        if site:
            self.sites[offset] = replace(site, offset=offset)


@dataclass
class _Game:
    """What the game has in the file's place, read with all of the file's functions as entries."""

    data: bytes
    code_map: CodeMap
    borrowed: set[int]  # bytes of constants and tables that the stand-ins read

    @classmethod
    def read(cls, image: BinaryImage, tu: ShTu, endian: str, compiled: Collection[str]) -> _Game:
        data = image.read_va(tu.va_start, tu.va_end - tu.va_start)
        code_map = build_sh_code_map(data, tu.va_start, endian, [f.va for f in tu.functions])
        # A stand-in may jump into a compiled function; what is read there is not its own.
        own = [(f.va, end) for f, end in _with_ends(tu) if f.name in compiled]
        borrowed: set[int] = set()
        for reach in code_map.reaches.values():
            spans = [(ref.insn, ref.address, ref.address + ref.width) for ref in reach.refs]
            spans += [(table.jump, table.address, table.end) for table in reach.tables]
            for reader, first, stop in spans:
                if not any(start <= reader < end for start, end in own):
                    borrowed.update(range(first, stop))
        return cls(data, code_map, borrowed)


def _with_ends(tu: ShTu) -> list[tuple[ShFunction, int]]:
    return list(zip(tu.functions, [*(f.va for f in tu.functions[1:]), tu.va_end]))


def _padding(code_map: CodeMap, first: int, end: int) -> int:
    """How many bytes of padding there are from `first` on."""
    at = first
    while at < min(end, code_map.end) and code_map.kind_at(at) == "PAD":
        at += 2
    return at - first


def compose(
    unit: ObjectUnit,
    image: BinaryImage,
    tu: ShTu,
    symbols: Mapping[str, int],
    compiled: Collection[str],
) -> tuple[ObjectUnit, list[ShIssue], list[str]]:
    """An object of the whole file in which only the functions `compiled` come from `unit`; what is
    wrong with their length, or not listed in the file; and what was not compared."""
    unit = filled(unit, tu.fill)
    code = [section for section in unit.sections if section.executable and section.size]
    if len(code) != 1:
        raise StandinError(f"the object has {len(code)} sections with code instead of one")
    linked = link(unit, {code[0].name: 0}, symbols)
    text, offsets = linked.sections[code[0].name], linked.defined()
    if missing := sorted(set(compiled) - set(offsets)):
        raise StandinError(f"the object has no function {', '.join(missing)}")
    wanted = [function for function in tu.functions if function.name in compiled]
    if len(wanted) != len(set(compiled)):
        raise StandinError("a compiled function is not listed in the file")
    entries = {offsets[function.name]: function for function in wanted}
    data = [(f.address, f.address + f.width) for f in text.fields if f.width == 4]
    code_map = build_sh_code_map(text.data, 0, linked.endian, entries, data=data)
    small = ShTu(0, text.section.size, tuple(ShFunction(entries[at].name, at) for at in sorted(entries)))
    extra = unmapped_code(linked, code_map, small)
    issues, notes = [ShIssue(UNMAPPED, tu.va_start, issue.text) for issue in extra], []
    game = _Game.read(image, tu, linked.endian, compiled)
    canvas = _Canvas(tu, bytearray(game.data))
    laid = [
        _Laying(canvas, game, linked, text, code_map, function, end, entries)
        for function, end in _with_ends(tu)
        if function.name in compiled
    ]
    for one in laid:
        one.lay()
    for one in laid:  # after all of them: a constant may stand behind another compiled function
        wrong, unknown = one.check_length()
        issues += wrong
        notes += unknown
    starts = [function.va for function in tu.functions if function.name not in compiled]
    _name_addresses(canvas, linked.endian, starts, symbols)
    return _as_unit(unit, code[0], canvas, [end for _, end in _with_ends(tu)]), issues, notes


class _Laying:
    """One compiled function on its way into the file. Everything up to its last instruction keeps
    its distance from the function's start, and so do the constants between the instructions. Only
    constants behind them may be elsewhere in the game, where missing functions use them too."""

    def __init__(
        self, canvas: _Canvas, game: _Game, linked: LinkedObject, text: LinkedSection,
        code_map: CodeMap, function: ShFunction, end: int, entries: Mapping[int, ShFunction],
    ) -> None:  # fmt: skip
        self.canvas, self.game, self.code_map, self.function = canvas, game, code_map, function
        self.end, self.entries, self.text = end, entries, text
        self.offset = next(at for at, other in entries.items() if other == function)
        self.reach, self.shift = code_map.reaches[self.offset], function.va - self.offset
        self.order = linked.unit.endianness
        sites = linked.unit.relocs_by_section.get(text.section.index, ())
        self.sites = {site.offset: site for site in sites}
        self.stop = max(self.reach.code) + 2
        behind = [at for at in code_map.reaches if at >= self.stop]
        self.limit = min(behind, default=text.section.size)
        self.beside = {at for at, other in entries.items() if other.va - at == self.shift}
        self.code = {at for entry in self.beside for at in code_map.reaches[entry].code}
        # Loads of constants behind the code: the instruction, what it reads and what the game's does
        self.far: dict[int, tuple[PoolLoad, PoolLoad]] = {}
        for at in sorted(self.reach.code):
            if not function.va <= at + self.shift < end:
                raise StandinError(f"{function.name} is longer than its place in the game")
            ours, theirs = code_map.word_at(at), game.code_map.word_at(at + self.shift)
            load, target = pool_load(ours, at), pool_load(theirs, at + self.shift)
            if load is None or load.width == 0 or load.address < self.stop:
                continue
            if target and theirs >> 8 == ours >> 8 and target.address >= self.stop + self.shift:
                self.far[at] = load, target  # otherwise it differs, which the verifier reports
        self.is_alone = self._is_alone()

    def _is_alone(self) -> bool:
        """Whether no missing function can have changed what follows the code. Then the constants
        must be in the same places as in the game too."""
        users = {
            entry for entry, reach in self.code_map.reaches.items()
            if any(self.stop <= ref.address < self.limit for ref in reach.refs)
        }  # fmt: skip
        return (
            self.shift % 4 == 0
            and self.game.borrowed.isdisjoint(range(self.stop + self.shift, self.end))
            and all(ours.address < self.limit for ours, _ in self.far.values())
            and all(theirs.address < self.end for _, theirs in self.far.values())
            and users <= {self.offset, *self.beside}
        )

    def _move(self, at: int, size: int, to: int) -> None:
        site = self.sites.get(at)
        if site and site.target_name == self.text.section.name:
            site = _inside(site, self.shift, self.code, self.entries, self.canvas.tu)
        self.canvas.put(to, self.text.section.data[at : at + size], site)

    def _copy(self, first: int, stop: int) -> None:
        """Bytes of the object, at the same distance from the function's start."""
        at = first
        while at < stop:
            size = KINDS[self.sites[at].kind][1] if at in self.sites else 1
            if at in self.far and not self.is_alone:
                size, word = 2, self.game.code_map.word_at(at + self.shift)
                self.canvas.put(at + self.shift, word.to_bytes(2, self.order))
            else:
                self._move(at, size, at + self.shift)
            at += size

    def lay(self) -> None:
        self._copy(self.offset, self.stop)
        if self.is_alone:
            self._copy(self.stop, min(self.limit, self.end - self.shift))
            return
        for table in self.reach.tables:
            if table.address >= self.stop:
                self._copy(table.address, table.end)
        for ours, theirs in self.far.values():
            self._move(ours.address, ours.width, theirs.address)
        self._copy(self.stop, self.stop + min(self._paddings()))

    def _paddings(self) -> tuple[int, int]:
        """The bytes of padding right behind the code, in the object and in the game."""
        theirs = _padding(self.game.code_map, self.stop + self.shift, self.end)
        return _padding(self.code_map, self.stop, self.limit), theirs

    def check_length(self) -> tuple[list[ShIssue], list[str]]:
        """Where the object has more or less than the game. What it lacks is never taken from the
        game: at most `fill` says what the linker put behind the object's end."""
        name, first, issues = self.function.name, self.stop + self.shift, []
        ours, theirs = self._paddings()
        # The assembler fills up to a multiple of four, so it depends on where the function starts.
        is_turned = self.shift % 4 != 0 and ours + theirs == 2
        # The halfword before the constants may hold a missing function's short constant in the game.
        is_used = ours == 2 and first % 4 == 2 and {first, first + 1} <= self.game.borrowed
        if ours > theirs and not is_turned and not is_used:
            text = f"{name} has {ours:#x} bytes of padding, not {theirs:#x}"
            issues.append(ShIssue(PADDING, first + theirs, text, (name,)))
        if self.is_alone and self.limit + self.shift > self.end:
            text = f"{name} has {self.limit + self.shift - self.end:#x} bytes too many behind its code"
            issues.append(ShIssue(SIZE, self.end - 2, text, (name,)))
        fill = None if self.canvas.tu.fill is None else self.canvas.tu.fill.to_bytes(2, self.order)
        can_fill = is_turned or self.limit == self.text.section.size
        lacking: dict[str, list[int]] = {}
        unknown = []
        for at in range(self.function.va, self.end):
            if at in self.canvas.owner or at in self.game.borrowed:
                continue
            kind = self.game.code_map.kind_at(at)
            is_needed = kind != "PAD" or at < first + theirs or self.is_alone
            if kind == "PAD" and fill and (can_fill or not is_needed):
                self.canvas.put(at, fill[at % 2 : at % 2 + 1])
            elif is_needed:
                code = {"PAD": PADDING, "CODE": OPCODE, "UNKNOWN": OPCODE}.get(kind, LAYOUT)
                lacking.setdefault(code, []).append(at)
            else:
                unknown.append(at)
        for code, places in lacking.items():
            text = f"the object lacks {len(places):#x} bytes that the game has from here on"
            if code == PADDING and can_fill:
                text += "; `fill` can say what the linker put there"
            issues.append(ShIssue(code, places[0], text, (name,)))
        text = f"{len(unknown):#x} bytes of padding between the constants behind {name} were not compared"
        notes = [f"{unknown[0]:#x}: {text}"] if unknown else []
        if is_used:
            notes.append(f"{first:#x}: a constant of another function is where {name} has padding")
        return issues, notes


def _inside(
    site: RelocSite, shift: int, code: Collection[int], entries: Mapping[int, ShFunction], tu: ShTu
) -> RelocSite:
    """A relocation to a place in the object's own code, where the file has that place."""
    if function := entries.get(site.addend):
        return replace(site, target_name=function.name, addend=0)
    if site.addend in code:
        return replace(site, addend=site.addend + shift - tu.va_start)
    raise StandinError(f"{site.addend:#x} in the object's code belongs to no known function")


def _name_addresses(
    canvas: _Canvas, endian: str, starts: Collection[int], symbols: Mapping[str, int]
) -> None:
    """Give the stand-ins' constants that are known addresses the name of what is there."""
    known: dict[int, str] = {}
    for name in sorted(symbols):
        known.setdefault(symbols[name], name)
    code_map = build_sh_code_map(bytes(canvas.content), canvas.tu.va_start, endian, starts)
    for start in starts:
        for ref in code_map.reaches[start].refs:
            offset = ref.address - canvas.tu.va_start
            if ref.width != 4 or offset < 0 or offset + 4 > len(canvas.content):
                continue
            order = "big" if endian == ">" else "little"
            value = int.from_bytes(canvas.content[offset : offset + 4], order)
            if value in known and ref.address not in canvas.owner:
                canvas.content[offset : offset + 4] = bytes(4)
                canvas.sites[offset] = RelocSite(offset, "R_SH_DIR32", "extern", known[value])


def _as_unit(
    unit: ObjectUnit, code: SectionView, canvas: _Canvas, ends: list[int]
) -> ShObjectUnit:
    size = len(canvas.content)
    section = replace(code, size=size, data=bytes(canvas.content))
    sections = tuple(section if s.index == code.index else s for s in unit.sections)
    kept = [s for s in unit.symbols if s.section_index != code.index or s.storage_class == "section"]
    listed = {function.name for function in canvas.tu.functions}
    kept = [symbol for symbol in kept if symbol.name not in listed]
    if not any(symbol.name == code.name for symbol in kept):
        kept.append(SymbolDef(code.name, code.name, code.index, 0, 0, 0, "section"))
    for function, end in zip(canvas.tu.functions, ends):
        offset = function.va - canvas.tu.va_start
        kept.append(
            SymbolDef(function.name, code.name, code.index, offset, offset, end - function.va,
                      "external", is_function=True)
        )  # fmt: skip
    relocs = dict(unit.relocs_by_section)
    relocs[code.index] = tuple(canvas.sites[offset] for offset in sorted(canvas.sites))
    return ShObjectUnit(
        unit.format_name, unit.arch, unit.endianness, sections, tuple(kept), relocs,
        unit.build_id, unit.binary_id,
    )  # fmt: skip


def verify_with_standins(
    unit: ObjectUnit,
    image: BinaryImage,
    tu: ShTu,
    symbols: Mapping[str, int],
    compiled: Collection[str],
    *, flags: Collection[str] = (),
) -> ShReport:
    """Like `verify_sh_tu`, for an object that has only the functions `compiled` of the file."""
    standins = tuple(f.name for f in tu.functions if f.name not in compiled)
    if not standins or unit.arch != image.arch:
        return verify_sh_tu(unit, image, tu, symbols, flags=flags)
    whole, wrong, notes = compose(unit, image, tu, symbols, compiled)
    known = {**{function.name: function.va for function in tu.functions}, **symbols}
    report = verify_sh_tu(whole, image, tu, known, standins=standins, flags=flags)
    return replace(report, issues=(*report.issues, *wrong), notes=(*report.notes, *notes))
