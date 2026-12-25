"""Judge some functions of a SuperH file before its other functions are decompiled.

A function's constants may stand behind a later function of the file and be shared with it. So the
functions that are missing get stand-ins: the game's own bytes, with symbols where a constant is a
known address. The compiled functions are laid over them, and each of their loads is led to the
constant that the game's load reads. The constant itself comes from the compiled object, so a wrong
one is still found. Stand-ins prove nothing, and the report names them.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Collection, Mapping

from arch.sh_code import pool_load
from core.schema import RelocSite
from formats import BinaryImage, ObjectUnit, SectionView, SymbolDef
from formats.sh_unit import ShObjectUnit
from matching.sh_link import LinkedObject, LinkedSection, link
from matching.sh_pool import CodeMap, build_sh_code_map
from matching.sh_verify import (
    UNMAPPED,
    ShFunction,
    ShIssue,
    ShReport,
    ShTu,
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


def compose(
    unit: ObjectUnit,
    image: BinaryImage,
    tu: ShTu,
    symbols: Mapping[str, int],
    compiled: Collection[str],
) -> tuple[ObjectUnit, list[ShIssue]]:
    """An object of the whole file in which only the functions `compiled` come from `unit`, and
    what else `unit` has that the file does not list."""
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
    canvas = _Canvas(tu, bytearray(image.read_va(tu.va_start, tu.va_end - tu.va_start)))
    ends = [*(function.va for function in tu.functions[1:]), tu.va_end]
    for function, end in zip(tu.functions, ends):
        if function.name in compiled:
            _lay(canvas, linked, text, code_map, function, end, entries)
    starts = [function.va for function in tu.functions if function.name not in compiled]
    _name_addresses(canvas, linked.endian, starts, symbols)
    return _as_unit(unit, code[0], canvas, ends), extra


def _lay(
    canvas: _Canvas, linked: LinkedObject, text: LinkedSection, code_map: CodeMap,
    function: ShFunction, end: int, entries: Mapping[int, ShFunction],
) -> None:  # fmt: skip
    offset = next(at for at, other in entries.items() if other == function)
    reach, shift = code_map.reaches[offset], function.va - offset
    order = linked.unit.endianness
    raw = text.section.data
    sites = {site.offset: site for site in linked.unit.relocs_by_section.get(text.section.index, ())}

    def moved(at: int, size: int, to: int) -> None:
        site = sites.get(at)
        if site and site.target_name == text.section.name:
            site = _inside(site, shift, reach.code, entries, canvas.tu)
        canvas.put(to, raw[at : at + size], site)

    for at in sorted(reach.code):
        if not function.va <= at + shift < end:
            raise StandinError(f"{function.name} is longer than its place in the game")
        ours = code_map.word_at(at)
        load = pool_load(ours, at)
        if load is None or load.width == 0:
            moved(at, 2, at + shift)
            continue
        place = at + shift - canvas.tu.va_start
        theirs = int.from_bytes(canvas.content[place : place + 2], order)
        target = pool_load(theirs, at + shift)
        same = target is not None and theirs >> 8 == ours >> 8
        canvas.put(at + shift, (theirs if same else ours).to_bytes(2, order))
        if same:  # otherwise the instruction differs, which the verifier reports
            moved(load.address, load.width, target.address)
    for table in reach.tables:
        for at in range(table.address, table.end, table.width):
            moved(at, table.width, at + shift)
    used = [at for at in range(offset, max(reach.code), 2) if code_map.kind_at(at) == "PAD"]
    for at in used:
        moved(at, 2, at + shift)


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
) -> ShReport:
    """Like `verify_sh_tu`, for an object that has only the functions `compiled` of the file."""
    standins = tuple(f.name for f in tu.functions if f.name not in compiled)
    if not standins or unit.arch != image.arch:
        return verify_sh_tu(unit, image, tu, symbols)
    whole, extra = compose(unit, image, tu, symbols, compiled)
    known = {**{function.name: function.va for function in tu.functions}, **symbols}
    report = verify_sh_tu(whole, image, tu, known, standins=standins)
    moved = tuple(ShIssue(UNMAPPED, tu.va_start, issue.text) for issue in extra)
    return replace(report, issues=(*report.issues, *moved))
