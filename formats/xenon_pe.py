"""Xbox 360 programs once they are unpacked from their .xex, and DLLs straight from the linker.

An unpacked program lies as it does in memory and its addresses are already those it runs at, but
its header may still give the address that it was first linked for. Relocation records may be
stripped or overwritten, so nothing here depends on them.
"""
from __future__ import annotations

import bisect
import itertools
import json
import struct
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Iterable, Iterator, Mapping

from core.cleanroom import assert_clean_room_path
from formats.base import BinaryImage, FormatError, SectionView, SymbolDef, take
from formats.coff_ppc import ARCH, MACHINE
from formats.xenon_names import is_placeholder
from formats.xenon_pdata import PdataTable, millicode_symbols, parse_pdata

LOAD_BASE = 0x82000000  # where every title runs
_USER_SPACE = 0x80000000  # no program runs below this
_MAX_IMAGE = 1 << 29
_CODE, _DISCARDABLE, _EXECUTE, _WRITE = 0x20, 0x02000000, 0x20000000, 0x80000000
_PDATA, _RELOC = ".pdata", ".reloc"


@dataclass(frozen=True, eq=False)
class XenonImage(BinaryImage):
    """A linked Xbox 360 program with its unwind table."""

    header_base: int = 0  # what the PE header says, which can be out of date
    effective_image_base: int = 0
    pdata: PdataTable = field(default_factory=PdataTable)
    millicode: Mapping[str, int] = field(default_factory=dict)
    zero_fill: tuple[tuple[int, int], ...] = ()  # [start, end) VAs omitted by Basic XEX storage

    def read_code(self, va: int, size: int) -> bytes:
        """The stored bytes of a function. Ordinary memory reads can include zero fill."""
        section = self.section_at(va, size)
        offset = va - section.va
        if not section.executable or offset + size > len(section.data):
            raise FormatError(f"no complete executable bytes at {va:#x}+{size:#x}")
        if any(begin < va + size and va < end for begin, end in self.zero_fill):
            raise FormatError(f"XEX zero fill inside code at {va:#x}+{size:#x}")
        return section.data[offset : offset + size]

    @cached_property
    def millicode_names(self) -> dict[int, str]:
        return {va: name for name, va in self.millicode.items()}

    def is_executable(self, va: int) -> bool:
        return any(s.executable and s.va <= va < s.va + s.size for s in self.sections)


@dataclass(frozen=True)
class _Header:
    base: int
    entry: int
    sections: tuple[tuple[str, int, int, int, int, int], ...]  # name rva size raw_size raw flags

    @property
    def file_end(self) -> int:
        """Where the last section ends if the sections lie at their file offsets."""
        return max((raw + raw_size for *_, raw_size, raw, _ in self.sections), default=0)


def _read_header(data: bytes) -> _Header:
    if take(data, 0, 2, "PE header") != b"MZ":
        raise FormatError("the program does not start with a PE header")
    (at,) = struct.unpack("<I", take(data, 0x3C, 4, "PE header offset"))
    head = take(data, at, 24, "PE header")
    signature, machine, count, optional = struct.unpack("<4sHH12xH2x", head)
    if signature != b"PE\0\0" or machine != MACHINE:
        raise FormatError(f"the program is not an Xbox 360 PowerPC PE (machine {machine:#06x})")
    entry = base = 0
    if optional >= 32:
        entry, base = struct.unpack("<I8xI", take(data, at + 40, 16, "PE optional header"))
    table = take(data, at + 24 + optional, 40 * count, "PE section table")
    sections = []
    for name, size, rva, raw_size, raw, _, _, _, _, flags in struct.iter_unpack("<8s6I2HI", table):
        label = name.rstrip(b"\0").decode("utf-8", "surrogateescape")
        if size > _MAX_IMAGE or raw_size > _MAX_IMAGE:
            raise FormatError(f"section {label} is larger than any real program")
        sections.append((label, rva, size or raw_size, raw_size, raw, flags))
    return _Header(base, entry, tuple(sections))


def _sections(data: bytes, header: _Header, base: int, in_memory: bool) -> tuple[SectionView, ...]:
    sections = []
    for index, (name, rva, size, raw_size, raw, flags) in enumerate(header.sections, 1):
        start = rva if in_memory else raw
        executable = bool(flags & (_CODE | _EXECUTE))
        extent = size if in_memory and not executable else min(size, raw_size)
        content = data[start : start + extent]
        if start > len(data) or len(content) < min(size, raw_size):
            if not flags & _DISCARDABLE:
                raise FormatError(f"section {name} is outside the program")
            size = len(content)  # a dump may end inside data that is of no use once loaded
        sections.append(
            SectionView(
                index=index,
                name=name,
                va=base + rva,
                size=size,
                file_offset=start,
                data=content,
                executable=executable,
                readonly=not flags & _WRITE,
                bss=not content,
            )
        )
    return tuple(sections)


def _unwind_table(sections: tuple[SectionView, ...]) -> PdataTable:
    found = [section for section in sections if section.name == _PDATA]
    return parse_pdata(found[0].data) if found else PdataTable()


def _fits(table: PdataTable, sections: tuple[SectionView, ...]) -> bool:
    """Whether the first and last function of the unwind table are in code."""
    code = [section for section in sections if section.executable]
    return all(
        any(section.va <= va < section.va + section.size for section in code)
        for va in (table.begins[0], table.begins[-1])
    )


def parse_xenon_pe(
    data: bytes,
    binary_id: str = "",
    build_id: str = "",
    *,
    format_name: str = "pe",
    image_base: int | None = None,
    entry_point: int | None = None,
) -> XenonImage:
    """`image_base` is the address that the .xex gives, where there is one; such a program always
    lies as in memory. Otherwise the unwind table shows both the address and the layout."""
    header = _read_header(data)
    if image_base is not None:
        bases, layouts = [image_base], [True]
    else:
        bases = [header.base] if header.base >= _USER_SPACE else [header.base, LOAD_BASE]
        # A linker's file ends with its last section. A dump is longer, or it was cut short.
        unpacked = not 0 <= len(data) - header.file_end < 0x1000
        layouts = [unpacked, not unpacked]
    images, problem = [], ""
    for in_memory, base in itertools.product(layouts, bases):
        try:
            sections = _sections(data, header, base, in_memory)
            table = _unwind_table(sections)
            if len(table) and not _fits(table, sections):
                raise FormatError(f".pdata lists functions outside the code at {base:#x}")
        except FormatError as error:
            problem = problem or str(error)
            continue
        entry = entry_point or (base + header.entry if header.entry else None)
        images.append(
            _image(sections, table, header.base, base, (format_name, entry, build_id, binary_id))
        )
        if images[-1].millicode or not table.sleds:
            break  # the save routines are where the unwind table says: this is how it lies
    if not images:
        raise FormatError(problem)
    return next((image for image in images if image.millicode), images[0])


def _image(
    sections: tuple[SectionView, ...],
    table: PdataTable,
    header_base: int,
    base: int,
    about: tuple[str, int | None, str, str],
) -> XenonImage:
    format_name, entry_point, build_id, binary_id = about
    image = XenonImage(
        format_name=format_name,
        arch=ARCH,
        endianness="big",
        sections=sections,
        entry_point=entry_point,
        build_id=build_id,
        binary_id=binary_id,
        header_base=header_base,
        effective_image_base=base,
        pdata=table,
    )
    millicode = millicode_symbols(table, image.read_va) if len(table) else {}
    symbols = tuple(_millicode_symbol(image, name, va) for name, va in millicode.items())
    return XenonImage(**{**vars(image), "millicode": millicode, "symbols": symbols})


def _millicode_symbol(image: XenonImage, name: str, va: int) -> SymbolDef:
    section = image.section_at(va)
    offset, size = va - section.va, 8 if "vmx" in name else 4
    return SymbolDef(name, section.name, section.index, offset, va, size, "external", True)


HIGH_ADJUSTED, LOW, WORD = "ha16", "lo16", "word"
_RELOC_FIELDS = {2: LOW, 3: WORD, 4: HIGH_ADJUSTED}


def base_relocations(image: XenonImage) -> Iterator[tuple[int, str, int]]:
    """(address, kind of field, lower half) of every absolute address in a DLL fresh from the
    linker. Only a high half comes with its lower half, which it was adjusted for."""
    found = [section for section in image.sections if section.name == _RELOC]
    table, position = found[0].data if found else b"", 0
    while position + 8 <= len(table):
        page, size = struct.unpack_from("<II", table, position)
        if size < 8:
            break  # the rest is padding
        rows = struct.unpack(f"<{(size - 8) // 2}H", take(table, position + 8, size - 8, "relocations"))
        position, index = position + size, 0
        while index < len(rows):
            number, va = rows[index] >> 12, image.effective_image_base + page + (rows[index] & 0xFFF)
            low = rows[index + 1] if number == 4 and index + 1 < len(rows) else 0
            index += 2 if number == 4 else 1
            if number == 0:
                continue
            if number not in _RELOC_FIELDS:
                raise FormatError(f"base relocation of unknown type {number} at {va:#x}")
            yield va, _RELOC_FIELDS[number], low


class BaseRelocationIndex:
    """Keep byte addresses for data, but allow just one field per instruction in code."""

    def __init__(self, rows: Iterable[tuple[int, str, int]]) -> None:
        self.by_address: dict[int, tuple[str, int]] = {}
        for va, kind, low in rows:
            if va in self.by_address:
                raise FormatError(f"duplicate base relocation at {va:#x}")
            self.by_address[va] = kind, low
        self._addresses = sorted(self.by_address)

    def instructions(self, start: int, end: int) -> dict[int, tuple[str, int]]:
        first = bisect.bisect_left(self._addresses, start)
        after = bisect.bisect_left(self._addresses, end)
        fields = {}
        for va in self._addresses[first:after]:
            kind, low = self.by_address[va]
            # Linkers can mark a split address at the word or at its low half.
            within = (va - start) % 4
            word = va - within
            if within not in (0, 2) or (within and kind == WORD) or word + 4 > end:
                raise FormatError(f"invalid {kind} relocation at {va:#x} in code")
            if word in fields:
                raise FormatError(f"multiple base relocations in instruction at {word:#x}")
            fields[word] = kind, low
        return fields


@dataclass(frozen=True)
class SymbolOverlay:
    """What a project knows about a program that has no symbols of its own."""

    names: Mapping[str, int] = field(default_factory=dict)
    functions: Mapping[int, int] = field(default_factory=dict)  # address: size, 0 if not known
    labels: Mapping[int, str] = field(default_factory=dict)  # names as in the source, where that is all
    shared: Mapping[str, frozenset[int]] = field(default_factory=dict)  # names with several addresses

    @cached_property
    def names_at(self) -> Mapping[int, tuple[str, ...]]:
        """The names by address. It is kept here because a project has a great many names, and every
        function that is judged asks for them."""
        found: dict[int, tuple[str, ...]] = {}
        for name, va in self.names.items():
            found[va] = (*found[va], name) if va in found else (name,)
        return found

    @cached_property
    def places(self) -> list[int]:
        return sorted(self.names_at)

    @cached_property
    def shared_at(self) -> Mapping[int, frozenset[str]]:
        found: dict[int, set[str]] = {}
        for name, places in self.shared.items():
            for va in places:
                found.setdefault(va, set()).add(name)
        return {va: frozenset(names) for va, names in found.items()}


def _address(value: object) -> int:
    return value if isinstance(value, int) else int(str(value), 16)


def read_overlays(paths: Iterable[str | Path]) -> SymbolOverlay:
    """Merge the symbol files of a project: names.json (by address, with the public names),
    vtables.json, catalog.json (functions without names), or a plain {name: address}.

    A name with two addresses does not say where it is, and is kept apart in `shared`.
    """
    names: dict[str, set[int]] = {}
    functions: dict[int, int] = {}
    labels: dict[int, str] = {}

    def add(name: str, va: int) -> None:
        names.setdefault(name, set()).add(va)

    for path in paths:
        source = assert_clean_room_path(path)
        try:
            document = json.loads(source.read_text(encoding="utf-8"))
            if isinstance(document, list):
                for row in document:
                    add(f"??_7{row['class']}@@6B@", _address(row["table"]))
            elif isinstance(document.get("functions"), list):
                for row in document["functions"]:
                    functions[_address(row["addr"])] = int(row.get("bytes") or 0)
            else:
                for key, value in document.items():
                    if not isinstance(value, dict):
                        add(key, _address(value))
                        continue
                    va = _address(key)
                    functions.setdefault(va, int(value.get("size") or 0))
                    for name in value.get("public") or ():
                        add(name, va)
                    if value.get("name") and all(map(is_placeholder, value.get("public") or ())):
                        labels[va] = str(value["name"])
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            raise FormatError(f"{source}: not a symbol file that is understood: {error!r}") from error
    return SymbolOverlay(
        {name: min(places) for name, places in names.items() if len(places) == 1}, functions, labels,
        {name: frozenset(places) for name, places in names.items() if len(places) > 1},
    )  # fmt: skip
