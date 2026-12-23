"""Mach-O programs and libraries, thin or universal; PEF is in `formats.apple_pef`.

Object files (MH_OBJECT) are refused: their relocations are not read yet, and a slice without
them would compare as if it had none.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

from formats.apple_pef import is_pef as is_pef, parse_pef as parse_pef, read_pef as read_pef
from formats.base import BinaryImage, FormatError, SectionView, SymbolDef, c_string, take
from formats.object_unit import with_sizes

_THIN = {
    b"\xfe\xed\xfa\xce": (">", False),
    b"\xce\xfa\xed\xfe": ("<", False),
    b"\xfe\xed\xfa\xcf": (">", True),
    b"\xcf\xfa\xed\xfe": ("<", True),
}
_FAT = {b"\xca\xfe\xba\xbe": False, b"\xca\xfe\xba\xbf": True}
_MAX_SLICES = 32  # a Java class file shares the magic and has its version, 45 or more, here
_ARCHS = {
    7: "x86_32",
    0x01000007: "x86_64",
    12: "arm_32_le",
    0x0100000C: "arm_64_le",
    18: "ppc_32_be",
    0x01000012: "ppc_64_be",
}
_MH_OBJECT = 1
_SEGMENT, _SYMTAB, _UNIXTHREAD, _SEGMENT_64 = 0x1, 0x2, 0x5, 0x19
_ENCRYPTION, _ENCRYPTION_64, _MAIN = 0x21, 0x2C, 0x80000028
_ZEROFILL_TYPES = (0x1, 0xC, 0x12)
_CODE_ATTRIBUTES = 0x80000000 | 0x400
# LC_UNIXTHREAD: cputype -> (thread flavor, byte offset of the program counter, its size)
_THREAD_PC = {
    7: (1, 40, 4),
    0x01000007: (4, 128, 8),
    12: (1, 60, 4),
    0x0100000C: (6, 256, 8),
    18: (1, 0, 4),
    0x01000012: (5, 0, 8),
}


@dataclass(frozen=True, slots=True)
class FatSlice:
    arch: str  # `cpu_<type>` for a processor with no name here
    cputype: int
    cpusubtype: int
    offset: int
    size: int


def is_macho(data: bytes) -> bool:
    if data[:4] in _THIN:
        return True
    return data[:4] in _FAT and len(data) >= 8 and int.from_bytes(data[4:8], "big") <= _MAX_SLICES


def fat_slices(data: bytes) -> list[FatSlice]:
    """The members of a universal file, each checked to lie after the table and inside it."""
    magic = take(data, 0, 8, "universal header")[:4]
    if magic not in _FAT:
        raise FormatError("not a universal Mach-O file")
    wide = _FAT[magic]
    count = int.from_bytes(data[4:8], "big")
    if not 0 < count <= _MAX_SLICES:
        raise FormatError(f"universal file claims {count} architectures")
    layout = struct.Struct(">IIQQII" if wide else ">5I")
    table = take(data, 8, count * layout.size, "architecture table")
    slices = []
    for row in layout.iter_unpack(table):
        cputype, subtype, offset, size = row[:4]
        if offset < 8 + len(table):
            raise FormatError(f"universal member at {offset:#x} overlaps the table")
        take(data, offset, size, "universal member")
        arch = _ARCHS.get(cputype, f"cpu_{cputype:#x}")
        slices.append(FatSlice(arch, cputype, subtype, offset, size))
    ordered = sorted(slices, key=lambda item: item.offset)
    if any(a.offset + a.size > b.offset for a, b in zip(ordered, ordered[1:])):
        raise FormatError("universal members overlap")
    return slices


def parse_macho(
    data: bytes, binary_id: str = "", build_id: str = "", arch: str | None = None
) -> BinaryImage:
    """A linked Mach-O. From a universal file take `arch`, or else the largest supported member."""
    if data[:4] in _FAT:
        slices = fat_slices(data)
        wanted = [s for s in slices if (s.arch == arch if arch else s.cputype in _ARCHS)]
        if not wanted:
            found = ", ".join(s.arch for s in slices)
            raise FormatError(f"no member for {arch or 'a supported processor'}; it holds {found}")
        chosen = max(wanted, key=lambda item: item.size)
        data = data[chosen.offset : chosen.offset + chosen.size]
    image = _Thin(data).image(binary_id, build_id)
    if arch and image.arch != arch:
        raise FormatError(f"this file is {image.arch}, not {arch}")
    return image


class _Thin:
    def __init__(self, data: bytes) -> None:
        if data[:4] not in _THIN:
            raise FormatError("not a Mach-O file")
        self.data = data
        self.endian, self.wide = _THIN[data[:4]]
        header = self.unpack("7I", 0, "Mach-O header")
        self.cputype, filetype, count, length = header[1], header[3], header[4], header[5]
        if self.cputype not in _ARCHS:
            raise FormatError(f"Mach-O processor {self.cputype:#x} is not supported")
        if self.wide != bool(self.cputype & 0x01000000):
            raise FormatError("Mach-O word size does not match its processor")
        if filetype == _MH_OBJECT:
            raise FormatError("Mach-O object files are not supported yet")
        start = 32 if self.wide else 28
        take(data, start, length, "load commands")
        self.commands: list[tuple[int, int, int]] = []  # (command, offset, size)
        position = start
        for _ in range(count):
            command, size = self.unpack("II", position, "load command")
            if size < 8 or position + size > start + length:
                raise FormatError(f"load command at {position:#x} has size {size:#x}")
            self.commands.append((command, position, size))
            position += size

    def unpack(self, layout: str, offset: int, what: str) -> tuple:
        full = self.endian + layout
        return struct.unpack(full, take(self.data, offset, struct.calcsize(full), what))

    def image(self, binary_id: str, build_id: str) -> BinaryImage:
        sections: dict[int, SectionView] = {}
        text_base, tables, entry_offset, entry = None, [], None, None
        for command, position, size in self.commands:
            if command == (_SEGMENT_64 if self.wide else _SEGMENT):
                name, va = self._segment(position, size, sections)
                text_base = va if name == "__TEXT" else text_base
            elif command == _SYMTAB:
                tables.append(self.unpack("4I", position + 8, "symbol table command"))
            elif command == _MAIN:
                (entry_offset,) = self.unpack("Q", position + 8, "entry command")
            elif command == _UNIXTHREAD:
                entry = self._thread_entry(position, size)
            elif command in (_ENCRYPTION, _ENCRYPTION_64):
                if self.unpack("3I", position + 8, "encryption command")[2]:
                    raise FormatError("the program is encrypted")
        if entry_offset is not None and text_base is not None:
            entry = text_base + entry_offset
        symbols = {}
        for table in tables[:1]:
            symbols = with_sizes(self._symbols(*table, sections), sections, trim_padding=False)
        arch = _ARCHS[self.cputype]
        return BinaryImage(
            format_name="macho",
            arch=arch,
            endianness="big" if self.endian == ">" else "little",
            sections=tuple(sections.values()),
            entry_point=entry,
            symbols=tuple(symbols.values()),
            build_id=build_id,
            binary_id=binary_id,
        )

    def _segment(
        self, position: int, size: int, sections: dict[int, SectionView]
    ) -> tuple[str, int]:
        """Add one segment's sections, numbered from 1 across the file as symbols count them."""
        word = "Q" if self.wide else "I"
        fields = self.unpack(f"16s4{word}4I", position + 8, "segment command")
        segment, va, protection, count = fields[0], fields[1], fields[6], fields[7]
        head, step = (72, 80) if self.wide else (56, 68)
        if head + count * step > size:
            raise FormatError(f"segment claims {count} sections")
        layout = f"16s16s2{word}5I"
        for index in range(count):
            name, owner, start, length, offset, _, _, _, flags = self.unpack(
                layout, position + head + index * step, "section header"
            )
            zerofill = flags & 0xFF in _ZEROFILL_TYPES
            label = f"{_text(owner)},{_text(name)}"
            content = b"" if zerofill else take(self.data, offset, length, f"section {label}")
            number = len(sections) + 1
            sections[number] = SectionView(
                index=number,
                name=label,
                va=start,
                size=length,
                file_offset=0 if zerofill else offset,
                data=content,
                executable=bool(flags & _CODE_ATTRIBUTES),
                readonly=not protection & 2,
                bss=zerofill,
            )
        return _text(segment), va

    def _thread_entry(self, position: int, size: int) -> int | None:
        flavor, at, width = _THREAD_PC[self.cputype]
        state = position + 16
        found, _ = self.unpack("II", position + 8, "thread command")
        if found != flavor or 16 + at + width > size:
            return None
        return self.unpack("Q" if width == 8 else "I", state + at, "thread state")[0]

    def _symbols(
        self, offset: int, count: int, strings: int, length: int, sections: dict[int, SectionView]
    ) -> dict[int, SymbolDef]:
        """Symbols by index, without the STABS debugging entries."""
        layout = struct.Struct(self.endian + ("IBBHQ" if self.wide else "IBBHI"))
        table = take(self.data, offset, count * layout.size, "symbol table")
        names = take(self.data, strings, length, "string table")
        symbols = {}
        for index, (name_at, kind, number, desc, value) in enumerate(layout.iter_unpack(table)):
            if kind & 0xE0 or not name_at:
                continue
            name = c_string(names, name_at, "symbol name")
            public, kind = bool(kind & 1), kind & 0x0E
            section = sections.get(number) if kind == 0x0E else None
            if kind == 0x0E and section is None:
                raise FormatError(f"symbol {name} is in section {number}, which does not exist")
            if section:
                at = value - section.va
                if not 0 <= at <= section.size:
                    continue  # linker markers such as __mh_execute_header lie before the code
                symbols[index] = SymbolDef(
                    name, section.name, number, at, value, 0,
                    "external" if public else "static",
                    is_function=section.executable, is_weak=bool(desc & 0x80),
                )  # fmt: skip
            else:
                storage = "absolute" if kind == 0x02 else "common" if value else "undefined"
                extent = value if storage == "common" else 0
                address = value if storage == "absolute" else 0
                symbols[index] = SymbolDef(
                    name, None, None, address, address, extent, storage,
                    is_weak=bool(desc & 0x40),
                )  # fmt: skip
        return symbols


def _text(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("utf-8", "surrogateescape")
