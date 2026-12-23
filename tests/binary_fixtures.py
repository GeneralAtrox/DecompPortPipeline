"""Builders for small object files and images, so the loader tests need no game data."""
from __future__ import annotations

import struct
import zlib
from typing import NamedTuple


class Sec(NamedTuple):
    name: str
    data: bytes
    flags: int
    relocs: tuple = ()  # COFF: (offset, symbol, type); ELF: (offset, symbol, type, addend)
    va: int = 0


class Sym(NamedTuple):
    name: str
    section: int  # 1-based; 0 is undefined
    value: int = 0
    is_function: bool = False
    local: bool = False
    weak_default: int | None = None  # COFF: index of the symbol used if nothing defines this one


COFF_TEXT, COFF_RDATA, COFF_DATA, COFF_COMDAT = 0x60000020, 0x40000040, 0xC0000040, 0x1000
SHF_WRITE, SHF_ALLOC, SHF_EXEC, SHF_RPL_ZLIB = 1, 2, 4, 0x08000000


def coff_object(sections: list[Sec], symbols: list[Sym], big: bool = False) -> bytes:
    """An x86-32 object, optionally in the /bigobj layout. Weak symbols have to come last: each
    takes two rows of the table, so later ones would have another index."""
    header_size, symbol_layout = (56, "<8sIiHBB") if big else (20, "<8sIhHBB")
    position = header_size + 40 * len(sections)
    table, body, strings = b"", b"", b""
    for sec in sections:
        relocs = b"".join(struct.pack("<IIH", *reloc) for reloc in sec.relocs)
        name = sec.name.encode().ljust(8, b"\0")
        at_relocs = position + len(sec.data)
        table += struct.pack(
            "<8sIIIIIIHHI",
            *(name, 0, 0, len(sec.data), position, at_relocs, 0, len(sec.relocs), 0, sec.flags),
        )
        body += sec.data + relocs
        position = at_relocs + len(relocs)
    rows = b""
    for sym in symbols:
        name = struct.pack("<II", 0, 4 + len(strings))
        strings += sym.name.encode() + b"\0"
        kind, storage = 0x20 if sym.is_function else 0, 3 if sym.local else 2
        weak = sym.weak_default is not None
        storage = 105 if weak else storage
        rows += struct.pack(symbol_layout, name, sym.value, sym.section, kind, storage, weak)
        if weak:
            rows += struct.pack("<II", sym.weak_default, 3).ljust(20 if big else 18, b"\0")
    row_count = len(rows) // struct.calcsize(symbol_layout)
    if big:
        class_id = bytes.fromhex("d1baa1c7baeea94baf20faf66aa4dcb8")
        header = struct.pack("<HHHHI16s", 0, 0xFFFF, 2, 0x14C, 0, class_id) + bytes(16)
        header += struct.pack("<III", len(sections), position, row_count)
    else:
        header = struct.pack("<HHIIIHH", 0x14C, len(sections), 0, position, row_count, 0, 0)
    return header + table + body + rows + struct.pack("<I", 4 + len(strings)) + strings


def elf_file(
    sections: list[Sec], symbols: list[Sym], machine=20, kind=1, osabi=0, entry=0, wide=False
) -> bytes:
    """Big-endian for PowerPC, little-endian otherwise. `kind` is e_type: 1 is an object."""
    order = ">" if machine == 20 else "<"
    names, strings = b"\0", b"\0"
    rows = bytes(24 if wide else 16)
    ordered = sorted(symbols, key=lambda sym: not sym.local)
    index = {sym.name: i for i, sym in enumerate(ordered, 1)}
    for sym in ordered:
        info = (0 if sym.local else 0x10) | (2 if sym.is_function else 0)
        if wide:
            fields = (len(strings), info, 0, sym.section, sym.value, 0)
            rows += struct.pack(order + "IBBHQQ", *fields)
        else:
            fields = (len(strings), sym.value, 0, info, 0, sym.section)
            rows += struct.pack(order + "IIIBBH", *fields)
        strings += sym.name.encode() + b"\0"
    symtab = len(sections) + 1
    listed = [(sec.name, 1, sec.flags, sec.va, sec.data, 0, 0) for sec in sections]
    listed.append((".symtab", 2, 0, 0, rows, symtab + 1, 1))
    listed.append((".strtab", 3, 0, 0, strings, 0, 0))
    for target, sec in enumerate(sections, 1):
        if sec.relocs:
            layout, shift = (order + "QQq", 32) if wide else (order + "IIi", 8)
            packed = [
                struct.pack(layout, offset, index[name] << shift | number, addend)
                for offset, name, number, addend in sec.relocs
            ]
            listed.append((f".rela{sec.name}", 4, 0, 0, b"".join(packed), symtab, target))
    listed.append((".shstrtab", 3, 0, 0, b"", 0, 0))
    offsets = []
    for row in listed:
        offsets.append(len(names))
        names += row[0].encode() + b"\0"
    listed[-1] = (*listed[-1][:4], names, 0, 0)

    position = 64 if wide else 52
    header_layout = order + ("IIQQQQIIQQ" if wide else "10I")
    table, body = bytes(struct.calcsize(header_layout)), b""
    for name_at, (_, number, flags, va, data, link, info) in zip(offsets, listed):
        if flags & SHF_RPL_ZLIB:
            data = struct.pack(">I", len(data)) + zlib.compress(data)
        fields = (name_at, number, flags, va, position + len(body), len(data), link, info, 4, 0)
        table += struct.pack(header_layout, *fields)
        body += data
    ident = b"\x7fELF" + bytes([1 + wide, 1 + (order == ">"), 1, osabi]) + bytes(8)
    header = ident + struct.pack(
        order + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"),
        *(kind, machine, 1, entry, 0, position + len(body), 0, position, 0, 0),
        *(64 if wide else 40, len(listed) + 1, len(listed)),
    )
    return header + body + table


def dol_file(code: bytes, data: bytes, va: int = 0x80003100) -> bytes:
    """One text section, one data section, and a .bss range that surrounds the data."""
    data_va = va + len(code) + 0x20
    offsets, addresses, sizes = [0] * 18, [0] * 18, [0] * 18
    offsets[0], addresses[0], sizes[0] = 0x100, va, len(code)
    offsets[7], addresses[7], sizes[7] = 0x100 + len(code), data_va, len(data)
    fields = [*offsets, *addresses, *sizes, data_va - 0x10, 0x100, va]
    return struct.pack(">57I", *fields).ljust(0x100, b"\0") + code + data


def rel_file(code: bytes, relocs: list[tuple[int, int, int, int]], module: int = 7) -> bytes:
    """A version 1 module: section 1 is code at 0x100, section 2 is .bss.

    `relocs` are (offset, type, target section, addend) against the module itself.
    """
    table = struct.pack(">HBBI", 0, 202, 1, 0)
    previous = 0
    for offset, number, section, addend in relocs:
        table += struct.pack(">HBBI", offset - previous, number, section, addend)
        previous = offset
    table += struct.pack(">HBBI", 0, 203, 0, 0)
    at_relocs = 0x100 + len(code)
    header = struct.pack(">12I", module, 0, 0, 3, 0x40, 0, 0, 1, 0x20, at_relocs, 0x58, 8)
    header += bytes([1, 0, 0, 0]) + struct.pack(">3I", 0, 0, 0)
    sections = struct.pack(">6I", 0, 0, 0x100 | 1, len(code), 0, 0x20)
    imports = struct.pack(">II", module, at_relocs)
    return (header + sections + imports).ljust(0x100, b"\0") + code + table


def pe_file(sections: list[Sec], base: int = 0x400000) -> bytes:
    """A linked x86-32 program; the sections' addresses are given in full."""
    position = 0x400
    table, body = b"", b""
    for sec in sections:
        raw = sec.data.ljust(-len(sec.data) % 0x200 + len(sec.data), b"\0")
        table += struct.pack(
            "<8sIIIIIIHHI",
            *(sec.name.encode(), len(sec.data), sec.va - base, len(raw), position),
            *(0, 0, 0, 0, sec.flags),
        )
        body, position = body + raw, position + len(raw)
    optional = struct.pack("<HBBIIIIII", 0x10B, 6, 0, 0x1000, 0, 0, 0x1000, 0x1000, 0x2000)
    optional += struct.pack("<III", base, 0x1000, 0x200) + struct.pack("<6HI", *[4, 0] * 3, 0)
    optional += struct.pack("<IIIHH", 0x100000, 0x400, 0, 3, 0) + bytes(24)
    optional = optional.ljust(92, b"\0")[:92] + struct.pack("<I", 16) + bytes(128)
    coff = struct.pack("<HHIIIHH", 0x14C, len(sections), 0, 0, 0, len(optional), 0x102)
    dos = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40)
    return (dos + b"PE\0\0" + coff + optional + table).ljust(0x400, b"\0") + body


def ar_file(members: list[tuple[str, bytes]]) -> bytes:
    """An archive whose member names all go through the long-name table."""
    names, body = b"", b""
    for name, content in members:
        head = f"/{len(names)}".ljust(16) + " " * 32 + str(len(content)).ljust(10)
        body += head.encode() + b"`\n" + content + b"\n" * (len(content) & 1)
        names += name.encode() + b"/\n"
    names += b"\n" * (len(names) & 1)
    head = "//".ljust(48) + str(len(names)).ljust(10)
    return b"!<arch>\n" + head.encode() + b"`\n" + names + body
