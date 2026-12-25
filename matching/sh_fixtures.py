"""Small SuperH objects made by hand, and the place in a game that each one matches.

The code, the constants and what the game has are all written out here as numbers, so that nothing
is taken from the readers and the verifier that these files test. Three writers put the same kind
of content into Hitachi SYSROF, GNU ELF and SH-COFF, as the compilers of that time did.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Callable, Mapping, NamedTuple

from formats import BinaryImage, ObjectUnit
from formats.elf import parse_elf_object
from formats.flat_image import FlatSpec, parse_flat_image
from formats.sh_coff import parse_sh_coff_object
from formats.sysrof import parse_sysrof_object
from matching.sh_verify import ShFunction, ShReport, ShTu, verify_sh_tu

CODE, RODATA, DATA, BSS = ".text", ".rodata", ".data", ".bss"
TEXT_VA, DATA_VA, BSS_VA = 0x06010000, 0x06010100, 0x06010200
_IMAGE_SIZE = 0x300


class Reloc(NamedTuple):
    """The 32-bit field at `offset` of the code is `name` plus `addend`: a section or a symbol."""

    offset: int
    name: str
    addend: int = 0


class Case(NamedTuple):
    """`base` and each entry of a switch table are offsets into the code."""

    offset: int
    target: int
    base: int


@dataclass(frozen=True)
class Content:
    """What goes into an object. `functions` maps names to offsets, `marks` offsets to kinds,
    `commons` the names of common symbols to their sizes, and `statics` those in `.bss` of an ELF
    file to their offsets and sizes."""

    code: bytes
    functions: Mapping[str, int]
    relocs: tuple[Reloc, ...] = ()
    data: bytes = b""
    bss: int = 0
    cases: tuple[Case, ...] = ()
    marks: tuple[tuple[int, str], ...] = ()
    holes: tuple[tuple[int, int], ...] = ()
    commons: Mapping[str, int] = field(default_factory=dict)
    alignment: int = 4  # of the common symbols, where the format says it
    statics: Mapping[str, tuple[int, int]] = field(default_factory=dict)


@dataclass(frozen=True)
class Fixture:
    content: Content
    write: Callable[[Content], bytes]
    read: Callable[[bytes], ObjectUnit]
    retail: bytes  # the code as the game has it
    tu: ShTu
    symbols: Mapping[str, int] = field(default_factory=dict)

    @property
    def unit(self) -> ObjectUnit:
        return self.read(self.write(self.content))

    @property
    def image(self) -> BinaryImage:
        memory = bytearray(_IMAGE_SIZE)
        memory[: len(self.retail)] = self.retail
        at = DATA_VA - TEXT_VA
        memory[at : at + len(self.content.data)] = self.content.data
        return parse_flat_image(bytes(memory), FlatSpec(TEXT_VA))

    def verify(self, unit: ObjectUnit | None = None, tu: ShTu | None = None) -> ShReport:
        return verify_sh_tu(unit or self.unit, self.image, tu or self.tu, self.symbols)


def words(text: str) -> bytes:
    return bytes.fromhex(text)


def patched(code: bytes, changes: Mapping[int, bytes]) -> bytes:
    """`code` with other bytes at some offsets."""
    content = bytearray(code)
    for offset, value in changes.items():
        if offset < 0 or offset + len(value) > len(content):
            raise ValueError(f"{offset:#x} is outside the code")
        content[offset : offset + len(value)] = value
    return bytes(content)


def _addresses(code: bytes, values: Mapping[int, int]) -> bytes:
    return patched(code, {offset: value.to_bytes(4, "big") for offset, value in values.items()})


# Hitachi SYSROF


def _record(kind: int, body: bytes, is_last: bool = True) -> bytes:
    raw = bytes([kind | 0x80 * is_last, len(body) + 3]) + body
    return raw + bytes([0xFF - sum(raw) & 0xFF])


def _run(kind: int, body: bytes) -> bytes:
    parts = [body[at : at + 200] for at in range(0, len(body), 200)] or [b""]
    return b"".join(_record(kind, part, part is parts[-1]) for part in parts)


def _text(name: str) -> bytes:
    return bytes([len(name)]) + name.encode("ascii")


def _constant(value: int) -> bytes:
    return b"\x03\x04" + (value & 0xFFFFFFFF).to_bytes(4, "big")


def write_sysrof(content: Content) -> bytes:
    sections = [("P", len(content.code), 0x00), ("D", len(content.data), 0x10), ("B", content.bss, 0x10)]
    numbers = {CODE: 0, DATA: 1, BSS: 2}
    externs = sorted({reloc.name for reloc in content.relocs} - set(numbers))
    out = _run(0x00, bytes([0x00, 0x80, 0x00])) + _run(0x04, bytes([0x20]) + bytes(8) + b"\x02SH")
    out += _run(0x08, b"".join(
        b"\x40" + bytes(4) + struct.pack(">IIB", size, 4, kind) + b"\xff\xc0" + _text(name)
        for name, size, kind in sections
    ))  # fmt: skip
    if externs:
        out += _run(0x0C, b"".join(b"\xc0" + _text(f"_{name}") for name in externs))
    out += _run(0x14, b"".join(
        struct.pack(">HBI", 0, 0x20, offset) + _text(f"_{name}")
        for name, offset in content.functions.items()
    ))  # fmt: skip
    out += _run(0x1A, bytes(4)) + _sysrof_blocks(content.code, content.holes)
    fields = b""
    for reloc in content.relocs:
        is_section = reloc.name in numbers
        number = numbers[reloc.name] if is_section else externs.index(reloc.name)
        value = bytes([0x00 if is_section else 0x02]) + number.to_bytes(2, "big")
        value += _constant(reloc.addend) + b"\x20\xff"
        fields += b"\x05" + reloc.offset.to_bytes(4, "big") + bytes([0, 32]) + _sized(value)
    for case in content.cases:  # target - base, both as an address in this section
        value = b"\0\0\0" + _constant(case.target) + b"\x20"
        value += b"\0\0\0" + _constant(case.base) + b"\x20\x21\xff"
        fields += b"\x05" + case.offset.to_bytes(4, "big") + bytes([0, 16]) + _sized(value)
    out += _run(0x20, fields) if fields else b""
    if content.data:
        out += _run(0x1A, struct.pack(">I", 1)) + _sysrof_blocks(content.data, ())
    return out + _record(0x7F, b"")


def _sized(value: bytes) -> bytes:
    return bytes([len(value)]) + value


def _sysrof_blocks(data: bytes, holes: tuple[tuple[int, int], ...]) -> bytes:
    out, at = b"", 0
    for first, stop in [*holes, (len(data), len(data))]:
        for start in range(at, first, 200):
            block = data[start : min(start + 200, first)]
            out += _record(0x1C, b"\x80" + start.to_bytes(4, "big") + _sized(block))
        at = stop
    return out


# GNU ELF and SH-COFF

_ELF_MARKS = {"SWITCH16": 25, "USES": 27, "COUNT": 28, "ALIGN": 29, "CODE": 30, "DATA": 31, "LABEL": 32}


def write_elf(content: Content, endian: str = ">") -> bytes:
    """`.o` of `sh-elf-gcc`: addends are in the relocations, and the fields are zero."""
    strings, symbols, numbers = b"\0", bytes(16), {}

    def symbol(name: str, value: int, size: int, info: int, section: int) -> None:
        nonlocal strings, symbols
        numbers[name] = len(symbols) // 16
        at = len(strings) if info & 15 != 3 else 0
        strings += f"_{name}\0".encode("ascii") if at else b""
        symbols += struct.pack(f"{endian}IIIBBH", at, value, size, info, 0, section)

    for index, name in enumerate((CODE, DATA, BSS), 1):
        symbol(name, 0, 0, 3, index)
    for name, offset in content.functions.items():
        symbol(name, offset, 0, 0x12, 1)
    for name, (offset, size) in content.statics.items():
        symbol(name, offset, size, 0x01, 3)
    for name, size in content.commons.items():
        symbol(name, content.alignment, size, 0x11, 0xFFF2)
    for name in sorted({reloc.name for reloc in content.relocs} - set(numbers)):
        symbol(name, 0, 0, 0x10, 0)
    rows = [(r.offset, numbers[r.name] << 8 | 1, r.addend) for r in content.relocs]
    rows += [(at, 1 << 8 | _ELF_MARKS[kind], 0) for at, kind in content.marks]
    relocs = b"".join(struct.pack(f"{endian}IIi", *row) for row in sorted(rows))
    names = b"\0" + b"\0".join(
        name.encode() for name in (CODE, DATA, BSS, ".rela.text", ".symtab", ".strtab", ".shstrtab")
    ) + b"\0"  # fmt: skip
    parts = [  # name, type, flags, data, size, link, info, entry
        (CODE, 1, 6, content.code, None, 0, 0, 0), (DATA, 1, 3, content.data, None, 0, 0, 0),
        (BSS, 8, 3, b"", content.bss, 0, 0, 0), (".rela.text", 4, 0, relocs, None, 5, 1, 12),
        (".symtab", 2, 0, symbols, None, 6, 4, 16), (".strtab", 3, 0, strings, None, 0, 0, 0),
        (".shstrtab", 3, 0, names, None, 0, 0, 0),
    ]  # fmt: skip
    body, table = b"", bytes(40)
    for name, kind, flags, data, size, link, info, entry in parts:
        body += bytes(-len(body) % 4)
        at = names.index(b"\0" + name.encode() + b"\0") + 1
        size = len(data) if size is None else size
        table += struct.pack(f"{endian}10I", at, kind, flags, 0, 52 + len(body), size, link, info, 4, entry)
        body += data
    body += bytes(-len(body) % 4)
    head = b"\x7fELF\x01" + (b"\x02" if endian == ">" else b"\x01") + b"\x01" + bytes(9)
    head += struct.pack(
        f"{endian}HHIIIIIHHHHHH", 1, 42, 1, 0, 0, 52 + len(body), 0, 52, 0, 0, 40, len(parts) + 1, 7
    )
    return head + body + table


def write_coff(content: Content) -> bytes:
    """`.o` of `sh-coff-gcc`, whose relocations take 16 bytes. The fields hold the addends."""
    entries, strings, numbers = b"", b"", {}

    def symbol(name: str, value: int, section: int, storage: int) -> None:
        nonlocal entries, strings
        numbers[name.removeprefix("_")] = len(entries) // 18
        raw = name.encode("ascii")
        if len(raw) > 8:
            raw, strings = struct.pack(">II", 0, 4 + len(strings)), strings + raw + b"\0"
        entries += struct.pack(">8sIhHBB", raw, value, section, 0, storage, 0)

    sizes = (len(content.code), len(content.data), content.bss)
    data_va = len(content.code)
    for index, (name, va) in enumerate(((CODE, 0), (DATA, data_va), (BSS, data_va + sizes[1])), 1):
        symbol(name, va, index, 3)
    for name, offset in content.functions.items():
        symbol(f"_{name}", offset, 1, 2)
    for name, size in content.commons.items():
        symbol(f"_{name}", size, 0, 2)
    for name in sorted({reloc.name for reloc in content.relocs} - set(numbers)):
        symbol(f"_{name}", 0, 0, 2)
    code = _addresses(content.code, {r.offset: r.addend for r in content.relocs})
    rows = [(r.offset, numbers[r.name], 14) for r in content.relocs]
    rows += [(at, 0xFFFFFFFF, _ELF_MARKS[kind]) for at, kind in content.marks]
    relocs = b"".join(struct.pack(">IIiH2s", at, name, 0, kind, b"SC") for at, name, kind in sorted(rows))
    at = 20 + 3 * 40
    places = (at, at + sizes[0], 0)
    relocs_at = at + sizes[0] + sizes[1]
    out = struct.pack(">HHIIIHH", 0x0500, 3, 0, relocs_at + len(relocs), len(entries) // 18, 0, 0)
    for name, va, size, place, count, flags in zip(
        (CODE, DATA, BSS), (0, data_va, data_va + sizes[1]), sizes, places, (len(rows), 0, 0),
        (0x20, 0x40, 0x80),
    ):  # fmt: skip
        first = relocs_at if count else 0
        out += struct.pack(
            ">8sIIIIIIHHI", name.encode(), va, va, size, place, first, 0, count, 0, flags
        )
    return out + code + content.data + relocs + entries + struct.pack(">I", 4 + len(strings)) + strings


# The four files that must be accepted


def shc_leaf() -> Fixture:
    """SHC: constants of 16 and 32 bits, and addresses in another file, in `D` and in `B`."""
    code = words(
        "D104 D205 9304 9504 D404 D605"  # mov.l/mov.w @(d,pc): &ga, 0x12345, 0x100, 0x12C, &D, &B
        "000B 2122"  # rts; mov.l r2,@r1
        "0100 012C 00000000 00012345 00000000 00000000"
    )
    relocs = (Reloc(0x14, "ga"), Reloc(0x1C, DATA, 4), Reloc(0x20, BSS))
    addresses = {0x14: 0x06050010, 0x1C: DATA_VA + 4, 0x20: BSS_VA}
    content = Content(code, {"leaf": 0}, relocs, words("11223344 55667788"), 8)
    places = {DATA: DATA_VA, BSS: BSS_VA}
    tu = ShTu(TEXT_VA, TEXT_VA + 0x24, (ShFunction("leaf", TEXT_VA),), places, 8, data_size=8)
    symbols = {"ga": 0x06050010, "gb": 0x06050020}
    return Fixture(content, write_sysrof, parse_sysrof_object, _addresses(code, addresses), tu, symbols)


def shc_switch() -> Fixture:
    """SHC with `macsave=1`: a table of six cases, each entry the distance of two labels."""
    code = words(
        "4F02 4F12 E105 3416 8918"  # sts.l mach/macl,@-r15; mov #5,r1; cmp/hi r1,r4; bt default
        "6043 4000 6103 C701 001D 0023 0009"  # mova table,r0; mov.w @(r0,r1),r0; braf r0; nop
        "0000 0000 0000 0000 0000 0000"
        "A00B E00A A009 E00B A007 E00C A005 E00D A003 E00E A001 E00F"  # bra end; mov #n,r0
        "E0FF 0047 001A 4F16 000B 4F06"  # mul.l r4,r0; sts macl,r0; lds.l; rts; lds.l
    )
    cases = tuple(Case(0x18 + 2 * i, 0x24 + 4 * i, 0x18) for i in range(6))
    retail = patched(code, {0x18: words("000C 0010 0014 0018 001C 0020")})
    tu = ShTu(TEXT_VA, TEXT_VA + 0x48, (ShFunction("choose", TEXT_VA),))
    return Fixture(Content(code, {"choose": 0}, cases=cases), write_sysrof, parse_sysrof_object, retail, tu)


def gnu_loop() -> Fixture:
    """GNU C 2.9 in ELF: a frame pointer, a loop that ends in `bf/s`, and hints for relaxation."""
    code = words(
        "2FE6 4F22 6EF3 E200"  # mov.l r14,@-r15; sts.l pr,@-r15; mov r15,r14; mov #0,r2
        "D106 410B 0009"  # loop: mov.l &work,r1; jsr @r1; nop
        "D106 6012 70FF 2008 8FF7 2102"  # mov.l &count,r1; ...; bf/s loop; mov.l r0,@r1
        "D004 6FE3 4F26 000B 6EF6"  # mov.l &table,r0; mov r14,r15; lds.l @r15+,pr; rts; pop
        "00000000 00000000 00000000"
    )
    relocs = (Reloc(0x24, "work"), Reloc(0x28, BSS, 4), Reloc(0x2C, DATA))
    marks = (
        (0, "CODE"), (8, "LABEL"), (0x0A, "USES"), (0x24, "ALIGN"), (0x24, "DATA"), (0x24, "COUNT"),
    )  # fmt: skip
    addresses = {0x24: 0x06050100, 0x28: BSS_VA + 4, 0x2C: DATA_VA}
    content = Content(code, {"loop": 0}, relocs, words("DEADBEEF"), 8, marks=marks)
    places = {DATA: DATA_VA, BSS: BSS_VA}
    tu = ShTu(TEXT_VA, TEXT_VA + 0x30, (ShFunction("loop", TEXT_VA),), places, 8, data_size=4)
    symbols = {"work": 0x06050100, "other": 0x06050200}
    return Fixture(content, write_elf, parse_elf_object, _addresses(code, addresses), tu, symbols)


SHARED_AT, PADDING_AT = 0x18, 0x0A


def coff_pair() -> Fixture:
    """SH-COFF: two functions that share a constant behind the second, and zeros between them."""
    code = words(
        "D105 D206 341C 000B 2242 0000"  # fn_1: mov.l shared,r1; mov.l &g,r2; add; rts; mov.l r4,@r2
        "D102 D304 314C 000B 2312 0000"  # fn_2: mov.l shared,r1; mov.l &h,r3; add; rts; mov.l r1,@r3
        "13572468 00000000 00000000"
    )
    relocs = (Reloc(0x1C, "g_first"), Reloc(0x20, "h"))
    marks = ((0, "CODE"), (0x18, "DATA"))
    addresses = {0x1C: 0x06050300, 0x20: 0x06050400}
    content = Content(code, {"fn_1": 0, "fn_2": 0x0C}, relocs, marks=marks)
    functions = (ShFunction("fn_1", TEXT_VA), ShFunction("fn_2", TEXT_VA + 0x0C))
    tu = ShTu(TEXT_VA, TEXT_VA + 0x24, functions)
    symbols = {"g_first": 0x06050300, "h": 0x06050400}
    return Fixture(content, write_coff, parse_sh_coff_object, _addresses(code, addresses), tu, symbols)


def coff_first_alone(shared: int = 0x13572468) -> ObjectUnit:
    """Only `fn_1`, compiled before `fn_2` is written: its constants are right behind it."""
    code = words("D102 D203 341C 000B 2242 0000") + shared.to_bytes(4, "big") + bytes(4)
    marks = ((0, "CODE"), (0x0C, "DATA"))
    content = Content(code, {"fn_1": 0}, (Reloc(0x10, "g_first"),), marks=marks)
    return parse_sh_coff_object(write_coff(content))
