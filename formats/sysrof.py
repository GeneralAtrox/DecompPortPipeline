"""Hitachi SYSROF objects, as SHC and asmsh write them, read without `elfcnv.exe`: that tool stops at
relocations that subtract, and marks big-endian SH-2 objects as little-endian.

A file is a sequence of records: a kind, a size that counts the whole record, a body, and a byte that
brings the sum to 0xFF. Records of one kind form a run, and bit 0x80 marks its last one. Data
records stand alone. A relocation gives the bits it writes and an expression in postfix notation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterator, NamedTuple

from core.schema import RelocSite
from formats.base import FormatError, SectionView, SymbolDef
from formats.object_unit import with_sizes, with_unique_names
from formats.sh_unit import Mark, ShObjectUnit, c_names, damage_is_format_error, holds_data, signed

_LAST, _HEADER, _UNIT, _MODULE = 0x80, 0x00, 0x04, 0x06
_SECTION, _EXTERNS, _EXPORTS, _SELECT, _DATA, _RELOC, _END = 0x08, 0x0C, 0x14, 0x1A, 0x1C, 0x20, 0x7F
_DEBUG = range(0x30, 0x50)
_LITTLE = 0x08  # in the first byte of the unit's header
_IS_DATA = 0x10  # in a section's attributes
_DATA_ONCE, _DATA_REPEATED = 0x80, 0xC0
# Sections by the names that SHC gives them: (usual name, read-only, zero-filled)
_KNOWN = {
    "P": (".text", True, False), "C": (".rodata", True, False),
    "D": (".data", False, False), "B": (".bss", False, True),
}  # fmt: skip
_MAX_SECTION, _MAX_CODE = 1 << 24, 1 << 21  # more than any file for these machines has

_OP_SEC_REF, _OP_EXT_REF, _OP_CONST, _OP_SIZEOF, _OP_STARTOF = 0x00, 0x02, 0x03, 0x04, 0x05
_OP_ADD, _OP_SUB, _OP_MUL, _OP_NEG, _OP_SHIFT, _OP_CHECK = 0x20, 0x21, 0x22, 0x24, 0x25, 0x28
_OP_END = 0xFF


def is_sysrof(data: bytes) -> bool:
    return len(data) > 3 and data[0] == _LAST | _HEADER and _is_record(data, 0)


def _is_record(data: bytes, at: int) -> bool:
    size = data[at + 1] if at + 1 < len(data) else 0
    return size >= 3 and at + size <= len(data) and sum(data[at : at + size]) & 0xFF == 0xFF


def _runs(data: bytes) -> Iterator[tuple[int, bytes]]:
    at, kind, body = 0, None, bytearray()
    while at < len(data):
        if not _is_record(data, at):
            raise FormatError(f"SYSROF record at {at:#x} is cut short or fails its checksum")
        tag, size = data[at], data[at + 1]
        this = tag & ~_LAST
        if kind not in (None, this):
            raise FormatError(f"SYSROF record at {at:#x} interrupts a run of kind {kind:#x}")
        kind = this
        body += data[at + 2 : at + size - 1]
        at += size
        if kind == _END:
            if at != len(data):
                raise FormatError(f"SYSROF data goes on behind its end at {at:#x}")
            return
        if tag & _LAST or kind == _DATA:
            yield kind, bytes(body)
            kind, body = None, bytearray()
    raise FormatError("SYSROF file has no end record")


class _Reader:
    def __init__(self, body: bytes) -> None:
        self.body, self.at = body, 0

    def take(self, size: int) -> bytes:
        if self.at + size > len(self.body):
            raise FormatError("SYSROF entry is cut short")
        self.at += size
        return self.body[self.at - size : self.at]

    def number(self, size: int) -> int:
        return int.from_bytes(self.take(size), "big")

    def text(self) -> str:
        return self.take(self.number(1)).decode("latin-1")

    @property
    def more(self) -> bool:
        return self.at < len(self.body)


@dataclass
class _Section:
    name: str
    size: int
    is_code: bool
    alignment: int
    data: bytearray = field(default_factory=bytearray)
    written: list[tuple[int, int]] = field(default_factory=list)

    def write(self, offset: int, block: bytes) -> None:
        end = offset + len(block)
        if end > self.size:
            raise FormatError(f"SYSROF data at {offset:#x}+{len(block):#x} is outside {self.name}")
        if any(offset < stop and start < end for start, stop in self.written):
            raise FormatError(f"SYSROF data at {offset:#x} in {self.name} is given twice")
        self.data[offset:end] = block
        self.written.append((offset, end))

    def holes(self) -> tuple[tuple[int, int], ...]:
        found, at = [], 0
        for start, stop in [*sorted(self.written), (self.size, self.size)]:
            if start > at:
                found.append((at, start))
            at = stop
        return tuple(found)


class Value(NamedTuple):
    """`constant` plus the addresses in `terms`, each with its factor, and then shifted right. A
    term is ("sec", section number) or ("ext", number of the external name)."""

    constant: int
    terms: dict[tuple[str, int], int]
    shift: int = 0
    subtracts: bool = False


def _combine(left: Value, right: Value, sign: int) -> Value:
    if left.shift or right.shift:
        raise FormatError("SYSROF expression goes on after a shift")
    terms = dict(left.terms)
    for term, factor in right.terms.items():
        terms[term] = terms.get(term, 0) + sign * factor
    subtracts = left.subtracts or right.subtracts or sign < 0
    kept = {term: factor for term, factor in terms.items() if factor}
    return Value(left.constant + sign * right.constant, kept, 0, subtracts)


def evaluate(expression: bytes, sizes: list[int]) -> Value:
    """A postfix expression up to its end mark; `sizes` are those of the sections, by number."""
    reader, stack = _Reader(expression), []

    def pop() -> Value:
        if not stack:
            raise FormatError("SYSROF expression lacks an operand")
        return stack.pop()

    while (op := reader.number(1)) != _OP_END:
        if op in (_OP_SEC_REF, _OP_STARTOF, _OP_EXT_REF):
            stack.append(Value(0, {("ext" if op == _OP_EXT_REF else "sec", reader.number(2)): 1}))
        elif op == _OP_CONST:
            stack.append(Value(reader.number(reader.number(1)), {}))
        elif op == _OP_SIZEOF:
            index = reader.number(2)
            if index >= len(sizes):
                raise FormatError(f"SYSROF expression takes the size of the missing section {index}")
            stack.append(Value(sizes[index], {}))
        elif op in (_OP_ADD, _OP_SUB):
            right, left = pop(), pop()
            stack.append(_combine(left, right, 1 if op == _OP_ADD else -1))
        elif op == _OP_NEG:
            stack.append(_combine(Value(0, {}), pop(), -1))
        elif op == _OP_MUL:
            right, left = pop(), pop()
            if right.terms or left.terms:
                raise FormatError("SYSROF expression multiplies an address")
            stack.append(Value(left.constant * right.constant, {}))
        elif op == _OP_SHIFT:
            reader.take(reader.number(1))  # not the count, which is always one: 0, 1 and 0x30 occur
            value = pop()
            stack.append(value._replace(shift=value.shift + 1))
        elif op != _OP_CHECK:  # which only lets the linker check the value
            raise FormatError(f"SYSROF expression has the unknown operator {op:#x}")
    if len(stack) != 1 or reader.more:
        raise FormatError("SYSROF expression does not come to one value")
    return stack[0]


class _Object:
    def __init__(self, data: bytes) -> None:
        self.sections: list[_Section] = []
        self.externs: list[str] = []
        self.exports: list[tuple[int, int, str]] = []
        self.little: bool | None = None
        self.fields: list[tuple[int, int, bool, list[tuple[int, int]], bytes]] = []
        current: int | None = None
        for kind, body in _runs(data):
            reader = _Reader(body)
            if kind == _UNIT:
                if not body:
                    raise FormatError("SYSROF unit header is empty")
                self.little = bool(body[0] & _LITTLE)
                if not body.endswith(b"\x02SH"):
                    raise FormatError("SYSROF object is not for a SuperH processor")
            elif kind == _SECTION:
                while reader.more:
                    self._section(reader)
            elif kind == _EXTERNS:
                while reader.more:
                    if reader.number(1) != 0xC0:
                        raise FormatError("SYSROF external reference of an unknown kind")
                    self.externs.append(reader.text())
            elif kind == _EXPORTS:
                while reader.more:
                    self.exports.append(self._export(reader))
            elif kind == _SELECT:
                current = reader.number(4)
                self._at(current)
            elif kind == _DATA:
                self._data(self._at(current), reader)
            elif kind == _RELOC:
                self._at(current)
                while reader.more:
                    self.fields.append((current, *self._field(reader)))
            elif kind not in (_HEADER, _MODULE) and kind not in _DEBUG:
                raise FormatError(f"SYSROF record of the unknown kind {kind:#x}")
        if self.little is None or not self.sections:
            raise FormatError("SYSROF object has no unit header or no section")

    def _at(self, index: int | None) -> _Section:
        if index is None or index >= len(self.sections):
            raise FormatError(f"SYSROF object has no section {index}")
        return self.sections[index]

    def _section(self, reader: _Reader) -> None:
        reader.take(5)
        size, alignment, attributes = reader.number(4), reader.number(4), reader.number(1)
        reader.take(2)
        name = reader.text()
        limit = _MAX_SECTION if attributes & _IS_DATA else _MAX_CODE
        if size > limit or not alignment or alignment & alignment - 1:
            raise FormatError(f"SYSROF section {name} has the size {size} and alignment {alignment}")
        if any(section.name == name for section in self.sections):
            raise FormatError(f"SYSROF section {name} is there twice")
        self.sections.append(_Section(name, size, not attributes & _IS_DATA, alignment, bytearray(size)))

    def _export(self, reader: _Reader) -> tuple[int, int, str]:
        index, attributes, offset, name = reader.number(2), reader.number(1), reader.number(4), reader.text()
        if attributes & 0x40 or offset > self._at(index).size:
            raise FormatError(f"SYSROF symbol {name} is absolute or outside its section")
        return index, offset, name

    @staticmethod
    def _data(section: _Section, reader: _Reader) -> None:
        tag, offset = reader.number(1), reader.number(4)
        if tag not in (_DATA_ONCE, _DATA_REPEATED):
            raise FormatError(f"SYSROF data of the unknown kind {tag:#x}")
        repeat = reader.number(4) if tag == _DATA_REPEATED else 1
        block = reader.take(reader.number(1))
        if repeat * len(block) > section.size:
            raise FormatError(f"SYSROF data at {offset:#x} is longer than {section.name}")
        section.write(offset, block * repeat)

    @staticmethod
    def _field(reader: _Reader) -> tuple[int, bool, list[tuple[int, int]], bytes]:
        tag = reader.number(1)
        if tag & 0x0E != 0x04 or tag >> 4 not in (0, 1, 3):
            raise FormatError(f"SYSROF relocation of the unknown kind {tag:#x}")
        offset = reader.number(4)
        slices = [(reader.number(1), reader.number(1)) for _ in range((tag >> 4) + 1)]
        return offset, not tag & 1, slices, reader.take(reader.number(1))


def _slices_fit(slices: list[tuple[int, int]], width: int, little: bool) -> bool:
    """Whether the bits written are the whole field, in the byte order of the file."""
    if width == 12:
        return slices == ([(12, 4), (0, 8)] if little else [(4, 12)])
    count = width // 8
    if little and count > 1:
        return slices == [(8 * index, 8) for index in reversed(range(count))]
    return slices == [(0, width)]


def _resolve(
    unit: _Object, index: int, offset: int, adds: bool, slices: list[tuple[int, int]],
    value: Value, names: list[str], externs: list[str],
) -> RelocSite | Mark | None:  # fmt: skip
    """The relocation. A value without any address is written into the section instead, and is
    marked as the entry of a table if it is the distance between two places in one section."""
    section, order = unit.sections[index], "little" if unit.little else "big"
    width = sum(size for _, size in slices)
    if width not in (8, 12, 16, 32) or not _slices_fit(slices, width, bool(unit.little)):
        raise FormatError(f"SYSROF relocation at {offset:#x} writes the bits {slices}")
    count = max(width // 8, 1) if width != 12 else 2
    if offset + count > section.size:
        raise FormatError(f"SYSROF relocation at {offset:#x} is outside {section.name}")
    present = int.from_bytes(section.data[offset : offset + count], order)
    is_branch = value.shift == 1 and width in (8, 12)
    if is_branch:
        if adds and present & (1 << width) - 1:
            raise FormatError(f"SYSROF branch at {offset:#x} has a distance and a relocation")
    elif value.shift or width == 12:
        raise FormatError(f"SYSROF relocation at {offset:#x} shifts an address")
    constant = value.constant + (signed(present, width) if adds and not is_branch else 0)
    if not value.terms:
        if is_branch:
            raise FormatError(f"SYSROF branch at {offset:#x} has no target")
        section.data[offset : offset + count] = (constant % (1 << width)).to_bytes(count, order)
        return Mark(offset, f"switch{width}") if value.subtracts else None
    own = value.terms.get(("sec", index), 0)
    targets = [term for term, factor in value.terms.items() if factor == 1]
    others = [term for term, factor in value.terms.items() if factor != 1]
    is_relative = own == -1 and others == [("sec", index)]
    if len(targets) != 1 or others and not is_relative or is_branch and not is_relative:
        raise FormatError(f"SYSROF relocation at {offset:#x} combines {len(value.terms)} addresses")
    kind, number = targets[0]
    known = names if kind == "sec" else externs
    if number >= len(known):
        raise FormatError(f"SYSROF relocation at {offset:#x} names the missing {kind} {number}")
    if is_branch:
        offset &= ~1
        return RelocSite(offset, f"SYSROF_PCREL{width}", "", known[number], signed(constant + offset + 4, 32))
    if is_relative:
        if width == 8:
            raise FormatError(f"SYSROF relocation at {offset:#x} is a distance of one byte")
        return RelocSite(offset, f"SYSROF_REL{width}", "", known[number], signed(constant + offset, 32))
    return RelocSite(offset, f"SYSROF_DIR{width}", "", known[number], signed(constant, 32))


@damage_is_format_error("SYSROF")
def parse_sysrof_object(data: bytes, binary_id: str = "", build_id: str = "") -> ShObjectUnit:
    unit = _Object(data)
    arch = "sh4_le" if unit.little else "sh2_be"
    spelled = c_names([*unit.externs, *(name for _, _, name in unit.exports)])
    names = [_KNOWN[s.name][0] if s.name in _KNOWN else s.name for s in unit.sections]
    externs = [spelled[name] for name in unit.externs]
    sizes = [section.size for section in unit.sections]
    marks: dict[int, list[Mark]] = {}
    sites: dict[int, list[RelocSite]] = {}
    for index, offset, adds, slices, expression in unit.fields:
        found = _resolve(unit, index, offset, adds, slices, evaluate(expression, sizes), names, externs)
        if found is not None:
            (marks if isinstance(found, Mark) else sites).setdefault(index, []).append(found)
    sections, holes = {}, {}
    for index, (section, name) in enumerate(zip(unit.sections, names)):
        _, readonly, bss = _KNOWN.get(section.name, ("", False, not section.written))
        if bss and section.written:
            raise FormatError(f"SYSROF section {section.name} has data, but is zero-filled")
        if not bss and section.size and (gaps := section.holes()):
            holes[index] = gaps
            if section.is_code:  # what asmsh and lnk put there unless they are told otherwise
                for start, stop in gaps:
                    filler = (b"\x09\0" if unit.little else b"\0\x09") * (stop - start)
                    section.data[start:stop] = filler[start % 2 :][: stop - start]
        sections[index] = SectionView(
            index, name, 0, section.size, 0, b"" if bss else bytes(section.data),
            executable=section.is_code, readonly=readonly and not section.is_code, bss=bss,
            access_known=section.name in _KNOWN, alignment=section.alignment,
        )  # fmt: skip
    symbols = [SymbolDef(name, name, i, 0, 0, 0, "section") for i, name in enumerate(names)]
    for index, offset, name in unit.exports:
        is_code = unit.sections[index].is_code
        symbols.append(
            SymbolDef(spelled[name], names[index], index, offset, offset, 0, "external", is_code)
        )
    symbols += [SymbolDef(name, None, None, 0, 0, 0, "undefined") for name in externs]
    fields = {i: sorted(s.offset for s in found if holds_data(s.kind)) for i, found in sites.items()}
    sized = with_unique_names(with_sizes(dict(enumerate(symbols)), sections, arch, fields))
    for found in sites.values():
        for at, site in enumerate(found):
            kind = "extern" if site.target_name in externs else "defined"
            found[at] = RelocSite(site.offset, site.kind, kind, site.target_name, site.addend)
        found.sort(key=lambda site: site.offset)
    return ShObjectUnit(
        format_name="sysrof", arch=arch, endianness="little" if unit.little else "big",
        sections=tuple(sections.values()), symbols=tuple(sized.values()),
        relocs_by_section={index: tuple(found) for index, found in sites.items()},
        build_id=build_id, binary_id=binary_id,
        marks={index: tuple(sorted(found)) for index, found in marks.items()}, holes=holes,
    )  # fmt: skip
