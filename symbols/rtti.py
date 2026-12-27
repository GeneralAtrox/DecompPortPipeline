"""C++ run-time type information and vtables read from a program: MSVC, Itanium and MWCC."""
from __future__ import annotations

import bisect
import re
import struct
from collections import Counter
from dataclasses import dataclass
from typing import Callable, Iterator

from formats.base import BinaryImage, FormatError

_MAX_NAME, _MAX_BASES, _MAX_SLOTS = 2048, 256, 4096
_MSVC_NAME = re.compile(rb"\.\?A[VUW][\x21-\x7e]{1,2040}?@@\x00")
_ITANIUM_NAME = re.compile(rb"(?<=\x00)\*?(N[0-9A-Za-z_]{2,512}E|[1-9]\d{0,2}[A-Za-z_]\w*)\x00")
_MWCC_NAME = re.compile(r"[A-Za-z_][\w:<>, *&]{1,511}\Z")


@dataclass(frozen=True, slots=True)
class RttiClass:
    name: str
    mangled: str
    type_va: int  # the type descriptor or type_info object
    bases: tuple[tuple[str, int], ...] = ()  # direct bases: (name, displacement)
    kind: str = "class"


@dataclass(frozen=True, slots=True)
class VTable:
    class_name: str
    symbol: str
    va: int
    offset: int  # of the subobject this table serves
    slots: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class RttiResult:
    classes: tuple[RttiClass, ...] = ()
    vtables: tuple[VTable, ...] = ()


def _loader_words(image: BinaryImage) -> dict[int, int]:
    """Pointers that a shared object's loader fills in, from its dynamic relocations."""
    if image.format_name != "elf" or not image.fixups:
        return {}
    defined = {s.name: s.va for s in image.symbols if s.section is not None}
    found = {}
    for va, site in image.fixups:
        if not site.kind.endswith(("RELATIVE", "ABS64", "ABS32", "R_386_32", "R_X86_64_64",
                                   "R_PPC_ADDR32", "GLOB_DAT")):  # fmt: skip
            continue
        if site.target_kind == "address":
            found[va] = int(site.target_name, 16)
        elif site.target_name in defined:
            found[va] = defined[site.target_name] + site.addend
    return found


class Memory:
    """A program's bytes by address, with an index of which words hold which values."""

    def __init__(self, image: BinaryImage) -> None:
        self.image = image
        self.order = "<" if image.endianness == "little" else ">"
        self.pointer = 8 if "_64" in image.arch else 4
        self.code = [s for s in image.sections if s.executable]
        self.data = [s for s in image.sections if not s.executable and not s.bss]
        self._starts = sorted((s.va, s.va + s.size) for s in self.code)
        self._loaded = _loader_words(image)

    def is_code(self, va: int) -> bool:
        at = bisect.bisect_right(self._starts, (va, float("inf")))
        return bool(at) and va < self._starts[at - 1][1]

    def number(self, va: int, size: int = 4, signed: bool = False) -> int | None:
        """The integer at `va`, or None where the program has nothing there."""
        if size == self.pointer and va in self._loaded:
            return self._loaded[va]
        try:
            raw = self.image.read_va(va, size)
        except FormatError:
            return None
        return int.from_bytes(raw, "little" if self.order == "<" else "big", signed=signed)

    def word(self, va: int) -> int | None:
        return self.number(va, self.pointer)

    def string(self, va: int, limit: int = _MAX_NAME) -> str | None:
        """The printable ASCII string at `va`."""
        try:
            section = self.image.section_at(va)
        except FormatError:
            return None
        at = va - section.va
        end = section.data.find(b"\0", at, at + limit)
        raw = section.data[at:end] if end > at else b""
        if not raw or any(not 0x20 <= byte < 0x7F for byte in raw):
            return None
        return raw.decode("ascii")

    def words(self, width: int = 4) -> Iterator[tuple[int, int]]:
        """(address, value) of every aligned word of the data sections."""
        layout = struct.Struct(self.order + ("Q" if width == 8 else "I"))
        for section in self.data:
            skip = -section.va % width
            usable = (len(section.data) - skip) // width * width
            rows = layout.iter_unpack(section.data[skip : skip + usable])
            patched = self._loaded if width == self.pointer else {}
            for index, (value,) in enumerate(rows):
                va = section.va + skip + index * width
                yield va, patched.get(va, value) if patched else value

    def references(self, targets: set[int]) -> dict[int, list[int]]:
        """Where in the data each of `targets` is written as a pointer."""
        found: dict[int, list[int]] = {}
        for va, value in self.words(self.pointer):
            if value in targets:
                found.setdefault(value, []).append(va)
        return found

    def slots(self, va: int, stops: set[int], nulls: bool = False) -> tuple[int, ...]:
        """Code pointers from `va` on; MWCC leaves a null for a pure virtual function."""
        found: list[int] = []
        while len(found) < _MAX_SLOTS and va not in stops:
            value = self.word(va)
            if value is None or not (self.is_code(value) or nulls and value == 0):
                break
            found.append(value)
            va += self.pointer
        while found and not found[-1]:
            found.pop()
        return tuple(found)


def msvc_class_name(mangled: str) -> str:
    """`.?AVInner@Outer@@` is `Outer::Inner`; templates keep their mangled name."""
    body = mangled[4:-2]
    if not body or "?" in body:
        return mangled
    return "::".join(reversed(body.split("@")))


def itanium_class_name(mangled: str) -> str | None:
    """`N2ns3FooE` is `ns::Foo`; None where the length counts do not fit."""
    nested = mangled.startswith("N") and mangled.endswith("E")
    body, parts = mangled[1:-1] if nested else mangled, []
    while body:
        match = re.match(r"[1-9]\d*", body)
        if not match:
            return mangled if parts and body[:1] == "I" else None  # a template
        length = int(match[0])
        part = body[match.end() : match.end() + length]
        if len(part) != length:
            return None
        parts.append(part)
        body = body[match.end() + length :]
        if body[:1] == "I":
            return mangled
    if not parts or not nested and len(parts) != 1:
        return None
    return "::".join(parts)


def _msvc_locators(memory: Memory, descriptors: dict[int, str]) -> dict[int, tuple[int, int, int]]:
    """Complete object locators: address to (descriptor, offset, hierarchy)."""
    found = {}
    if memory.pointer == 4:
        for va, value in memory.words():
            if value not in descriptors or memory.number(va - 12) != 0:
                continue
            offset, hierarchy = memory.number(va - 8), memory.number(va + 4)
            if offset is not None and offset < 0x100000 and hierarchy:
                found[va - 12] = (value, offset, hierarchy)
        return found
    for va, value in memory.words():  # 64-bit: image offsets, and one of itself
        if value != 1:
            continue
        own = memory.number(va + 20)
        if own is None or not 0 < own <= va:
            continue
        base = va - own
        descriptor = base + (memory.number(va + 12) or 0)
        hierarchy = base + (memory.number(va + 16) or 0)
        if descriptor in descriptors:
            found[va] = (descriptor, memory.number(va + 4) or 0, hierarchy)
    return found


def msvc_bases(
    memory: Memory, hierarchy: int, base: int, descriptor_at: Callable[[int], str | None]
) -> list[tuple[str, int]] | None:
    """Direct bases from a class hierarchy descriptor; None if any record is not one."""
    count, array = memory.number(hierarchy + 8), memory.number(hierarchy + 12)
    if memory.number(hierarchy) != 0 or count is None or not 0 < count <= _MAX_BASES or not array:
        return None
    records = []
    for index in range(count):
        record = memory.number(base + array + 4 * index)
        if record is None:
            return None
        descriptor = memory.number(base + record)
        contained = memory.number(base + record + 4)
        name = descriptor_at(base + descriptor) if descriptor is not None else None
        if name is None or contained is None:
            return None
        displacement = memory.number(base + record + 8, signed=True)
        records.append((name, contained, displacement))
    bases, index = [], 1
    while index < len(records):
        mangled, contained, displacement = records[index]
        bases.append((msvc_class_name(mangled), displacement))
        index += 1 + contained
    return bases


def msvc_rtti(memory: Memory) -> RttiResult:
    descriptors = {}
    for section in memory.data:
        for match in _MSVC_NAME.finditer(section.data):
            va = section.va + match.start() - 2 * memory.pointer
            if va >= section.va:
                descriptors[va] = match[0][:-1].decode("ascii")
    if not descriptors:
        return RttiResult()
    classes: dict[int, RttiClass] = {}
    tables: list[tuple[int, int, str, int, list]] = []
    for locator, (descriptor, offset, hierarchy) in _msvc_locators(memory, descriptors).items():
        base = locator - (memory.number(locator + 20) or 0) if memory.pointer == 8 else 0
        bases = msvc_bases(memory, hierarchy, base, descriptors.get)
        if bases is None:
            continue  # a forged or damaged locator
        mangled = descriptors[descriptor]
        name = msvc_class_name(mangled)
        kind = "struct" if mangled[3] == "U" else "class"
        classes[descriptor] = RttiClass(name, mangled, descriptor, tuple(bases), kind)
        tables.append((locator, offset, name, descriptor, bases))
    for descriptor, mangled in descriptors.items():
        classes.setdefault(
            descriptor, RttiClass(msvc_class_name(mangled), mangled, descriptor)
        )
    locators = {row[0] for row in tables}
    shared = Counter(row[3] for row in tables)  # classes with more than one table
    references = memory.references(locators)
    stops = {va for found in references.values() for va in found}
    vtables = []
    for locator, offset, name, descriptor, bases in tables:
        mangled = descriptors[descriptor][4:]
        suffix = ""
        if offset or shared[descriptor] > 1:
            owner = next((b for b, at in bases if at == offset), "")
            raw = next((m for m in descriptors.values() if msvc_class_name(m) == owner), "")
            suffix = raw[4:]
        for at in references.get(locator, ()):
            slots = memory.slots(at + memory.pointer, stops)
            if slots:
                symbol = f"??_7{mangled}6B{suffix}@"
                vtables.append(VTable(name, symbol, at + memory.pointer, offset, slots))
    return RttiResult(tuple(classes.values()), tuple(vtables))


def itanium_rtti(memory: Memory) -> RttiResult:
    names: dict[int, str] = {}
    for section in memory.data:
        for match in _ITANIUM_NAME.finditer(section.data):
            text = match[1].decode("ascii")
            if itanium_class_name(text):
                names[section.va + match.start()] = text
    step = memory.pointer
    infos = {va - step: names[value] for va, value in memory.words(step) if value in names}
    classes = {}
    for va, mangled in infos.items():
        bases = []
        third = memory.word(va + 2 * step)
        if third in infos:  # single inheritance
            bases = [(itanium_class_name(infos[third]), 0)]
        elif third is not None:
            flags, count = memory.number(va + 2 * step), memory.number(va + 2 * step + 4)
            if flags is not None and flags < 4 and count and count <= _MAX_BASES:
                for index in range(count):
                    at = va + 2 * step + 8 + 2 * step * index
                    base, placement = memory.word(at), memory.number(at + step, step, True)
                    if base not in infos:
                        bases = []
                        break
                    bases.append((itanium_class_name(infos[base]), placement >> 8))
        classes[va] = RttiClass(itanium_class_name(mangled), mangled, va, tuple(bases))
    vtables = []
    references = memory.references(set(infos))
    for info, found in references.items():
        for at in found:
            top = memory.number(at - step, step, True)
            if top is None or not -0x100000 < top <= 0:
                continue
            slots = memory.slots(at + step, set())
            if slots:
                record = classes[info]
                symbol = f"_ZTV{record.mangled}"
                vtables.append(VTable(record.name, symbol, at - step, -top, slots))
    used = {t.class_name for t in vtables} | {b for c in classes.values() for b, _ in c.bases}
    kept = tuple(c for c in classes.values() if c.bases or c.name in used)
    return RttiResult(kept, tuple(vtables))


def _mwcc_name(memory: Memory, va: int) -> str | None:
    pointer = memory.word(va)
    name = memory.string(pointer) if pointer else None
    if not name or not _MWCC_NAME.match(name):
        return None
    bare, count = name, 1
    while count:  # spaces and commas belong inside template brackets only
        bare, count = re.subn(r"<[^<>]*>", "", bare)
    return name if re.fullmatch(r"[\w:]+", bare) else None


def _mwcc_record(memory: Memory, va: int) -> tuple[str, list[tuple[int, int]]] | None:
    """An `__RTTI__` object: a name pointer and a null-ended list of (base record, offset).

    Every listed base must be a record too, or the whole object is taken for chance bytes.
    """
    name, list_at = _mwcc_name(memory, va), memory.word(va + 4)
    if name is None or list_at is None:
        return None
    bases: list[tuple[int, int]] = []
    while list_at:
        base = memory.word(list_at)
        if base == 0:
            break
        offset = memory.number(list_at + 4, signed=True)
        if base is None or offset is None or len(bases) >= _MAX_BASES:
            return None
        if _mwcc_name(memory, base) is None:
            return None
        bases.append((base, offset))
        list_at += 8
    return name, bases


def mwcc_vtable_symbol(name: str) -> str:
    """`__vt__5Actor`, `__vt__Q23snd5Voice`; other names are not mangled back."""
    parts = name.split("::")
    if not all(re.fullmatch(r"\w+", part) for part in parts):
        return f"{name}::__vtable"
    mangled = "".join(f"{len(part)}{part}" for part in parts)
    return f"__vt__Q{len(parts)}{mangled}" if len(parts) > 1 else f"__vt__{mangled}"


def mwcc_rtti(memory: Memory) -> RttiResult:
    """Vtables are `{__RTTI__ pointer, offset, slots}`; a record counts only if a table uses it."""
    records: dict[int, tuple[str, list] | None] = {}
    heads = []
    for va, value in memory.words():
        offset = memory.number(va + 4, signed=True)
        if not value or offset is None or not -0x100000 < offset <= 0:
            continue
        slots = memory.slots(va + 8, set(), nulls=True)
        if not slots:
            continue
        if value not in records:
            records[value] = _mwcc_record(memory, value)
        if records[value]:
            heads.append((va, value, -offset, slots))
    pending = [value for _, value, _, _ in heads]
    classes: dict[int, RttiClass] = {}
    while pending:
        va = pending.pop()
        if va in classes:
            continue
        if va not in records:
            records[va] = _mwcc_record(memory, va)
        if not records[va]:
            continue
        name, found = records[va]
        bases = []
        for base, offset in found:
            if base not in records:
                records[base] = _mwcc_record(memory, base)
            if records[base]:
                bases.append((records[base][0], offset))
                pending.append(base)
        classes[va] = RttiClass(name, name, va, tuple(bases))
    tables = []
    for va, record, offset, slots in heads:
        name = records[record][0]
        tables.append(VTable(name, mwcc_vtable_symbol(name), va, offset, slots))
    return RttiResult(tuple(classes.values()), tuple(tables))


def extract_rtti(image: BinaryImage) -> RttiResult:
    """Every ABI that the program's own records answer to."""
    memory = Memory(image)
    result = msvc_rtti(memory)
    if result.classes:
        return result
    if image.arch.startswith("ppc") and memory.pointer == 4:
        result = mwcc_rtti(memory)
        if result.vtables:
            return result
    return itanium_rtti(memory)
