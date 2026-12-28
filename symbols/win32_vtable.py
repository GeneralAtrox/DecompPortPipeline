"""Independent bounds and subobject identity for a referenced MSVC x86 vftable."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Collection, Mapping

from formats.base import BinaryImage, FormatError
from symbols.readers.rtti import Memory, _MAX_SLOTS, _MSVC_NAME, msvc_bases, msvc_class_name


@dataclass(frozen=True)
class _Owner:
    prefix: str
    offset: int
    bases: tuple[str, ...]

    def matches(self, symbol: str) -> bool:
        if not symbol.startswith(self.prefix):
            return False
        suffix = symbol[len(self.prefix):]
        if suffix == "@":
            return self.offset == 0
        return suffix in self.bases


def _owner(memory: Memory, va: int) -> _Owner | None:
    """Validate the complete object locator and its hierarchy locally, without scanning the PE."""
    locator = memory.word(va - 4)
    if not locator or memory.number(locator) != 0:
        return None
    offset = memory.number(locator + 4)
    descriptor, hierarchy = memory.word(locator + 12), memory.word(locator + 16)
    if offset is None or offset >= 0x100000 or not descriptor or not hierarchy:
        return None
    array = memory.word(hierarchy + 12)
    first = array and memory.word(array)
    if not first or memory.word(first) != descriptor:
        return None
    descriptors = {}

    def read(address: int) -> str | None:
        raw = memory.string(address + 8)
        if raw and _MSVC_NAME.fullmatch(raw.encode("ascii") + b"\0"):
            descriptors[address] = raw
            return raw
        return None

    bases = msvc_bases(memory, hierarchy, 0, read)
    if bases is None:
        return None
    names = {name for name, displacement in bases if displacement == offset}
    suffixes = tuple(raw[4:] + "@" for raw in descriptors.values() if msvc_class_name(raw) in names)
    return _Owner(f"??_7{descriptors[descriptor][4:]}6B", offset, suffixes)


class Win32Tables:
    """Cache only evidence read from the image, independent of the candidate's length."""

    def __init__(self, image: BinaryImage, named: Mapping[int, str]):
        self.memory = Memory(image)
        self.named = named
        self._tables: dict[int, tuple[_Owner | None, int | None]] = {}

    def _read(self, va: int) -> tuple[_Owner | None, int | None]:
        memory = self.memory
        try:
            section = memory.image.section_at(va, 4)
        except FormatError:
            return None, None
        if section.executable or section.bss or va % 4 or not memory.is_code(memory.word(va) or 0):
            return None, None
        owner = _owner(memory, va)
        if owner is None:
            return None, None
        # A pointer run alone can include another array. Require an actual boundary
        # and discard the count if another named object lies among the slots.
        end = va + 4
        while end < section.va + section.size:
            if end - va >= _MAX_SLOTS * 4:
                return owner, None
            value = memory.word(end)
            if value == 0 or (value and not memory.is_code(value) and _owner(memory, end + 4)):
                break
            if value is None or not memory.is_code(value) or end in self.named:
                return owner, None
            end += 4
        return owner, end - va

    def _readable(self, va: int, length: int) -> bool:
        """Every slot must be backed by image bytes, including when the boundary is ambiguous."""
        try:
            section = self.memory.image.section_at(va, length)
        except FormatError:
            return False
        available = section.va + len(section.data) - va
        return 0 < length <= available and length % 4 == 0 and not section.bss

    def problem(self, va: int, name: str, length: int, sizes: Collection[tuple[str, int]]) -> str | None:
        if va not in self._tables:
            self._tables[va] = self._read(va)
        owner, boundary = self._tables[va]
        decorated = name.startswith("??_7")
        tables = {one for one, _ in sizes if one.startswith("??_7")}
        if not (decorated or owner or tables or self.named.get(va, "").startswith("??_7")):
            return None
        if not self._readable(va, length):
            return f"unreadable vtable {name} at {va:#x} ({length} bytes)"
        if decorated and owner and not owner.matches(name):
            return f"wrong vtable owner for {name} at {va:#x} (offset {owner.offset})"
        if decorated and tables and name not in tables and self.named.get(va) != name:
            return f"wrong vtable symbol {name} at {va:#x}"
        # An independently bounded slot run takes precedence over stale symbol sizes.
        if boundary is not None:
            return None if length == boundary else f"vtable {name} has {length} bytes, RTTI shows {boundary}"
        known = {size for one, size in sizes if size > 0 and one == name}
        if not known:
            known = {size for one, size in sizes if size > 0 and one.startswith("??_7")}
        if len(known) == 1 and (size := known.pop()) != length:
            return f"vtable {name} has {length} bytes, target has {size}"
        return None
