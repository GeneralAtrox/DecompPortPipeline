"""Place the sections of a SuperH object at their addresses and work out every relocation, as the
linker of the game did. What comes out can be compared with the game byte by byte.

An address in a literal pool is the only trace of which function is called or which variable is
read. So nothing is left out of the comparison: a relocation is resolved or it is an error.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Callable, Mapping, NamedTuple

from arch.sh import KINDS
from arch.sh_insns import sign_extend
from core.schema import RelocSite
from formats import ObjectUnit, SectionView
from formats.sh_unit import ShObjectUnit


class LinkError(NamedTuple):
    section: str
    address: int
    text: str


class LinkedField(NamedTuple):
    """A relocated field: `value` is the address that it leads to, None where that is unknown."""

    address: int
    width: int
    site: RelocSite
    value: int | None


@dataclass
class LinkedSection:
    section: SectionView
    va: int
    data: bytes
    fields: list[LinkedField] = field(default_factory=list)

    @property
    def end(self) -> int:
        return self.va + self.section.size

    def field_at(self, address: int) -> LinkedField | None:
        return next((f for f in self.fields if f.address <= address < f.address + f.width), None)


@dataclass
class LinkedObject:
    unit: ObjectUnit
    sections: dict[str, LinkedSection]
    errors: list[LinkError] = field(default_factory=list)

    @property
    def endian(self) -> str:
        return ">" if self.unit.endianness == "big" else "<"

    def defined(self) -> dict[str, int]:
        """The addresses of the symbols that the object defines, without those of sections."""
        return {
            symbol.name: self.sections[symbol.section].va + symbol.offset
            for symbol in self.unit.symbols
            if symbol.section in self.sections and symbol.storage_class != "section"
        }


def filled(unit: ObjectUnit, fill: int | None) -> ObjectUnit:
    """`unit` with `fill` in the gaps that its file leaves to the linker."""
    if fill is None or not isinstance(unit, ShObjectUnit) or not unit.holes:
        return unit
    sections = []
    for section in unit.sections:
        content = bytearray(section.data)
        for first, stop in unit.holes.get(section.index, ()) if section.executable else ():
            filler = fill.to_bytes(2, unit.endianness) * (stop - first)
            content[first:stop] = filler[first % 2 :][: stop - first]
        sections.append(replace(section, data=bytes(content)))
    return replace(unit, sections=tuple(sections))


Resolver = Callable[[RelocSite], "int | None"]


def link(
    unit: ObjectUnit, places: Mapping[str, int], symbols: Mapping[str, int]
) -> LinkedObject:
    """`places` has the address of each section by its name, `symbols` those of the names that the
    object does not define. Sections without a place are left out."""
    linked = LinkedObject(unit, {})
    for section in unit.sections:
        if section.name in places and section.name not in linked.sections:
            content = section.data.ljust(0 if section.bss else section.size, b"\0")
            linked.sections[section.name] = LinkedSection(section, places[section.name], content)
    own = {symbol.name: symbol for symbol in unit.symbols if symbol.section is not None}

    def resolve(site: RelocSite) -> int | None:
        if symbol := own.get(site.target_name):
            home = linked.sections.get(symbol.section or "")
            return None if home is None else home.va + symbol.offset + site.addend
        if site.target_kind == "absolute":
            values = [s.offset for s in unit.symbols if s.name == site.target_name]
            return values[0] + site.addend if values else None
        base = symbols.get(site.target_name)
        return None if base is None else base + site.addend

    for placed in linked.sections.values():
        _relocate(linked, placed, resolve)
    return linked


def _relocate(linked: LinkedObject, placed: LinkedSection, resolve: Resolver) -> None:
    content = bytearray(placed.data)
    order = "big" if linked.endian == ">" else "little"
    name = placed.section.name
    for site in linked.unit.relocs_by_section.get(placed.section.index, ()):
        address = placed.va + site.offset
        kind, width, mask = KINDS[site.kind]
        value = resolve(site)
        placed.fields.append(LinkedField(address, width, site, value))
        if value is None:
            text = f"{site.target_name} has no known address"
            linked.errors.append(LinkError(name, address, text))
            continue
        try:
            bits = field_bits(kind, width, value, address)
        except ValueError as error:
            linked.errors.append(LinkError(name, address, f"{site.target_name}: {error}"))
            continue
        old = int.from_bytes(content[site.offset : site.offset + width], order)
        content[site.offset : site.offset + width] = (old & ~mask | bits & mask).to_bytes(width, order)
    placed.data = bytes(content)


def field_bits(kind: str, width: int, value: int, address: int) -> int:
    """What the linker writes for `value`; ValueError if the field cannot hold it."""
    if kind in ("branch12", "branch8"):
        bits, distance = 12 if kind == "branch12" else 8, value - (address + 4)
        if distance % 2:
            raise ValueError(f"a branch to the odd address {value:#x}")
        distance >>= 1
        if sign_extend(distance, bits) != distance:
            raise ValueError(f"{value:#x} is too far for a branch at {address:#x}")
        return distance
    number, size = value - address if kind == "rel" else value, 8 * width
    if size == 32:
        return number & 0xFFFFFFFF
    if not -(1 << size - 1) <= number < 1 << size:
        raise ValueError(f"{number:#x} does not fit into {size} bits")
    return number
