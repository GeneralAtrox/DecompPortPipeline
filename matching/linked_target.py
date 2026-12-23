"""Targets that exist only in a linked file, such as a .dol without relocations or symbols.

The compiled slice says which fields the linker wrote. Reading those fields in the linked code gives
the address each one refers to, and reading the image there gives the constant behind it.
"""
from __future__ import annotations

import base64
import dataclasses
import struct
from collections import defaultdict
from typing import Mapping, Sequence

from arch import get_adapter
from core.schema import RelocSite, SliceRecord
from formats import BinaryImage, FormatError
from formats.base import address_site
from matching.reloc_compare import stated_address

SMALL_DATA_KIND = "R_PPC_EMB_SDA21"
SMALL_DATA_REGISTERS = (2, 13)  # .sdata2 and .sdata
_ABSOLUTE = frozenset(
    "IMAGE_REL_I386_DIR32 R_386_32 IMAGE_REL_AMD64_ADDR32 IMAGE_REL_AMD64_ADDR64 "
    "R_X86_64_64 R_X86_64_32 R_X86_64_32S R_PPC_ADDR32 R_PPC_UADDR32 R_PPC64_ADDR64".split()
)
_HIGH = {"R_PPC_ADDR16_HA": 0x8000, "R_PPC_ADDR16_HI": 0}  # what is added before the shift
_LOW = "R_PPC_ADDR16_LO"
_UNKNOWN = "unresolved"
_START_UP_BYTES = 32


def small_data_register(code: bytes, offset: int) -> int:
    """rA of the instruction word at `offset`."""
    return code[(offset & ~3) + 1] & 31


def _signed16(value: int) -> int:
    return value - 0x10000 if value & 0x8000 else value


def _register_loads(image: BinaryImage, register: int) -> dict[int, int]:
    """{address: value} of each `lis rN` directly followed by `addi rN, rN` or `ori rN, rN`."""
    lis = struct.pack(">H", 15 << 10 | register << 5)
    lows = {opcode << 10 | register << 5 | register: opcode for opcode in (14, 24)}
    found = {}
    for section in image.sections:
        at = section.data.find(lis) if section.executable else -1
        while at >= 0:
            if at % 4 == 0 and at + 8 <= len(section.data):
                high, following, low = struct.unpack_from(">3H", section.data, at + 2)
                if following in lows:
                    low = _signed16(low) if lows[following] == 14 else low
                    found[section.va + at] = (high << 16) + low & 0xFFFFFFFF
            at = section.data.find(lis, at + 1)
    return found


def _small_data_bases(image: BinaryImage) -> dict[int, int]:
    """The addresses that start-up code puts in r2 and r13, left out where that is not certain.

    Start-up code loads the two together. Elsewhere r2 may be an ordinary register.
    """
    r2, r13 = (_register_loads(image, register) for register in SMALL_DATA_REGISTERS)
    pairs = {
        (value2, value13)
        for at13, value13 in r13.items()
        for at2, value2 in r2.items()
        if abs(at13 - at2) <= _START_UP_BYTES
    }
    if len(pairs) == 1:
        return dict(zip(SMALL_DATA_REGISTERS, pairs.pop()))
    return {13: value for value in set(r13.values())} if len(set(r13.values())) == 1 else {}


class LinkedTarget:
    """A linked image prepared once, from which any number of target slices are taken.

    `symbols` gives the addresses of known names, beside those in the image itself.
    """

    def __init__(self, image: BinaryImage, symbols: Mapping[str, int] | None = None) -> None:
        self.image = image
        self._adapter = get_adapter(image.arch)
        self._va_of = {s.name: s.va for s in image.symbols if s.section_index is not None}
        self._size_of = {s.name: s.size for s in image.symbols if s.section_index is not None}
        self._va_of |= symbols or {}
        self._name_at: dict[int, str] = {}
        for name, va in self._va_of.items():
            self._name_at.setdefault(va, name)
        self._bases = _small_data_bases(image) if image.arch == "ppc_32_be" else {}

    def slice_for(
        self,
        compiled: SliceRecord,
        *,
        va: int | None = None,
        size: int | None = None,
        registers: Mapping[str, int] | None = None,
    ) -> SliceRecord:
        """The target of `compiled`, with the fields that the compiled relocations name resolved.

        The size is never taken from the compiled function: one that lacks the target's last
        instructions would then look complete.

        `registers` maps names in the compiled object to the small-data register of the section
        they are in. A literal in .sdata2 is then not taken for a variable in .sdata that happens
        to start with the same value.
        """
        registers = registers or {}
        name = compiled.symbol_id
        va = self._va_of.get(name, stated_address(name)) if va is None else va
        size = size or self._size_of.get(name)
        if va is None or not size:
            missing = "address" if va is None else "size"
            raise FormatError(f"the {missing} of {name} in {self.image.binary_id} is not known")
        code = self.image.read_va(va, size)
        addresses = self._addresses(code, va, compiled.relocs)
        sites = []
        for site in compiled.relocs:
            start, mask = self._adapter.reloc_field(site.kind, site.offset)
            if start + len(mask) > size:
                continue
            address, span = addresses.get(site.offset), range(va, va + size)
            if site.kind == SMALL_DATA_KIND and address is not None:
                actual = small_data_register(code, start)
                if registers.get(site.target_name, actual) != actual:
                    site = dataclasses.replace(site, target_const_bytes_b64=None, target_relocs=())
            sites.append(self._describe(site, address, span, name))
        return self.image.slice_va(va, size, name, sites)

    def _addresses(self, code: bytes, va: int, sites: Sequence[RelocSite]) -> dict[int, int]:
        """The full address, addend included, that each relocated field of linked code holds."""
        found, highs, lows = {}, defaultdict(list), defaultdict(list)
        targets = {f.offset: f.target for f in self._adapter.pcrel_fields(code, va, sites)}
        for site in sites:
            start, mask = self._adapter.reloc_field(site.kind, site.offset)
            if start + len(mask) > len(code):
                continue
            field = int.from_bytes(code[start:][: len(mask)], self.image.endianness)
            if site.kind in _HIGH:
                highs[site.target_name].append((site, field & 0xFFFF))
            elif site.kind == _LOW:
                lows[site.target_name].append((site, field & 0xFFFF))
            elif site.kind == SMALL_DATA_KIND:
                base = self._bases.get(small_data_register(code, start))
                if base is not None:
                    found[site.offset] = base + _signed16(field & 0xFFFF)
            elif site.kind in _ABSOLUTE:
                found[site.offset] = field
            elif start in targets:
                found[site.offset] = targets[start]
        for name in highs.keys() & lows.keys():
            found |= _join_halves(highs[name], lows[name])
        return found

    def _describe(
        self, site: RelocSite, address: int | None, span: range, symbol_id: str
    ) -> RelocSite:
        """The target's counterpart of a compiled site, whose field refers to `address`."""
        if address is None:
            return RelocSite(site.offset, site.kind, "address", _UNKNOWN)
        at_end = site.target_kind == "self" and address == span.stop
        if address in span or at_end:
            return RelocSite(site.offset, site.kind, "self", symbol_id, address - span.start)
        base = address - site.addend & 0xFFFFFFFFFFFFFFFF
        name = self._name(base, site.target_name)
        content = self._content(base, len(site.target_const_bytes or b""))
        if not content:
            return RelocSite(site.offset, site.kind, "address", name, site.addend)
        entries = self._addresses(content, base, site.target_relocs)
        nested = tuple(
            self._describe(entry, entries.get(entry.offset), span, symbol_id)
            for entry in site.target_relocs
        )
        content = self._adapter.mask_relocs(content, nested)
        encoded = base64.b64encode(content).decode("ascii")
        return dataclasses.replace(
            site, target_name=name, target_const_bytes_b64=encoded, target_relocs=nested
        )

    def _content(self, address: int, size: int) -> bytes:
        """Initialised bytes of the image; empty where there are none, as in .bss."""
        try:
            section = self.image.section_at(address, size)
        except FormatError:
            return b""
        return b"" if section.bss else section.read(address - section.va, size)

    def _name(self, address: int, wanted: str) -> str:
        """The name to show for an address: the compiled one where that is known to be right."""
        if self._va_of.get(wanted) == address:
            return wanted
        plain = address_site(0, "", address).target_name
        return plain if stated_address(wanted) is not None else self._name_at.get(address, plain)


def _join_halves(
    highs: list[tuple[RelocSite, int]], lows: list[tuple[RelocSite, int]]
) -> dict[int, int]:
    """Addresses of one symbol that instructions load in two halves.

    Each low half is joined to the closest high half before it. A high half is accepted only if
    it fits the address found that way.
    """
    found, bases = {}, set()
    for site, low in lows:
        before = [item for item in highs if item[0].offset < site.offset]
        high_site, high = before[-1] if before else highs[0]
        address = (high << 16) + (_signed16(low) if _HIGH[high_site.kind] else low)
        found[site.offset] = address
        bases.add(address - site.addend)
    for site, high in highs:
        for base in bases:
            if (base + site.addend + _HIGH[site.kind]) >> 16 & 0xFFFF == high:
                found[site.offset] = base + site.addend
    return found
