"""Views shared by every loader: sections, symbols and linked images."""
from __future__ import annotations

import base64
import bisect
import dataclasses
from dataclasses import dataclass
from typing import Iterable, Iterator, Literal, Sequence

from arch import ArchAdapter, PcRelField, get_adapter
from arch.ppc import relocation_width
from arch.sh import ShAdapter, bounded_site
from core.schema import RelocSite, SliceRecord

Endianness = Literal["little", "big"]
StorageClass = Literal[
    "external", "static", "label", "section", "undefined", "common", "absolute", "import"
]
_LONGEST_FIELD = 8
# Sections that no program writes to, although some linkers and compilers (MWCC) mark them writable.
READ_ONLY_NAMES = frozenset({".rodata", ".rdata", ".sdata2", ".sbss2"})
WRITABLE_NAMES = frozenset({".data", ".sdata", ".bss", ".sbss"})
VECTOR_DELETE, SCALAR_DELETE = "??_E", "??_G"  # MSVC's deleting destructors


class FormatError(ValueError):
    """A file is damaged, or uses something the loaders do not support."""


@dataclass(frozen=True, slots=True)
class SectionView:
    index: int  # the file's own section number
    name: str
    va: int  # 0 in relocatable objects
    size: int
    file_offset: int
    data: bytes  # shorter than `size` when the rest is zero-filled at load time
    executable: bool = False
    readonly: bool = False
    bss: bool = False
    is_comdat: bool = False
    associated_with: int | None = None  # COMDAT section that this one is kept or dropped with
    entry_size: int = 0  # for sections of mergeable constants
    is_strings: bool = False
    access_known: bool = True  # False where the format does not say if data is read-only
    is_replaceable: bool = False  # a COMDAT for which a linker may take another file's version
    coff_selection: int | None = None  # selection byte from the COMDAT section definition, if present
    alignment: int = 1  # ELF also allows zero for no constraint

    def read(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > self.size:
            raise FormatError(f"{offset:#x}+{size:#x} is outside section {self.name}")
        return self.data[offset : offset + size].ljust(size, b"\0")


@dataclass(frozen=True, slots=True)
class SymbolDef:
    name: str
    section: str | None  # None when the symbol is not defined in a section
    section_index: int | None
    offset: int
    va: int
    size: int
    storage_class: StorageClass
    is_function: bool = False
    is_comdat: bool = False
    is_weak: bool = False
    weak_default: str | None = None  # what an undefined weak external falls back to
    alignment_nops: int = 0  # bytes at the end of a COMDAT function that are only padding
    dropped_padding: int = 0  # bytes behind any other function that are left out of `size`

    def sized(self, size: int, alignment_nops: int, dropped_padding: int) -> SymbolDef:
        """A copy with these changed. `dataclasses.replace` takes three times as long, which
        shows when every symbol of an object is sized."""
        return SymbolDef(
            self.name, self.section, self.section_index, self.offset, self.va, size,
            self.storage_class, self.is_function, self.is_comdat, self.is_weak,
            self.weak_default, alignment_nops, dropped_padding,
        )  # fmt: skip


def take(data: bytes, offset: int, size: int, what: str) -> bytes:
    """`size` bytes at `offset`; a slice that would come up short is an error."""
    if offset < 0 or size < 0 or offset + size > len(data):
        raise FormatError(f"{what} at {offset:#x}+{size:#x} is outside the file")
    return data[offset : offset + size]


def c_string(data: bytes, offset: int, what: str = "string") -> str:
    end = data.find(b"\0", offset)
    if not 0 <= offset < len(data) or end < 0:
        raise FormatError(f"{what} at {offset:#x} has no end")
    return data[offset:end].decode("utf-8", "surrogateescape")


def places_referred_to(sites: Iterable[RelocSite]) -> Iterator[int]:
    """Offsets in the function that its relocations lead to, through jump tables too."""
    for site in sites:
        if site.target_kind == "self":
            yield site.addend
        yield from places_referred_to(site.target_relocs)


def covered_bytes(adapter: ArchAdapter, relocs: Iterable[RelocSite]) -> set[int]:
    """Offsets of every byte that holds part of a relocated field."""
    covered = set()
    for reloc in relocs:
        start, mask = adapter.reloc_field(reloc.kind, reloc.offset)
        covered.update(range(start, start + len(mask)))
    return covered


def literal_site(
    field: PcRelField, section: SectionView, offset: int, adapter: ArchAdapter,
    nested: Sequence[RelocSite] = (),
) -> RelocSite:
    """A whole PC-relative cell, even when only part lies in the function."""
    end = offset + field.read_width
    if offset < 0 or end > len(section.data) or end > section.size:
        return RelocSite(field.offset, field.kind, "invalid", "missing literal")
    cell = section.data[offset:end]
    if isinstance(adapter, ShAdapter) and not adapter.valid_literal(cell, nested):
        return RelocSite(field.offset, field.kind, "invalid", "invalid literal relocation")
    cell = adapter.mask_relocs(cell, nested)
    encoded = base64.b64encode(cell).decode("ascii")
    return RelocSite(field.offset, field.kind, "literal", f".LC{offset:x}", 0, encoded, tuple(nested))


def make_slice(
    arch: str,
    section: SectionView,
    code: bytes,
    va: int,
    symbol_id: str,
    relocs: Sequence[RelocSite],
    build_id: str,
    binary_id: str,
    *,
    linked: bool = False,
    alignment_nops: int = 0,
) -> SliceRecord:
    """A SliceRecord with its prologue analysed; every relocated field must lie inside it."""
    relocs = tuple(sorted(relocs, key=lambda reloc: reloc.offset))
    stack, saved = 0, ()
    if section.executable:
        adapter = get_adapter(arch)
        adapter.mask_relocs(code, relocs)  # raises for an unknown kind or a field cut in two
        frame = adapter.analyze_frame(code, relocs)
        stack, saved = frame.stack_size, frame.saved_regs
    return SliceRecord(
        build_id=build_id,
        binary_id=binary_id,
        arch=arch,
        symbol_id=symbol_id,
        va=va,
        size=len(code),
        section=section.name,
        executable=section.executable,
        raw_bytes_b64=base64.b64encode(code).decode("ascii"),
        relocs=relocs,
        frame_bytes=stack,
        saved_regs=saved,
        linked=linked,
        alignment_nops=alignment_nops,
        section_alignment=section.alignment if not linked and arch in ("sh2_be", "sh4_le") else 1,
    )


@dataclass(frozen=True, eq=False)
class BinaryImage:
    """A linked program or module, addressed by virtual address."""

    format_name: str
    arch: str
    endianness: Endianness
    sections: tuple[SectionView, ...]  # where two overlap, the first one is read
    entry_point: int | None = None
    symbols: tuple[SymbolDef, ...] = ()
    # Relocations that the file still records: (address, site), sorted; site offsets are unused.
    fixups: tuple[tuple[int, RelocSite], ...] = ()
    build_id: str = ""
    binary_id: str = ""

    def section_at(self, va: int, size: int = 1) -> SectionView:
        for section in self.sections:
            if section.va <= va and va + size <= section.va + section.size:
                return section
            # A later DOL .bss envelope must never hide part of an initialized section.
            if self.format_name == "dol" and va < section.va + section.size and section.va < va + size:
                break
        raise FormatError(f"{va:#x}+{size:#x} is not inside one section of {self.binary_id}")

    def read_va(self, va: int, size: int) -> bytes:
        section = self.section_at(va, size)
        return section.read(va - section.va, size)

    def slice_va(
        self, va: int, size: int, symbol_id: str, relocs: Sequence[RelocSite] | None = None
    ) -> SliceRecord:
        """The bytes at `va` with every relocated field that can be known.

        `relocs` have offsets from `va` and win over the file's own records. PC-relative
        references that leave the slice and that neither covers are added with target_kind
        `address`. Absolute addresses in a file without relocation records cannot be detected.
        Targets carry no constant bytes: an image does not say where a constant ends.
        """
        section = self.section_at(va, size)
        code = section.read(va - section.va, size)
        sites = list(relocs or ())
        fixups = self.fixups_in(va, size)
        if section.executable or sites or fixups:
            adapter = get_adapter(self.arch)
            taken = covered_bytes(adapter, sites)
            sites += [site for site in fixups
                      if site.target_kind == "invalid" or taken.isdisjoint(covered_bytes(adapter, [site]))]
        if section.executable:
            taken = covered_bytes(adapter, sites)
            for field in adapter.pcrel_fields(code, va, sites, linked=True):
                # A compiled load may already have supplied the cell. Its image fixups
                # still have to fit the cell, even when it is beyond the function.
                if self.fixups and isinstance(adapter, ShAdapter) and field.read_width:
                    nested = self.fixups_in(field.target, field.read_width)
                    if any(site.target_kind == "invalid" for site in nested):
                        sites.append(RelocSite(field.offset, field.kind, "invalid", "cut literal fixup"))
                        continue
                if field.inside(va, size) or not taken.isdisjoint(field.byte_range):
                    continue
                if field.read_width:
                    sites.append(literal_site(field, section, field.target - section.va, adapter))
                else:
                    sites.append(address_site(field.offset, field.kind, field.target))
        return make_slice(
            self.arch,
            section,
            code,
            va,
            symbol_id,
            sites,
            self.build_id,
            self.binary_id,
            linked=True,
        )

    def fixups_in(self, va: int, size: int) -> list[RelocSite]:
        """Recorded relocations of a range, with offsets from its start."""
        low = bisect.bisect_left(self.fixups, va - _LONGEST_FIELD + 1, key=lambda item: item[0])
        high = bisect.bisect_left(self.fixups, va + size, key=lambda item: item[0])
        if self.arch in ("sh2_be", "sh4_le"):
            return [item for address, site in self.fixups[low:high]
                    if (item := bounded_site(site, address, va, va + size))]
        found = []
        end = va
        for address, site in self.fixups[low:high]:
            if address >= va:
                if self.format_name == "rel":
                    if address < end:
                        raise FormatError(f"overlapping REL relocations at {address:#x}")
                    end = address + self._field_length(site)
                    if end > va + size:
                        raise FormatError(f"{va + size:#x} is inside the field relocated at {address:#x}")
                found.append(dataclasses.replace(site, offset=address - va))
            elif address + self._field_length(site) > va:
                raise FormatError(f"{va:#x} is inside the field relocated at {address:#x}")
        return found

    def _field_length(self, site: RelocSite) -> int:
        if self.arch in ("ppc_32_be", "ppc_64_be"):
            return relocation_width(site.kind)
        return len(get_adapter(self.arch).reloc_field(site.kind, 0)[1])


def address_site(offset: int, kind: str, target: int) -> RelocSite:
    """A relocation whose target is known only as an address in the image."""
    return RelocSite(offset, kind, "address", f"0x{target:08X}")
