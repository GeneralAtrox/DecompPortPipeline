"""The functions of static libraries, with every bit that a linker fills in left out."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Iterable, Iterator

from arch import ArchError, get_adapter
from core.cleanroom import assert_clean_room_path
from core.schema import RelocSite
from formats.archive import MAGIC, archive_members
from formats.base import FormatError, SectionView, SymbolDef
from formats.coff_object import is_import_member, parse_coff_object
from formats.elf import MAGIC as ELF_MAGIC, parse_elf_object
from formats.object_unit import ObjectUnit

MIN_FIXED_BYTES = 16
_FILL = re.compile(rb"\xcc{2,}|\x90{2,}|\0{8,}")
_JUMPS = ("jmp", "b", "bctr", "ba")
_RETURNS = ("ret", "blr")


@dataclass(frozen=True)
class Signature:
    """One library function. `fixed` counts the bytes that are neither filled in by the linker nor
    padding. `aliases` are other public names of the same address."""

    name: str
    library: str
    unit: str
    section: int
    offset: int
    code: bytes
    mask: bytes  # a 1 for each bit that must agree
    relocs: tuple[RelocSite, ...]
    fixed: int
    anchor: tuple[int, int]  # the longest run of fixed bytes: (offset, length)
    aliases: tuple[str, ...] = ()
    is_static: bool = False
    content: tuple[int, int] = field(default=(0, 0), compare=False)  # the masked code, the mask

    def matches(self, code: bytes) -> bool:
        value, mask = self.content
        return len(code) == len(self.code) and int.from_bytes(code, "big") & mask == value


@dataclass(frozen=True)
class Definition:
    """What a function of a library looks like where something calls it, however short it is."""

    library: str
    unit: str
    size: int
    content: tuple[int, int]  # the masked code, the mask
    is_static: bool = False
    is_replaceable: bool = False  # the program may have its own version, compiled otherwise
    fixed: int = 0  # as in `Signature`; a `ret` alone has 1, which any program has everywhere
    jump: RelocSite | None = None  # set if the function is one jump to another: to which one

    def matches(self, code: bytes) -> bool:
        value, mask = self.content
        return len(code) == self.size and int.from_bytes(code, "big") & mask == value


@dataclass
class Library:
    """`refused` counts the functions left out, by reason; `skipped` lists members not read.
    `defined` has every function under each of its names, also those left out."""

    name: str
    arch: str = ""
    signatures: list[Signature] = field(default_factory=list)
    refused: dict[str, int] = field(default_factory=dict)
    defined: dict[str, list[Definition]] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)


def load_library(path: str | os.PathLike[str]) -> Library:
    """Read a .lib, a .a or a single object file. A damaged member is skipped and listed."""
    source = assert_clean_room_path(path)
    data = source.read_bytes()
    name = f"{source.parent.name}/{source.name}"
    members = archive_members(data) if data.startswith(MAGIC) else [(source.name, data)]
    library = Library(name)
    units = []
    for member, content in members:
        if not content.startswith(ELF_MAGIC) and is_import_member(content):
            continue
        parse = parse_elf_object if content.startswith(ELF_MAGIC) else parse_coff_object
        try:
            units.append(parse(content, member))
        except (FormatError, ArchError, IndexError, KeyError, ValueError) as error:
            library.skipped.append(f"{member}: {error}")
    return add_units(library, units)


def add_units(library: Library, units: Iterable[ObjectUnit]) -> Library:
    for unit in units:
        library.arch = library.arch or unit.arch
        for found in _signatures(library, unit):
            if isinstance(found, Signature):
                library.signatures.append(found)
            else:
                library.refused[found] = library.refused.get(found, 0) + 1
    return library


def _signatures(library: Library, unit: ObjectUnit) -> Iterator[Signature | str]:
    """Each function of a unit, or the reason why it can't be used."""
    groups: dict[tuple[int, int], list[SymbolDef]] = {}
    code = {section.index: section for section in unit.sections if section.executable}
    defined = [s for s in unit.symbols if s.section_index in code and s.size]
    marked = {symbol.section_index for symbol in defined if symbol.is_function}
    for symbol in defined:
        # Other public names count only where a section marks no functions: they may be labels.
        if symbol.is_function or (
            symbol.storage_class == "external" and symbol.section_index not in marked
        ):
            groups.setdefault((symbol.section_index, symbol.offset), []).append(symbol)
    for (index, offset), symbols in groups.items():
        symbols.sort(key=lambda s: (s.storage_class != "external", s.name.count("_"), s.name))
        yield _signature(library, unit, code[index], offset, symbols)


def _signature(
    library: Library, unit: ObjectUnit, section: SectionView, offset: int, symbols: list[SymbolDef]
) -> Signature | str:
    adapter = get_adapter("thumb_32_le" if symbols[0].is_thumb else unit.arch)
    size = max(symbol.size for symbol in symbols)
    code = section.read(offset, size)
    relocs, mask = [], bytearray(b"\xff" * size)
    for site in unit.relocs_by_section.get(section.index, ()):
        if offset <= site.offset < offset + size:
            start, bits = adapter.reloc_field(site.kind, site.offset - offset)
            if start + len(bits) > size:
                return "a relocated field is cut in two"
            for at, bit in enumerate(bits, start):
                mask[at] &= ~bit & 0xFF
            if site.kind == "R_PPC_EMB_SDA21":
                mask[start + 1] &= 0xE0  # rA is selected by the linker, checked by fast_verify
            relocs.append(RelocSite(site.offset - offset, site.kind, site.target_kind,
                                    site.target_name, site.addend))  # fmt: skip
    if adapter.name in ("mips_32_le", "mips_32_be", "arm_32_le", "thumb_32_le", "arm_64_le", "ppc_64_be", "x86_64"):
        checked = adapter.checked_sites(code, relocs, linked=False, base_va=section.va + offset)
        if any(s.target_kind == "invalid" for s in checked):
            return "incompatible relocation instruction"
    pattern = int.from_bytes(mask, "big")
    content = int.from_bytes(code, "big") & pattern, pattern
    ignored = {at for run in _FILL.finditer(code) for at in range(*run.span())}
    fixed = sum(mask[at] == 0xFF and at not in ignored for at in range(size))
    jump = _lone_jump(unit.arch, code, relocs)
    for symbol in symbols:
        definition = Definition(
            library.name, unit.binary_id, size, content, symbol.storage_class == "static",
            section.is_replaceable or symbol.is_weak, fixed, jump,
        )  # fmt: skip
        library.defined.setdefault(symbol.name, []).append(definition)
    if reason := _too_plain(adapter.name, code):
        return reason
    if fixed < MIN_FIXED_BYTES:
        return f"fewer than {MIN_FIXED_BYTES} fixed bytes"
    runs = [m.span() for m in re.finditer(rb"\xff+", bytes(mask))]
    start, end = max(runs, key=lambda run: run[1] - run[0])
    return Signature(
        symbols[0].name, library.name, unit.binary_id, section.index, offset, code, bytes(mask),
        tuple(relocs), fixed, (start, end - start), tuple(s.name for s in symbols[1:]),
        symbols[0].storage_class == "static", content,
    )  # fmt: skip


def _lone_jump(arch: str, code: bytes, relocs: list[RelocSite]) -> RelocSite | None:
    """The relocation of a function that is `jmp other` or `b other`, and perhaps padding."""
    if len(relocs) != 1 or relocs[0].target_kind in ("absolute", "import"):
        return None
    if arch.startswith("x86"):
        is_jump = code[:1] == b"\xe9" and relocs[0].offset == 1 and not code[5:].strip(b"\xcc\x90")
    elif arch.startswith("mips"):
        is_jump = (len(code) == 8 and code[0 if arch == "mips_32_be" else 3] >> 2 == 2 and code[4:] == bytes(4)
                   and relocs[0].offset == 0 and relocs[0].kind == "R_MIPS_26")
    else:
        is_jump = arch.startswith("ppc") and len(code) == 4 and code[0] >> 2 == 18 and not code[3] & 1
    return relocs[0] if is_jump else None


def _too_plain(arch: str, code: bytes) -> str | None:
    """Padding, and functions that only pass control on, look the same in every program."""
    insns = [i.mnemonic for i in get_adapter(arch).disasm(code[:64])]
    real = [name for name in insns if name not in ("nop", "int3")]
    if not real:
        return "only padding"
    if real[0] in _JUMPS or len(real) <= 2 and real[-1] in _JUMPS + _RETURNS:
        return "a thunk"
    return None
