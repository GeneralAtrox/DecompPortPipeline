"""Relocatable objects: function slices whose relocations carry the constants they point at."""
from __future__ import annotations

import base64
import bisect
import dataclasses
import re
from collections import defaultdict
from dataclasses import dataclass, field
from functools import cached_property
from typing import Iterable, Mapping, Sequence

from arch import get_adapter, has_adapter
from arch.arm import THUMB
from arch.sh import BRANCH_KINDS, MAX_FIELD_WIDTH, ShAdapter, bounded_site, check_literal_boundaries
from core.schema import RelocSite, SliceRecord
from formats.base import (
    SCALAR_DELETE, VECTOR_DELETE, Endianness, FormatError, SectionView, SymbolDef,
    covered_bytes, literal_site, make_slice, places_referred_to,
)
from formats.win32_eh import belongs_to, contribution

# Compiler-made names that differ from one compile to the next: MSVC, GCC/Clang, MWCC.
_ANONYMOUS = re.compile(r"\$|\.L|@\d")
# Local initializer stubs in COFF may be renumbered or renamed after their linked VA.
_INITIALIZER = re.compile(r"(?:_\$[ES](?:\d+|_[0-9a-fA-F]{8})|\$L\d+)(?:#\d+)?$")
_MAX_DEPTH = 32


def _is_anonymous(symbol: SymbolDef | None) -> bool:
    return (
        symbol is None
        or symbol.storage_class == "label"
        or symbol.storage_class == "static"
        and bool(_ANONYMOUS.match(symbol.name))
    )


def _dividers(section: SectionView, symbols: Iterable[SymbolDef]) -> list[SymbolDef]:
    """The symbols that divide a section into objects, in order.

    In code those are the functions. Other public names, such as the labels inside a hand-written
    memcpy, count only where the file marks no functions at all.
    """
    found = sorted(symbols, key=lambda symbol: symbol.offset)
    if section.executable:
        functions = [symbol for symbol in found if symbol.is_function]
        found = functions or [s for s in found if s.storage_class == "external"]
    return found


def _by_section(symbols: Iterable[SymbolDef]) -> dict[int, list[SymbolDef]]:
    groups = defaultdict(list)
    for symbol in symbols:
        if symbol.section_index is not None and symbol.storage_class != "section":
            groups[symbol.section_index].append(symbol)
    return groups


def with_unique_names(symbols: Mapping[int, SymbolDef]) -> dict[int, SymbolDef]:
    """Rename local symbols that share a name to `name#index`, so a name finds one symbol."""
    groups = defaultdict(list)
    for index, symbol in symbols.items():
        groups[symbol.name].append(index)
    result = dict(symbols)
    for indices in groups.values():
        if len(indices) == 1:
            continue
        public = [i for i in indices if symbols[i].storage_class == "external"]
        for index in indices:
            symbol = symbols[index]
            if symbol.section_index is not None and [index] != public:
                result[index] = dataclasses.replace(symbol, name=f"{symbol.name}#{index}")
    return result


def with_sizes(
    symbols: Mapping[int, SymbolDef],
    sections: Mapping[int, SectionView],
    arch: str = "",
    relocated: Mapping[int, Sequence[int]] | None = None,
) -> dict[int, SymbolDef]:
    """Size every symbol that the file gives none: up to the next symbol or the section's end.

    A function runs to the next function, over its own labels and inline tables. `relocated` gives
    the offsets of each section's relocated fields. With it, alignment padding after a function is
    dropped, because it belongs to the layout. A COMDAT section is one function and nothing is
    dropped from it; the `nop`s at its end are only counted.
    """
    adapter = get_adapter(arch) if relocated is not None and has_adapter(arch) else None
    groups = _by_section(symbols.values())
    starts = {index: sorted({s.offset for s in group}) for index, group in groups.items()}
    objects = {
        index: sorted({s.offset for s in _dividers(sections[index], group)})
        for index, group in groups.items()
    }
    result = dict(symbols)
    for index, symbol in symbols.items():
        if symbol.size or symbol.section_index is None:
            continue
        section = sections[symbol.section_index]
        end = section.size
        if symbol.storage_class != "section":
            bounds = objects[section.index]
            at = bisect.bisect_left(bounds, symbol.offset)
            if at == len(bounds) or bounds[at] != symbol.offset:  # a label inside an object
                bounds = starts[section.index]
            after = bisect.bisect_right(bounds, symbol.offset)
            end = bounds[after] if after < len(bounds) else section.size
        size, padding = max(end - symbol.offset, 0), 0
        if adapter and section.executable and symbol.storage_class != "section":
            offsets = relocated.get(section.index, ())
            low, high = (bisect.bisect_left(offsets, at) for at in (symbol.offset, end))
            padding = adapter.trailing_padding(
                section.read(symbol.offset, size),
                [offset - symbol.offset for offset in offsets[low:high]],
                nops_only=section.is_comdat,
            )
        if section.is_comdat:
            result[index] = symbol.sized(size, padding, 0)
        else:
            result[index] = symbol.sized(size - padding, 0, padding)
    return result


@dataclass
class _Walk:
    """The slice being described, and what its current relocation has already expanded."""

    section: int
    start: int
    end: int
    name: str
    seen: set[tuple[int, int]] = field(default_factory=set)
    expanded: dict[tuple[int, int, str], RelocSite] = field(default_factory=dict)
    in_eh: bool = False


@dataclass(frozen=True, eq=False)
class ObjectUnit:
    """One object file.

    `relocs_by_section` maps a section's index to its relocations as recorded: offsets from the
    section's start, targets by unique symbol name. In a slice they are resolved, and `target_kind`
    says what was found:

    - `self`: inside the slice; the addend is the offset from its start
    - `function`, `bss`, `data`, `const`: by name; local data and constants also carry their bytes
    - `code`: a local fragment or exception handler, with its bytes
    - `literal`: a PC-relative read extending outside the slice, with the entire cell
    - `invalid`: no valid owner or extent
    - `extern`, `absolute`: not defined in this object
    - `unexpanded`: already expanded for the same relocation, or nested too deeply; no bytes
    - `outside`: a decoded branch to no section; the name is the distance from the slice's start
    """

    format_name: str
    arch: str
    endianness: Endianness
    sections: tuple[SectionView, ...]
    symbols: tuple[SymbolDef, ...]
    relocs_by_section: Mapping[int, tuple[RelocSite, ...]]
    build_id: str = ""
    binary_id: str = ""
    # {section of records for a debugger: {where it says an address: which one of `symbols` that is}}. These are no
    # references of the program, so they are in no slice.
    debug_places: Mapping[int, Mapping[int, int]] = field(default_factory=dict)

    @cached_property
    def _section_by_index(self) -> dict[int, SectionView]:
        return {section.index: section for section in self.sections}

    @cached_property
    def _symbol_by_name(self) -> dict[str, SymbolDef]:
        """Definitions win over references to the same name."""
        ordered = sorted(self.symbols, key=lambda symbol: symbol.section_index is not None)
        return {symbol.name: symbol for symbol in ordered}

    @cached_property
    def _layout(self) -> dict[int, list[SymbolDef]]:
        """For each section, the symbols that divide it, in order."""
        return {
            index: _dividers(self._section_by_index[index], group)
            for index, group in _by_section(self.symbols).items()
        }

    def symbol(self, name: str) -> SymbolDef:
        if found := self._symbol_by_name.get(name):
            return found
        similar = [key for key in self._symbol_by_name if key.startswith(f"{name}#")]
        hint = f"; it names several local symbols: {similar}" if similar else ""
        raise FormatError(f"no symbol {name!r} in {self.binary_id}{hint}")

    def associated_sections(self, index: int) -> list[SectionView]:
        """COMDAT sections tied to section `index`: unwind data, handlers, debug records."""
        return [section for section in self.sections if section.associated_with == index]

    def slice_symbol(self, name: str) -> SliceRecord:
        """The bytes of one defined symbol with every relocation resolved.

        A PC-relative reference that the assembler resolved itself, and so left without a
        relocation, is given one if it leaves the symbol.
        """
        symbol = self.symbol(name)
        if symbol.section_index is None:
            raise FormatError(f"{name} is not defined in {self.binary_id}")
        section = self._section_by_index[symbol.section_index]
        if section.bss or not symbol.size:
            raise FormatError(f"{name} in {section.name} has no bytes to slice")
        record = self._slice(symbol, section, symbol.size)
        if symbol.dropped_padding:
            # A `nop` that a jump table or another reference leads to is no padding.
            if any(place >= symbol.size for place in places_referred_to(record.relocs)):
                return self._slice(symbol, section, symbol.size + symbol.dropped_padding)
        return record

    def code_key(self, name: str) -> tuple | None:
        """All that the slice of a function is made of except its name, found without decoding.

        None unless the function fills a COMDAT section: any other slice also depends on what
        stands around it, which only decoding shows.
        """
        symbol = self.symbol(name)
        section = self._section_by_index.get(symbol.section_index)
        if section is None or not (section.is_comdat and section.executable) or section.bss:
            return None
        if symbol.offset or symbol.size != section.size:
            return None
        frame = (section.index, 0, section.size, "")
        recorded = self.relocs_by_section.get(section.index, ())
        sites = tuple(self._resolve(reloc, _Walk(*frame), 0) for reloc in recorded)
        code, padding = section.read(0, section.size), symbol.alignment_nops
        return THUMB if symbol.is_thumb else self.arch, self.format_name, section.name, section.va, section.alignment, code, padding, sites

    def _slice(self, symbol: SymbolDef, section: SectionView, size: int) -> SliceRecord:
        start = symbol.offset
        code = section.read(start, size)
        sites = self._references(section, start, code, symbol.name)
        return make_slice(
            THUMB if symbol.is_thumb else self.arch, section, code, section.va + start, symbol.name, sites, self.build_id,
            self.binary_id, alignment_nops=symbol.alignment_nops,
        )

    def _references(self, section: SectionView, start: int, code: bytes, name: str,
                    walk: _Walk | None = None, depth: int = 0) -> list[RelocSite]:
        """A nested initializer has its own branch extent but keeps the enclosing slice's walk."""
        end = start + len(code)

        def context() -> _Walk:
            return walk or _Walk(section.index, start, end, name)

        recorded = self._relocs_in(section.index, start, end)
        sites = [self._resolve(reloc, context(), depth) for reloc in recorded]
        if section.executable and (walk is None or self.arch == "x86_32"):
            adapter = get_adapter(THUMB if walk is None and self.symbol(name).is_thumb else self.arch)
            taken = covered_bytes(adapter, sites)
            at_offset = {reloc.offset: i for i, reloc in enumerate(recorded)}
            wrap = 1 << (64 if "_64" in self.arch else 32)
            fields = adapter.pcrel_fields(code, start, sites)
            if sites and isinstance(adapter, ShAdapter):
                edges = {f.target - start + d for f in fields if f.read_width for d in (0, f.read_width)}
                sites = check_literal_boundaries(sites, edges)
            for found in fields:
                target = found.target - wrap if found.target >= wrap // 2 else found.target
                i = at_offset.get(found.offset)
                trailing = found.insn_end - found.offset - found.width
                if i is not None and trailing and self.format_name == "elf":
                    # ELF addends count back from the end of the instruction, past any immediate.
                    longer = dataclasses.replace(recorded[i], addend=recorded[i].addend + trailing)
                    sites[i] = self._resolve(longer, context(), depth)
                if not found.inside(start, len(code)) and taken.isdisjoint(found.byte_range):
                    if found.read_width:
                        cell = section.data[target : target + found.read_width]
                        nested = self._references(section, target, cell, name, context(), depth + 1)
                        sites.append(literal_site(found, section, target, adapter, nested))
                    elif walk and not self._covering(section.index, target):
                        sites.append(RelocSite(found.offset, found.kind, "outside", f"{target:#x}"))
                    else:
                        sites.append(self._describe(found.offset, found.kind, section, target, None,
                                                    context(), depth))
        return sites

    def resolve_const_bytes(self, reloc: RelocSite) -> bytes | None:
        """Constant target bytes with relocated fields zeroed, or None for a nonconstant."""
        return self._resolve(reloc, _Walk(-1, 0, 0, ""), 0).target_const_bytes

    def _relocs_in(self, index: int, start: int, end: int) -> Sequence[RelocSite]:
        relocs = self.relocs_by_section.get(index, ())
        sh = self.arch in ("sh2_be", "sh4_le")
        first = start - MAX_FIELD_WIDTH + 1 if sh else start
        low = bisect.bisect_left(relocs, first, key=lambda reloc: reloc.offset)
        high = bisect.bisect_left(relocs, end, key=lambda reloc: reloc.offset)
        if sh:
            return [site for r in relocs[low:high] if (site := bounded_site(r, r.offset, start, end))]
        return [dataclasses.replace(r, offset=r.offset - start) for r in relocs[low:high]]

    def _resolve(self, reloc: RelocSite, walk: _Walk, depth: int) -> RelocSite:
        if reloc.target_kind == "invalid":
            return reloc
        symbol = self._symbol_by_name[reloc.target_name]
        if symbol.section_index is not None:
            section = self._section_by_index[symbol.section_index]
            address = symbol.offset + reloc.addend
            named = None if symbol.storage_class == "section" else symbol
            if reloc.kind in BRANCH_KINDS and section.index == walk.section and walk.start <= address < walk.end:
                named = None  # A branch addend may reach this slice from a symbol outside it.
            reloc = self._describe(reloc.offset, reloc.kind, section, address, named, walk, depth)
        if self._defines_vector_twin(symbol.name):
            reloc = dataclasses.replace(reloc, has_vector_twin=True)
        return reloc

    def _defines_vector_twin(self, name: str) -> bool:
        if not name.startswith(SCALAR_DELETE):
            return False
        twin = self._symbol_by_name.get(VECTOR_DELETE + name.removeprefix(SCALAR_DELETE))
        return twin is not None and twin.section_index is not None and not twin.is_weak

    def _describe(
        self, offset: int, kind: str, section: SectionView, address: int,
        symbol: SymbolDef | None, walk: _Walk, depth: int,
    ) -> RelocSite:
        """Describe the target at `address` in `section`, which `symbol` names if it is known."""
        anchor = symbol.offset if symbol else address
        if section.index == walk.section and walk.start <= anchor < walk.end:
            if (symbol and self.arch == "x86_32" and symbol.storage_class != "external"
                    and _INITIALIZER.fullmatch(symbol.name) and not anchor <= address < anchor + symbol.size):
                return RelocSite(offset, kind, "outside", symbol.name, address - anchor)
            return RelocSite(offset, kind, "self", walk.name, address - walk.start)
        if symbol is None:
            if not 0 <= address <= section.size:
                return RelocSite(offset, kind, "outside", f"{address - walk.start:#x}")
            symbol = self._covering(section.index, address)
        low, high = self._extent(section, address, symbol)
        name, addend = symbol.name if symbol else f"{section.name}+{address:#x}", address - low
        is_static = symbol is not None and symbol.storage_class != "external"
        if section.bss:
            return RelocSite(offset, kind, "bss", name, addend, is_local=is_static)
        local_label = self.arch == "x86_32" and is_static and _INITIALIZER.fullmatch(name)
        eh = self.arch == "x86_32" and self.format_name == "coff" and contribution(section, name)
        # Ordinary data can hold FuncInfo and unwind tables. Named callees remain functions.
        eh = eh or (walk.in_eh and not section.executable)
        if eh and not belongs_to(section, walk.section, self._section_by_index):
            return RelocSite(offset, kind, "invalid", f"wrong EH association for {name}")
        if section.executable and not _is_anonymous(symbol) and not (local_label or eh):
            return RelocSite(offset, kind, "function", name, addend)
        target_kind = "code" if section.executable else "const" if section.readonly else "data"
        is_local = symbol is None or is_static or eh
        table = self.arch == "x86_32" and name.startswith("??_7")
        if not is_local and not table and (depth or not section.readonly):
            return RelocSite(offset, kind, target_kind, name, addend)
        # Only a completed expansion can supply the body of a later reference.
        # A back edge still hits seen while its initializer is being described.
        key = section.index, low, name
        if (local_label or eh or table) and (prior := walk.expanded.get(key)):
            return dataclasses.replace(prior, offset=offset, kind=kind, addend=addend)
        if (section.index, low) in walk.seen or depth >= _MAX_DEPTH:
            if eh:
                return RelocSite(offset, kind, "invalid", f"incomplete EH graph at {name}")
            return RelocSite(offset, kind, "unexpanded", name, addend, is_local=is_static)
        walk.seen.add((section.index, low))
        content = section.read(low, high - low)
        if eh and not walk.in_eh:
            walk = dataclasses.replace(walk, in_eh=True)
        nested = tuple(self._references(section, low, content, name, walk, depth + 1))
        if nested and has_adapter(self.arch):
            content = get_adapter(self.arch).mask_relocs(content, nested)
        encoded = base64.b64encode(content).decode("ascii")
        site = RelocSite(
            offset, kind, target_kind, name, addend, encoded, nested, is_local=is_static,
            target_section=section.name if local_label or eh else None,
        )
        if local_label or eh or table:
            walk.expanded[key] = site
        return site

    def _covering(self, index: int, address: int) -> SymbolDef | None:
        symbols = self._layout.get(index, [])
        before = bisect.bisect_right(symbols, address, key=lambda symbol: symbol.offset)
        if not before:
            return None
        symbol = symbols[before - 1]
        return symbol if address < symbol.offset + symbol.size else None

    def _extent(
        self, section: SectionView, address: int, symbol: SymbolDef | None
    ) -> tuple[int, int]:
        """Range of the object at `address`. Without a symbol to end it, a mergeable constant is
        one entry; anything else runs to the next symbol, too long rather than too short."""
        if symbol:
            return symbol.offset, symbol.offset + symbol.size
        width = section.entry_size
        if section.is_strings and width:
            end = address
            while end < section.size and any(section.read(end, min(width, section.size - end))):
                end += width
            return address, min(end + width, section.size)
        if width:
            return address, min(address + width, section.size)
        later = (s.offset for s in self._layout.get(section.index, []) if s.offset > address)
        return address, next(later, section.size)
