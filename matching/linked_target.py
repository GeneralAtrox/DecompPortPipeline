"""Resolve the fields a compiled slice names against the bytes of a linked image."""
from __future__ import annotations

import base64
import bisect
import dataclasses
from collections import defaultdict
from typing import Callable, Collection, Iterable, Mapping, Sequence

from arch import ArchError, get_adapter
from arch.sh import ShAdapter
from core.schema import RelocSite, SliceRecord
from formats import BinaryImage, FormatError
from formats.base import (
    READ_ONLY_NAMES, SCALAR_DELETE, VECTOR_DELETE, WRITABLE_NAMES, SectionView, address_site,
)
from formats.win32_eh import eh_extent_problem
from formats.win64_eh import exception_site
from formats.win64_pdata import Win64PeImage
from matching.address_proof import ABSOLUTE_KINDS
from matching.field_proof import PROOF_ARCHES, checked, linked_addresses
from matching.jump_tables import ENTRY, is_code_table, is_cut_from, is_whole_table
from matching.linked_addrs import (
    gp_evidence, HIGH_HALF as _HIGH, SMALL_DATA_KIND, SMALL_DATA_REGISTERS, join_halves as _join_halves,
    signed16 as _signed16, small_data_bases as _small_data_bases, small_data_register,
)
from matching.msvc_sym import lookup_symbol_vas
from matching.reloc_compare import is_named, is_real_name, stated_address, without_local_index
from symbols.win32_vtable import Win32Tables

_LOW, _UNKNOWN = "R_PPC_ADDR16_LO", "unresolved"
_SMALL_DATA_BANKS = {2: frozenset({".sdata2", ".sbss2"}), 13: frozenset({".sdata", ".sbss"})}
_THREAD_BLOCK = {"__except_list": 0, "__tls_array": 0x2C}


class LinkedTarget:
    """Linked image prepared once for target slicing (`symbols`, `sections`, `inferred`, `outside`, `sizes`)."""

    def __init__(
        self, image: BinaryImage,
        symbols: Mapping[str, int | Collection[int]] | None = None,
        sections: Mapping[str, tuple[int, int]] | None = None,
        inferred: Mapping[str, int] | None = None,
        outside: Callable[[bytes, Sequence[RelocSite], str | None], Collection[int]] | None = None,
        sizes: Iterable[tuple[int, str, int]] = (),
        *, gp_base: int | None = None,
    ) -> None:
        self.image = image
        self._adapter = get_adapter(image.arch)
        self._sections, self._inferred = dict(sections or {}), dict(inferred or {})
        self._outside = outside or (lambda code, sites, name: ())
        if unknown := self._sections.keys() - READ_ONLY_NAMES - WRITABLE_NAMES:
            raise FormatError(f"not known whether {sorted(unknown)} are read-only")
        # By place, as each file may have its own `@14`. A size of 0 tells nothing.
        self._sizes_at: dict[int, set[tuple[str, int]]] = defaultdict(set)
        self._wrap = (1 << (64 if "_64" in image.arch else 32)) - 1
        self._vas_of: dict[str, set[int]] = defaultdict(set)  # local names may come up repeatedly
        for symbol in image.defined_symbols():
            if is_named(symbol.name):
                self._vas_of[symbol.name].add(symbol.va)
            if symbol.size:
                self._sizes_at[symbol.va].add((symbol.name, symbol.size))
        for va, name, known_size in sizes:
            self._sizes_at[va].add((name, known_size))
        for name, known in (symbols or {}).items():
            if is_named(name):
                self._vas_of[name] = {known} if isinstance(known, int) else set(known)
        self._name_at: dict[int, str] = {}
        for name, vas in self._vas_of.items():
            for va in vas:
                self._name_at.setdefault(va, name)
        self._named = sorted(self._name_at) if self._inferred else []
        self._tables = Win32Tables(image, self._name_at) if image.arch == "x86_32" else None
        if image.arch == "x86_32":
            for name, offset in _THREAD_BLOCK.items():
                self._vas_of.setdefault(name, {offset})
        self._bases = _small_data_bases(image, self._vas_of) if image.arch == "ppc_32_be" else {}
        self._gp = gp_evidence(image, self._vas_of, gp_base)

    def slice_for(self, compiled: SliceRecord, *, va: int | None = None, size: int | None = None) -> SliceRecord:
        """Resolve the compiled sites in an independently sized target."""
        name = compiled.symbol_id
        va = self._address_of(name) if va is None else va
        tagged = va
        if va is not None and self.image.arch in ("arm_32_le", "thumb_32_le"):
            va &= ~1
        if isinstance(self.image, Win64PeImage) and va is not None and (entry := self.image.pdata.at(va)):
            size = entry.function_bytes
        size = self._size_at(name, va) if size is None else size
        if va is None or size is None or size <= 0:
            missing = "address" if va is None else "size"
            raise FormatError(f"the {missing} of {name} in {self.image.binary_id} is not known")
        section = self.image.section_at(va, size)
        code = section.read(va - section.va, size)
        data = not section.executable and not compiled.executable
        relocs = compiled.relocs
        if isinstance(self._adapter, ShAdapter):
            relocs = self._adapter.checked_sites(compiled.raw_bytes, compiled.va, relocs, compiled.executable)
            relocs = self._adapter.checked_sites(code, va, relocs, section.executable,
                                                 resolve=lambda key: self._address_of(key, strict=False))
        sites = self._describe_all(relocs, code, va, range(va, va + size), name,
                                   data=data, candidate=(compiled.raw_bytes, compiled.va, tagged))
        result = self.image.slice_va(tagged, size, name, sites)
        return dataclasses.replace(result, gp_base=self._gp) if self._gp is not None else result

    def _address_of(self, name: str, *, strict: bool = True) -> int | None:
        vas = self._vas_of.get(name, ())
        if len(vas) > 1:
            if not strict:
                return None
            raise FormatError(f"{name} is at {len(vas)} addresses; say which one is meant")
        return next(iter(vas), stated_address(name))

    def _size_at(self, name: str, va: int | None) -> int | None:
        known = self._sizes_at.get(va, ())
        sizes = {size for one, size in known if one == name} or {size for _, size in known}
        return sizes.pop() if len(sizes) == 1 else None

    def _recorded(self, va: int, size: int) -> dict[int, RelocSite]:
        """Only .rel modules have fields the loader has yet to write."""
        if self.image.format_name != "rel":
            return {}
        found = {}
        for site in self.image.fixups_in(va, size):
            start, _ = self._adapter.reloc_field(site.kind, site.offset)
            if start in found:
                raise FormatError(f"duplicate REL relocation at {va + start:#x}")
            found[start] = site
        return found

    def _describe_all(
        self, sites: Sequence[RelocSite], code: bytes, va: int, span: range, symbol_id: str,
        *, data: bool = False, in_eh: bool = False, candidate: tuple[bytes, int, int] = (b"", 0, 0),
    ) -> list[RelocSite]:
        """The target's counterparts of the compiled `sites` in `code`, which is at `va`."""
        recorded = self._recorded(va, len(code))
        addresses, invalid = self._addresses(code, va, sites, recorded, data, candidate)
        found, outside = [], self._outside(code, sites, symbol_id if va == span.start else None)
        strays = self._strays(sites, addresses, outside) if self._inferred or outside else {}
        for site in sites:
            start, mask = self._adapter.reloc_field(site.kind, site.offset)
            if start >= len(code) or (start + len(mask) > len(code) and site.target_kind != "invalid"):
                continue
            record, address = recorded.get(start), addresses.get(site.offset)
            if site.offset in invalid or site.target_kind == "invalid":
                found.append(site if site.target_kind == "invalid" else
                             RelocSite(site.offset, site.kind, "invalid", "incompatible instruction"))
                continue
            if record and address is None:  # it refers to a module that is not at hand
                found.append(record)
                continue
            if record:  # its kind is the target's, whatever the compiled one is
                site = dataclasses.replace(site, offset=record.offset, kind=record.kind)
            if site.offset in strays:
                name = strays[site.offset]
                found.append(RelocSite(site.offset, site.kind, "address", name))
                continue
            register = small_data_register(code, start) if site.kind == SMALL_DATA_KIND else None
            made = self._describe(site, address, span, symbol_id, register, in_eh=in_eh)
            if made.target_const_bytes and is_code_table(site, len(span)):
                others = {
                    (addresses[one.offset] - one.addend & self._wrap) + size for one in sites
                    if one.offset in addresses and one.target_name != site.target_name
                    for size in (0, len(one.target_const_bytes or b""))
                }  # fmt: skip
                base, size = address - site.addend & self._wrap, len(made.target_const_bytes)
                if not self._is_whole_table(base, size, span, others):
                    made = dataclasses.replace(made, target_const_bytes_b64=None, target_relocs=())
            if self.image.arch in PROOF_ARCHES and address is not None:
                made = dataclasses.replace(made, symbol_va=(address - made.addend) & self._wrap)
            found.append(made)
        return found

    def _is_whole_table(self, base: int, size: int, span: range, others: Collection[int]) -> bool:
        """`others` are where begins and ends what else the function refers to."""
        edges = {place for start, length in self._sections.values() for place in (start, start + length)}
        edges.update(others, self._name_at, self._sizes_at)
        edges.update(va + one & self._wrap for va, known in self._sizes_at.items() for _, one in known)
        is_cut = is_cut_from(base, size, self._sizes_at, self._wrap)
        return not is_cut and is_whole_table(base, size, span, edges, self._pointer_at)

    def _pointer_at(self, va: int) -> int:
        """The address that a word of data holds; -1 where there is none."""
        section = self._section(va, ENTRY)
        if section is None or section.bss:
            return -1
        if self.image.format_name == "rel":
            record = self._recorded(va, ENTRY).get(0)
            address = record and stated_address(record.target_name)
            return -1 if address is None else address + record.addend & self._wrap
        return int.from_bytes(section.read(va - section.va, ENTRY), self.image.endianness)

    def _addresses(
        self, code: bytes, va: int, sites: Sequence[RelocSite],
        recorded: Mapping[int, RelocSite], data: bool, candidate: tuple[bytes, int, int],
    ) -> tuple[dict[int, int], set[int]]:
        """Resolved addresses including addends, and offsets whose instructions contradict the sites."""
        found, halves, invalid = {}, [], set()
        if sites and not isinstance(self._adapter, ShAdapter):
            adapter = get_adapter(self.image.code_arch(candidate[2] if candidate[0] else va))
            for (raw, base), linked in (((code, va), True), (candidate[:2], False)):
                if raw:
                    rows = checked(adapter, raw, sites, base, linked, data)
                    invalid.update(s.offset for s in rows if s.target_kind == "invalid")
            if adapter.name in PROOF_ARCHES:
                return linked_addresses(adapter, code, sites, va, data, self._gp), invalid
        absolute = data and (self.image.arch != "x86_32" or all(s.kind in ABSOLUTE_KINDS for s in sites))
        fields = [] if absolute else self._adapter.pcrel_fields(code, va, sites, linked=True)
        targets = {field.offset: field.target for field in fields}
        for site in sites:
            if site.target_kind == "invalid":
                continue
            start, mask = self._adapter.reloc_field(site.kind, site.offset)
            if start + len(mask) > len(code):
                continue
            field = int.from_bytes(code[start : start + len(mask)], self.image.endianness)
            record = recorded.get(start)
            if site.offset in invalid or record and record.offset != site.offset:
                invalid.add(site.offset)
                continue
            if record:
                address = stated_address(record.target_name)
                if address is not None:
                    found[site.offset] = address + record.addend & self._wrap
            elif site.kind == "IMAGE_REL_AMD64_ADDR32NB" and isinstance(self.image, Win64PeImage):
                found[site.offset] = self.image.base_va + field
            elif site.kind.startswith("IMAGE_REL_AMD64_REL32"):
                tail = int(site.kind.removeprefix("IMAGE_REL_AMD64_REL32").lstrip("_") or 0)
                address = va + start + 4 + tail + int.from_bytes(code[start:start + 4], "little", signed=True)
                if not data and targets.get(start) not in (address, address - site.addend):
                    invalid.add(site.offset)
                found[site.offset] = address
            elif start in targets:
                found[site.offset] = targets[start]
            elif self.image.format_name == "rel":
                continue  # without a record the field is not an address
            elif site.kind in _HIGH or site.kind == _LOW:
                halves.append((site, field))
            elif site.kind == SMALL_DATA_KIND:
                base = self._bases.get(small_data_register(code, start))
                if base is not None:
                    found[site.offset] = base + _signed16(field & 0xFFFF) & self._wrap
            elif site.kind in ("R_SH_REL32", "SYSROF_REL32"):
                found[site.offset] = (va + start + field) & self._wrap
            elif site.kind in ABSOLUTE_KINDS:
                found[site.offset] = field
        if halves:
            found |= _join_halves(code, halves)
        return found, invalid

    def _describe(
        self, site: RelocSite, address: int | None, span: range, symbol_id: str,
        register: int | None = None, *, in_eh: bool = False,
    ) -> RelocSite:
        """The target's counterpart of a compiled site, whose field refers to `address`."""
        if address is None:
            strict = self.image.arch in ("ppc_32_be", "ppc_64_be", "x86_64", *PROOF_ARCHES)
            return RelocSite(site.offset, site.kind, "invalid" if strict else "address", _UNKNOWN)
        local = site.target_kind == "self"
        named_call = not local and self.image.arm_branch_to_function(site.kind, address)
        if (address in span and site.target_kind != "literal" and not named_call) or (local and address == span.stop):
            twin = self._has_vector_twin(symbol_id, span.start)
            return RelocSite(site.offset, site.kind, "self", symbol_id, address - span.start, has_vector_twin=twin)
        base = address - site.addend & self._wrap
        length = len(site.target_const_bytes or b"")
        section = self._section(base, length)
        if self._tables or isinstance(self.image, Win64PeImage):
            wanted, sizes = without_local_index(site.target_name), self._sizes_at.get(base, ())
            # Follow expanded contributions without requiring bodies for ordinary callees.
            in_eh = exception_site(site) or (in_eh and site.target_kind in ("const", "data", "code"))
            problem = eh_extent_problem(wanted, length, sizes) if in_eh else None
            if self._tables and not problem and site.target_kind in ("const", "data"):
                problem = self._tables.problem(base, wanted, length, sizes)
            if not problem and site.is_local and site.target_kind == "code" and length > 0:
                if any(0 < sym_sz < length for _, sym_sz in sizes):
                    problem = f"local code thunk {wanted} exceeds target symbol at {base:#x}"
            if problem:
                return RelocSite(site.offset, site.kind, "invalid", problem)
        bank, held_by = _SMALL_DATA_BANKS.get(register), self._section_name(base, section)
        if bank and held_by and held_by not in bank:
            # No linker writes that. It is no address either, which a name such as `lbl_80310B3C` would match.
            return RelocSite(site.offset, site.kind, "address", f"{held_by} through r{register}")
        storage = self._storage(site, base, section, register)
        # Each file has its own copy of a `static` constant, and symbols.txt may not list them all.
        has_copies = site.is_local and storage == "const"
        name = self._name(base, site.target_name, by_content=has_copies)
        plain = RelocSite(
            site.offset, site.kind, storage, name, site.addend,
            has_vector_twin=self._has_vector_twin(without_local_index(name), base),
        )
        if section is None or section.bss or not site.target_const_bytes:
            return plain
        if not has_copies and self._is_elsewhere(site.target_name, base):
            return plain  # equal content there proves nothing
        if site.target_kind == "literal" and base + length > section.va + len(section.data):
            return RelocSite(site.offset, site.kind, "invalid", "incomplete literal")
        content = section.read(base - section.va, length)
        try:
            nested = self._describe_all(site.target_relocs, content, base, span, symbol_id,
                                        data=storage in ("const", "data", "unclassified"), in_eh=in_eh)
            starts = {self._adapter.reloc_field(s.kind, s.offset)[0] for s in nested}
            records = self._recorded(base, len(content)).items()  # .rel data pointers absent from object
            nested += [record for start, record in records if start not in starts]
            content = self._adapter.mask_relocs(content, nested)
        except (ArchError, FormatError):  # the range cuts a pointer in two: another object
            return plain
        encoded = base64.b64encode(content).decode("ascii")
        return dataclasses.replace(plain, target_const_bytes_b64=encoded, target_relocs=tuple(nested))

    def _section(self, address: int, size: int) -> SectionView | None:
        try:
            return self.image.section_at(address, max(size, 1))
        except FormatError:
            return None

    def _listed_section(self, address: int) -> str | None:
        places = self._sections.items()
        return next((name for name, (start, size) in places if start <= address < start + size), None)

    def _section_name(self, address: int, section: SectionView | None) -> str | None:
        """The original name of the section at `address`, where that is known. A .dol does not tell:
        its `.bss` may hold `.sbss` and `.sbss2` too."""
        is_named = section is not None and section.access_known and self.image.format_name != "dol"
        return self._listed_section(address) or (section.name if is_named else None)

    def _storage(
        self, site: RelocSite, address: int, section: SectionView | None, register: int | None
    ) -> str:
        """The target_kind of what is at `address`, from the target's side alone."""
        if section is None:
            return "address"
        if section.bss:
            return "bss"
        if section.executable and site.target_kind not in ("const", "data"):
            return "code" if site.target_const_bytes else "address"
        if name := self._listed_section(address):
            return "const" if name in READ_ONLY_NAMES else "data"
        if section.access_known:
            return "const" if section.readonly else "data"
        if register in SMALL_DATA_REGISTERS:
            return "const" if register == 2 else "data"
        return "unclassified"

    def _strays(
        self, sites: Sequence[RelocSite], addresses: Mapping[int, int], outside: Collection[int]
    ) -> dict[int, str]:
        """{offset of a site: what is known where it leads}, if it is one of those `outside`, or starts at
        an inferred name and leads out of that variable, or to where another name is known. Loops end at
        the address behind a variable, so for one that is known to be there that is no fault. Of any other
        the reference proves nothing, whatever else the code refers to."""
        found = {}
        for site in sites:
            name, address = without_local_index(site.target_name), addresses.get(site.offset)
            if address is not None and site.offset in outside:
                there, known = address_site(0, "", address).target_name, self._name_at.get(address)
                # A register may lead out of the variable that is known to be right here.
                found[site.offset] = there if known in (None, name) else known
                continue
            if address is None or (size := self._inferred.get(name)) is None:
                continue
            last = bisect.bisect_right(self._named, address) - 1
            other = self._named[last] if last >= 0 else address
            if address - site.addend < other and address not in self._vas_of.get(name, ()):
                found[site.offset] = self._name_at[other]
            elif not 0 <= site.addend <= size:
                found[site.offset] = address_site(0, "", address).target_name
        return found

    def _is_elsewhere(self, wanted: str, address: int) -> bool:
        """Whether the image is known to have `wanted` at other addresses only."""
        name = without_local_index(wanted)
        known = lookup_symbol_vas(self._vas_of, name)
        return is_real_name(name) and bool(known) and address not in known

    def _has_vector_twin(self, name: str, address: int) -> bool:
        """Whether the class has a vector deleting destructor of its own, elsewhere than here."""
        twin = VECTOR_DELETE + name.removeprefix(SCALAR_DELETE)
        return name.startswith(SCALAR_DELETE) and address not in self._vas_of.get(twin, {address})

    def _name(self, address: int, wanted: str, *, by_content: bool = False) -> str:
        """The name to show for an address; disambiguate multi-address names with `#va` or address."""
        plain = address_site(0, "", address).target_name
        name = without_local_index(wanted)
        known = lookup_symbol_vas(self._vas_of, name)
        if address in known:
            if len(known) == 1:
                return name
            return plain if by_content else f"{name}#{address}"
        found = self._name_at.get(address)
        if found is None or stated_address(wanted) is not None:
            return plain
        if (not is_real_name(name) or name.startswith(("??_C@", "__real@", "__xmm@", "__vmx@"))) and (
            stated_address(found) is not None
            or found.lstrip("_").startswith(("str_", "lbl_", "flt_", "dbl_", "unk_", "dat_", "g_0x"))
        ):
            return plain
        if len(self._vas_of.get(found, ())) == 1:
            return found
        return plain if by_content and not is_real_name(name) else f"{found}#{address}"
