"""The adapter for SuperH, SH-2 (big-endian) and SH-4 (little-endian)."""
from __future__ import annotations

from collections import Counter
from dataclasses import replace
from typing import Callable, Literal, Sequence

import capstone

from arch.base import ArchAdapter, ArchError, DecoderPool, FrameInfo, InsnView, PcRelField
from arch.sh_code import CodeText, follow, sweep
from arch.sh_insns import NOP, branch_of, halfwords, pool_load, shifted_reference, sign_extend
from core.schema import RelocSite, SliceRecord

_MAX_ALIGNMENT = 32
_PROLOGUE_INSNS = 40

FieldClass = Literal["abs32", "abs16", "abs8", "rel", "branch12", "branch8", "pool", "switch"]
# class: (bytes, bits that the linker writes, the names that ELF, COFF and SYSROF have for it)
_FIELDS: dict[FieldClass, tuple[tuple[int, int, str], ...]] = {
    "abs32": ((4, 0xFFFFFFFF, "R_SH_DIR32 R_SH_IMM32 SYSROF_DIR32"),),
    "abs16": ((2, 0xFFFF, "R_SH_DIR16 R_SH_IMM16 SYSROF_DIR16"),),
    "abs8": ((1, 0xFF, "R_SH_DIR8 R_SH_IMM8 SYSROF_DIR8"),),
    "rel": ((4, 0xFFFFFFFF, "R_SH_REL32 SYSROF_REL32"), (2, 0xFFFF, "SYSROF_REL16")),
    "branch12": ((2, 0x0FFF, "R_SH_IND12W R_SH_PCDISP SYSROF_PCREL12"),),
    "branch8": ((2, 0x00FF, "R_SH_DIR8WPN R_SH_PCDISP8BY2 SYSROF_PCREL8"),),
    "pool": ((2, 0x00FF, "R_SH_DIR8WPL R_SH_DIR8WPZ R_SH_PCRELIMM8BY4 R_SH_PCRELIMM8BY2"),),
    "switch": (
        (1, 0xFF, "R_SH_SWITCH8 SYSROF_SWITCH8"),
        (2, 0xFFFF, "R_SH_SWITCH16 SYSROF_SWITCH16"),
        (4, 0xFFFFFFFF, "R_SH_SWITCH32 SYSROF_SWITCH32"),
    ),
}
KINDS: dict[str, tuple[FieldClass, int, int]] = {
    kind: (name, width, mask)
    for name, rows in _FIELDS.items()
    for width, mask, kinds in rows
    for kind in kinds.split()
}
BRANCH_KINDS = {kind for kind, (field, _, _) in KINDS.items() if field in ("branch12", "branch8")}
MAX_FIELD_WIDTH = max(width for _, width, _ in KINDS.values())


def bounded_site(site: RelocSite, at: int, start: int, end: int) -> RelocSite | None:
    """Rebase an intersecting field. Keep a cut field as evidence at its first visible byte."""
    if site.kind not in KINDS:
        raise ArchError(f"unknown SuperH relocation kind {site.kind!r}")
    stop = at + KINDS[site.kind][1]
    if stop <= start or at >= end:
        return None
    if at < start or stop > end:
        return RelocSite(max(0, at - start), site.kind, "invalid", "relocation crosses boundary")
    return replace(site, offset=at - start)


def check_literal_boundaries(sites: Sequence[RelocSite], edges: set[int]) -> list[RelocSite]:
    """An edge may coincide with either end of a field but never split it."""
    checked = []
    for site in sites:
        start = site.offset
        if not edges.isdisjoint(range(start + 1, start + KINDS[site.kind][1])):
            site = RelocSite(start, site.kind, "invalid", "relocation crosses literal boundary")
        checked.append(site)
    return checked


def compatible_field(kind: str, word: int) -> bool:
    """The opcode, including the scale of a pool displacement, must survive linking."""
    field = KINDS[kind][0]
    if field == "branch12":
        return word >> 12 in (0xA, 0xB)
    if field == "branch8":
        branch = branch_of(word, 0)
        return bool(branch and branch.kind[:2] in ("bt", "bf"))
    if field == "pool":
        if kind in ("R_SH_DIR8WPZ", "R_SH_PCRELIMM8BY2"):
            return word >> 12 == 9
        return word >> 12 == 0xD or word >> 8 == 0xC7
    return False


def _halfword_safe(record: SliceRecord, fields: Sequence[PcRelField]) -> bool:
    # pcrel_fields sweeps instructions only. Both mov.l and mova use DIR8WPL,
    # even though mova computes an address without reading the literal.
    aligned = {"R_SH_DIR8WPL", "R_SH_PCRELIMM8BY4"}
    if not record.executable or record.size % 2 or record.va % 2:
        return False
    if any(field.kind in aligned or field.read_width == 4 for field in fields):
        return False
    return all(site.kind not in aligned and KINDS[site.kind][1] < 4 for site in record.relocs)


def placement_errors(
    target: SliceRecord, wanted: Sequence[PcRelField], compiled: SliceRecord, made: Sequence[PcRelField],
) -> list[tuple[int, str]]:
    """The linker may move a section. An assembler-resolved load must keep its offset."""
    errors = []
    align = compiled.section_alignment or 1
    delta = target.va - compiled.va
    if target.linked and not compiled.linked:
        # Even a weakly aligned section can contain references that round the PC down.
        misaligned = delta % align != 0 and align != 4
        unsafe_shift = delta % 4 == 2 and not (
            _halfword_safe(target, wanted) and _halfword_safe(compiled, made)
        )
        if delta % 2 or misaligned or unsafe_shift:
            errors.append((0, f"placement violates section alignment {align}"))
    if not compiled.executable:
        return errors
    if target.va % 2 or compiled.va % 2:
        errors.append((0, "unaligned SuperH instruction"))
    offsets = {f.offset: f.target - target.va for f in wanted}
    literal_sites = {s.offset for s in compiled.relocs if s.target_kind == "literal"}
    order = "big" if compiled.arch == "sh2_be" else "little"
    code = compiled.raw_bytes
    for field in made:
        at = field.offset
        word = int.from_bytes(code[at:at + 2], order)
        if shifted_reference(word, compiled.va + at, target.va + at):
            errors.append((at, "placement changes PC-relative offset"))
        elif at in literal_sites and field.target - compiled.va != offsets.get(at):
            errors.append((at, "literal pool offset differs"))
    for record, fields in ((target, wanted), (compiled, made)):
        sites = {site.offset: site for site in record.relocs}
        for field in fields:
            if field.read_width and not field.inside(record.va, record.size):
                site = sites.get(field.offset)
                if not site or len(site.target_const_bytes or b"") < field.read_width:
                    errors.append((field.offset, "missing complete literal"))
    return errors


class ShAdapter(ArchAdapter):
    def __init__(self, name: str) -> None:
        if name not in ("sh2_be", "sh4_le"):
            raise ArchError(f"no SuperH variant {name!r}")
        self.name, self.endian = name, ">" if name == "sh2_be" else "<"
        mode = capstone.CS_MODE_SH2 | capstone.CS_MODE_BIG_ENDIAN
        if name == "sh4_le":
            mode = capstone.CS_MODE_SH4 | capstone.CS_MODE_SHFPU | capstone.CS_MODE_LITTLE_ENDIAN
        self._decoders = DecoderPool(capstone.CS_ARCH_SH, mode)

    def disasm(self, code: bytes, base_va: int = 0) -> list[InsnView]:
        return [
            InsnView(address - base_va, size, mnemonic, text, code[address - base_va :][:size])
            for address, size, mnemonic, text in self._decoders.get().disasm_lite(code, base_va)
        ]

    def reloc_field(self, kind: str, offset: int) -> tuple[int, bytes]:
        if kind not in KINDS:
            raise ArchError(f"{self.name}: unknown relocation kind {kind!r}")
        _, width, mask = KINDS[kind]
        return offset, mask.to_bytes(width, "big" if self.endian == ">" else "little")

    def mask_relocs(self, code: bytes, relocs: Sequence[RelocSite]) -> bytes:
        # A boundary error has no complete field in this slice and must never erase bytes.
        return super().mask_relocs(code, [s for s in relocs if s.target_kind != "invalid"])

    def _data_offsets(self, relocs: Sequence[RelocSite]) -> list[int]:
        """Halfwords that hold a relocated constant, so that they are no instructions."""
        found = []
        for site in relocs:
            name, width, _ = KINDS.get(site.kind, ("", 0, 0))
            if name in ("abs32", "abs16", "abs8", "rel", "switch"):
                found += range(site.offset & ~1, site.offset + width, 2)
        return found

    def valid_literal(self, cell: bytes, sites: Sequence[RelocSite]) -> bool:
        """Pool cells hold data even when they live in an executable section."""
        checked = self.checked_sites(cell, 0, sites, executable=False)
        return all(site.target_kind != "invalid" for site in checked)

    def _branch_targets(
        self, text: CodeText, sites: Sequence[RelocSite], resolve: Callable[[str], int | None] | None,
    ) -> dict[int, tuple[int, ...]]:
        """A relocated branch never uses its encoded displacement, even without a known symbol."""
        targets: dict[int, tuple[int, ...]] = {}
        for site in sites:
            pc = text.base + site.offset
            if site.kind not in BRANCH_KINDS or not text.base <= pc < text.end or pc % 2:
                continue
            # An empty entry suppresses follow's default edge to the unpatched displacement.
            targets[pc] = ()
            if site.target_kind == "invalid":
                continue
            if site.target_kind == "self":
                anchor = text.base
            else:
                anchor = resolve(site.target_name) if resolve else None
            if anchor is None:
                continue
            dest = (anchor + site.addend) & 0xFFFFFFFF
            if text.base <= dest < text.end and not dest % 2:
                targets[pc] = (dest,)
        return targets

    def checked_sites(
        self, code: bytes, base: int, sites: Sequence[RelocSite], executable: bool,
        *, resolve: Callable[[str], int | None] | None = None,
    ) -> tuple[RelocSite, ...]:
        """Never let a data mask declare the instructions it would erase to be data."""
        if not sites:
            return ()
        text = CodeText(code, base, self.endian)
        reach = None
        if executable and text.words:
            targets = self._branch_targets(text, sites, resolve)
            reach = follow(text, base, include_calls=True, relocated=targets)
        instructions = reach.code if reach else set()
        refs = [r for r in reach.refs if r.width] if reach else []
        cells = {at for r in refs for at in range(r.address, r.address + r.width, 2)}
        boundaries = {edge - base for r in refs for edge in (r.address, r.address + r.width)}
        if boundaries:
            sites = check_literal_boundaries(sites, boundaries)
        # Count the whole field, even when the linker writes only a few bits of it.
        spans = [range(s.offset, s.offset + len(self.reloc_field(s.kind, s.offset)[1])) for s in sites]
        owners = Counter(at for span in spans for at in span)
        checked = []
        for site, span in zip(sites, spans):
            field, width, _ = KINDS[site.kind]
            offset, address = site.offset, base + site.offset
            if site.target_kind == "invalid":
                checked.append(site)
                continue
            if any(owners[at] > 1 for at in span):
                checked.append(RelocSite(offset, site.kind, "invalid", "overlapping relocations"))
                continue
            if site.target_relocs and (site.target_kind == "literal" or field == "pool"):
                if not self.valid_literal(site.target_const_bytes, site.target_relocs):
                    checked.append(RelocSite(offset, site.kind, "invalid", "invalid literal relocation"))
                    continue
            if field in ("branch12", "branch8", "pool"):
                valid = (executable and not address % 2 and address not in cells
                         and offset + 2 <= len(code) and compatible_field(site.kind, text.words[offset // 2]))
            else:
                valid = (offset + width <= len(code)
                         and instructions.isdisjoint(range(address & ~1, address + width, 2)))
            checked.append(site if valid else RelocSite(offset, site.kind, "invalid", "incompatible instruction"))
        return tuple(checked)

    def pcrel_fields(
        self,
        code: bytes,
        base_va: int,
        relocs: Sequence[RelocSite] = (),
        *,
        linked: bool = False,
    ) -> list[PcRelField]:
        text = CodeText(code, base_va, self.endian)
        if not text.words:
            return []
        data = self._data_offsets(relocs)
        offsets = {at for at, _ in sweep(code, base_va, self.endian, data).insns}
        # An apparent pool or switch table can overlap reachable instructions.
        offsets.update(pc - base_va for pc in follow(text, base_va, include_calls=True).code)
        offsets.difference_update(data)
        fields = []
        for offset in sorted(offsets):
            word, pc = text.words[offset // 2], base_va + offset
            if load := pool_load(word, pc):
                kind = "R_SH_DIR8WPZ" if load.kind == "mov.w" else "R_SH_DIR8WPL"
                target = load.address
            elif (branch := branch_of(word, pc)) and branch.target is not None:
                kind = "R_SH_IND12W" if branch.kind in ("bra", "bsr") else "R_SH_DIR8WPN"
                target = branch.target
            else:
                continue
            fields.append(PcRelField(offset, 2, kind, target & 0xFFFFFFFF, offset + 2, load.width if load else 0))
        return fields

    def analyze_frame(self, code: bytes, relocs: Sequence[RelocSite] = ()) -> FrameInfo:
        """See ArchAdapter. SHC pushes from r14 down and may save MACH and MACL; GCC pushes from r8
        up and then copies r15 to r14. Both let other instructions stand between the pushes."""
        stack, saved, frame_pointer = 0, [], False
        constants: dict[int, int] = {}  # registers that hold a large frame size
        words = halfwords(code[: 2 * _PROLOGUE_INSNS], self.endian)
        order = "big" if self.endian == ">" else "little"
        end = len(words)
        for index, word in enumerate(words):
            register, load = word >> 4 & 15, pool_load(word, 2 * index)
            if index > end:
                break
            if branch := branch_of(word, 0):
                end = index + branch.delayed  # its delay slot may still belong to the prologue
            if load and load.kind == "mov.w" and load.address + 2 <= len(code):
                value = code[load.address : load.address + 2]
                constants[load.register] = int.from_bytes(value, order, signed=True)
            elif word & 0xFF0F == 0x2F06:  # mov.l Rm,@-r15
                saved.append(f"r{register}")
            elif word in (0x4F22, 0x4F12, 0x4F02):
                saved.append({0x4F22: "pr", 0x4F12: "macl", 0x4F02: "mach"}[word])
            elif word & 0xFF0F == 0xFF0B and self.name == "sh4_le":  # fmov.s FRm,@-r15
                saved.append(f"fr{register}")
            elif word >> 8 == 0x7F and word & 0x80:  # add #-n,r15
                stack -= sign_extend(word, 8)
            elif word & 0xFF0F == 0x3F08 and register in constants:  # sub Rm,r15
                stack += constants[register]
            elif word & 0xFF0F == 0x3F0C and register in constants:  # add Rm,r15
                stack -= constants[register]
            elif word == 0x6EF3:  # mov r15,r14
                frame_pointer = True
        return FrameInfo(max(stack, 0), tuple(dict.fromkeys(saved)), frame_pointer)

    def trailing_padding(
        self, code: bytes, relocated: Sequence[int] = (), *, nops_only: bool = False
    ) -> int:
        """`nop`s (SHC, and GNU as in code) or zeros (GNU as) behind the last jump or pool."""
        if len(code) % 2:
            return 0
        found = sweep(code, 0, self.endian, relocated)
        fields = found.data | {offset & ~1 for offset in relocated}
        words, end = halfwords(code, self.endian), len(code)
        fill = (NOP,) if nops_only else (NOP, 0)
        while end and words[end // 2 - 1] in fill and end - 2 not in fields:
            end -= 2
        if end >= 2 and end < len(code) and end - 2 not in fields:
            branch = branch_of(words[end // 2 - 1], 0)
            end += 2 if branch and branch.delayed else 0  # a `nop` in a delay slot runs
        padding = len(code) - end
        if not 0 < padding < _MAX_ALIGNMENT or not end:
            return 0
        leaves = end - 2 in fields
        if not leaves and end >= 4:
            branch = branch_of(words[end // 2 - 2], 0)
            leaves = bool(branch and branch.delayed and not branch.falls_through)
        reached = any(
            end <= target < len(code)
            for offset, word in found.insns
            if (branch := branch_of(word, offset)) and (target := branch.target) is not None
        )
        return padding if leaves and not reached else 0
