"""Conservative x86 ICF evidence from linked bytes. Never used as proof of a match."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from capstone import CS_ARCH_X86, CS_GRP_BRANCH_RELATIVE, CS_MODE_32, Cs

from core.tu.model import ProvenTu
from formats.base import BinaryImage, FormatError


@dataclass(frozen=True)
class IcfDriftReport:
    pure_icf_survivor_drift: bool
    flipped_buckets: int
    non_icf_byte_diffs: int
    detail: tuple[str, ...]


def _branches(decoder, body, va):
    # E8/E9 inside an immediate is not a branch. Decode from a proven function start.
    return {pc + 1 for pc, size, op, _ in decoder.disasm_lite(body, va)
            if size == 5 and op in ("call", "jmp") and body[pc - va] in (0xe8, 0xe9)}


def _local_branches_only(decoder, body, va):
    # Equal displacements at distinct VAs can name different external callees.
    # Only internal branches retain their meaning at the same offset in a peer.
    end = va
    for insn in decoder.disasm(body, va):
        if insn.group(CS_GRP_BRANCH_RELATIVE):
            target = insn.operands[0].imm & 0xffffffff
            if not va <= target < va + len(body):
                return False
        end += insn.size
    return end == va + len(body)  # refuse incomplete decoding


def _fields(image):
    return {va: site.kind.rsplit("_", 1)[-1] for va, site in image.fixups}


def _layout(image):
    return [(s.name, s.va, s.size, len(s.data)) for s in image.sections]


def diagnose_icf_link_drift(
    target_image: BinaryImage, built_image: BinaryImage, tus: Sequence[ProvenTu],
) -> IcfDriftReport:
    """Compare every mapped byte. Require relocation evidence for absolute and RVA fields."""
    a, b = target_image, built_image

    def refuse(reason):
        return IcfDriftReport(False, 0, 1, (reason,))

    if any(i.arch != "x86_32" or i.endianness != "little" for i in (a, b)):
        return refuse("requires little-endian x86-32 images")
    if _layout(a) != _layout(b):
        return refuse("section layout differs")
    left, right = _fields(a), _fields(b)
    if left != right or len(left) != len(a.fixups) or len(right) != len(b.fixups):
        return refuse("inconsistent relocation sites")
    bases = {tu.image_base for tu in tus if tu.image_base}
    before, after = {}, {}
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    branches = set()
    functions = sorted({(f.va, f.size) for tu in tus for f in tu.functions if f.section == ".text"})
    end = 0
    for va, size in functions:
        if va < end:
            return refuse("ambiguous function boundaries")
        end = va + size
        try:
            if a.section_at(va, size).name != ".text":
                return refuse("function outside .text")
            before[va], after[va] = a.read_va(va, size), b.read_va(va, size)
        except FormatError:
            return refuse("unmapped function")
        if before[va] != after[va]:
            branches.update(_branches(decoder, before[va], va) & _branches(decoder, after[va], va))

    decoder.detail = True
    pairs, fields, local = set(), set(), {}
    for va in sorted(branches | left.keys()):
        kind = left.get(va)
        if va in branches:
            if kind not in (None, "REL32"):
                continue
            bias = va + 4
        elif kind == "DIR32":
            bias = 0
        elif kind in ("ADDR32NB", "DIR32NB") and len(bases) == 1:
            bias = next(iter(bases))
        else:
            continue
        try:
            if a.section_at(va, 4).name not in (".text", ".rdata"):
                continue
            old, new = ((int.from_bytes(i.read_va(va, 4), "little") + bias) & 0xffffffff for i in (a, b))
        except FormatError:
            continue
        if old == new or old not in before or new not in before:
            continue
        if not before[old] == before[new] == after[old] == after[new]:
            continue
        for peer in (old, new):
            if peer not in local:
                local[peer] = _local_branches_only(decoder, before[peer], peer)
        if not (local[old] and local[new]):
            continue
        pairs.add((old, new))
        fields.update(range(va, va + 4))

    unexplained = 0
    for s, t in zip(a.sections, b.sections):
        if s.data != t.data:
            unexplained += sum(x != y and s.va + k not in fields
                               for k, (x, y) in enumerate(zip(s.data, t.data)))
    buckets = {before[old] for old, _ in pairs}
    detail = tuple(f"{old:#x} -> {new:#x}" for old, new in sorted(pairs))
    return IcfDriftReport(bool(buckets) and not unexplained, len(buckets), unexplained, detail)
