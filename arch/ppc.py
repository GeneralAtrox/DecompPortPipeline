"""Big-endian PowerPC, 32 and 64 bit: relocation bitfields, branches and prologue analysis."""
from __future__ import annotations

import re
import struct
from typing import Iterator, Sequence

import capstone

from arch.base import ArchAdapter, ArchError, DecoderPool, FrameInfo, InsnView, PcRelField
from arch.ppc_vmx128 import VECTOR_OPCODES, decode_other, decode_vector, stored_vector
from core.schema import RelocSite

_REL24, _REL14 = "R_PPC_REL24", "R_PPC_REL14"
_BRANCH_FORMS = {
    (18, False): (_REL24, "R_PPC_PLTREL24", "R_PPC_LOCAL24PC"),
    (18, True): ("R_PPC_ADDR24",),
    (16, False): (_REL14, "R_PPC_REL14_BRTAKEN", "R_PPC_REL14_BRNTAKEN"),
    (16, True): ("R_PPC_ADDR14", "R_PPC_ADDR14_BRTAKEN", "R_PPC_ADDR14_BRNTAKEN"),
}
_BRANCH_KINDS = {kind for kinds in _BRANCH_FORMS.values() for kind in kinds}
_COFF = "IMAGE_REL_PPC_"  # Xbox 360 objects

# Bits written in the 32-bit instruction word that holds the relocated field. ELF gives the offset
# of the low halfword for most 16-bit kinds and of the word for EMB_SDA21; both name one word.
_INSN_MASKS = {
    0x0000FFFF: "R_PPC_ADDR16_LO R_PPC_ADDR16_HI R_PPC_ADDR16_HA R_PPC_EMB_SDA21 "
    "R_PPC_GOT16 R_PPC_GOT16_LO R_PPC_GOT16_HI R_PPC_GOT16_HA R_PPC_SDAREL16 "
    "R_PPC_SECTOFF R_PPC_SECTOFF_LO R_PPC_SECTOFF_HI R_PPC_SECTOFF_HA "
    "R_PPC_PLT16_LO R_PPC_PLT16_HI R_PPC_PLT16_HA R_PPC_EMB_SDA2REL "
    "R_PPC_EMB_SDAI16 R_PPC_EMB_SDA2I16 R_PPC_EMB_RELSDA "
    "R_PPC64_ADDR16_LO R_PPC64_ADDR16_HI R_PPC64_ADDR16_HA R_PPC64_TOC16 R_PPC64_TOC16_LO "
    "R_PPC64_TOC16_HI R_PPC64_TOC16_HA "
    f"{_COFF}REFHI {_COFF}REFLO {_COFF}SECREL16 {_COFF}ADDR16 {_COFF}SECRELLO {_COFF}SECRELHI "
    f"{_COFF}GPREL",
    0x0000FFFC: f"{_REL14} R_PPC_REL14_BRTAKEN R_PPC_REL14_BRNTAKEN R_PPC_ADDR14 "
    "R_PPC_ADDR14_BRTAKEN R_PPC_ADDR14_BRNTAKEN R_PPC64_REL14 R_PPC64_ADDR14 "
    "R_PPC64_ADDR16_DS R_PPC64_ADDR16_LO_DS R_PPC64_TOC16_DS R_PPC64_TOC16_LO_DS "
    f"{_COFF}REFLO_DS {_COFF}SECREL16_DS {_COFF}REL14 {_COFF}ADDR14",
    0x03FFFFFC: f"{_REL24} R_PPC_ADDR24 R_PPC_PLTREL24 R_PPC_LOCAL24PC "
    f"R_PPC64_REL24 R_PPC64_ADDR24 {_COFF}REL24 {_COFF}ADDR24",
}
_IN_WORD = {
    kind: struct.pack(">I", mask) for mask, kinds in _INSN_MASKS.items() for kind in kinds.split()
}
# Whole data fields, which may have any alignment.
_DATA_BYTES = {
    2: f"R_PPC_ADDR16 R_PPC_UADDR16 R_PPC64_ADDR16 {_COFF}SECTION",
    4: "R_PPC_ADDR32 R_PPC_UADDR32 R_PPC_REL32 R_PPC_GLOB_DAT R_PPC_JMP_SLOT R_PPC_RELATIVE "
    f"R_PPC64_ADDR32 R_PPC64_REL32 {_COFF}ADDR32 {_COFF}ADDR32NB {_COFF}SECREL",
    8: f"R_PPC64_ADDR64 R_PPC64_REL64 R_PPC64_TOC {_COFF}ADDR64",
}
_DATA = {kind: b"\xff" * size for size, kinds in _DATA_BYTES.items() for kind in kinds.split()}

_MFLR_R0, _MFLR_R12 = 0x7C0802A6, 0x7D8802A6
_BLR, _BCTR = 0x4E800020, 0x4E800420
_MAX_ALIGNMENT = 32  # a cache line
_FIRST_SAVED = 14  # r14..r31 and f14..f31 belong to the caller
_SAVE_HELPER = re.compile(r"_*save_?(gprlr|gpr|fpr|vmx)_?(\d+)(?:_l)?")
_STACK_PROBE = "_RtlCheckStack12"  # touches the pages of a large Xbox 360 frame, called in between
_PROLOGUE_WORDS = 64
# "gekko" is GameCube, Wii and Wii U code; "xenon" is Xbox 360 code. Both are 32-bit programs.
_VARIANTS = ("", "gekko", "xenon")


def relocation_width(kind: str) -> int:
    """Bytes at the relocation address, distinct from the containing instruction's mask."""
    if kind in _DATA:
        return len(_DATA[kind])
    if kind in _IN_WORD:
        if kind.endswith("_DS"):
            return 2
        return 2 if _IN_WORD[kind] == b"\0\0\xff\xff" and kind != "R_PPC_EMB_SDA21" else 4
    raise ArchError(f"unknown PowerPC relocation kind {kind!r}")


def instruction_offset_ok(kind: str, offset: int) -> bool:
    """Check the actual write before aligning its instruction for masking."""
    if kind in _IN_WORD or kind == "R_PPC_ADDR32":
        return offset % 4 == 4 - relocation_width(kind)
    return True


def normalize_ppc_sda21(
    rows: list[tuple[int, str, int, int]], code: bytes, *, linked: bool
) -> list[tuple[int, str, int, int]]:
    """MWCC GC 1.2.5 records R_PPC_EMB_SDA21 at the low halfword (+2); align valid code sites."""
    normalized = []
    for offset, kind, index, addend in rows:
        if kind == "R_PPC_EMB_SDA21" and offset % 4 == 2 and 2 <= offset <= len(code) - 2:
            word = int.from_bytes(code[offset - 2 : offset + 2], "big")
            if compatible_instruction(kind, word, linked=linked):
                offset -= 2
        normalized.append((offset, kind, index, addend))
    return normalized


def compatible_instruction(kind: str, word: int, *, linked: bool = True) -> bool:
    """Can this instruction encode the address named by the relocation?"""
    opcode, ra = word >> 26, word >> 16 & 31
    if kind.startswith("R_PPC64_"):
        if kind in _DATA:
            return False
        if kind.startswith("R_PPC64_TOC16"):
            if kind in ("R_PPC64_TOC16_HA", "R_PPC64_TOC16_HI"):
                return opcode == 15 and ra == 2
            if "_LO" not in kind and ra != 2:
                return False
            if not kind.endswith("_DS"):
                return opcode == 14 or 32 <= opcode <= 55
        if kind.endswith("_DS"):
            return opcode == 58 and word & 3 != 3 or opcode == 62 and word & 3 < 2
        kind = kind.replace("R_PPC64_", "R_PPC_")
    if kind == "R_PPC_ADDR32":
        return word == 0  # only a placeholder can surrender the entire instruction word
    if opcode in (16, 18) or kind in _BRANCH_KINDS:
        return kind in _BRANCH_FORMS.get((opcode, bool(word & 2)), ())
    if kind in ("R_PPC_ADDR16_HA", "R_PPC_ADDR16_HI"):
        return opcode == 15 and ra == 0  # lis, not a sum with another register
    if kind == "R_PPC_EMB_SDA21":
        # Before linking, the compiler may leave the bank register for the linker.
        bank = ra in (2, 13) or (not linked and ra == 0)
        return bank and (opcode == 14 or 32 <= opcode <= 55)
    if kind == "R_PPC_ADDR16_LO":
        return opcode in (14, 24) or 32 <= opcode <= 55
    return True


def checked_instruction_sites(
    code: bytes, sites: Sequence[RelocSite], *, linked: bool, wide: bool | None = None
) -> Iterator[RelocSite]:
    """Keep invalid fields visible to the comparator even when their masks erase the evidence."""
    for site in sites:
        start = site.offset & ~3
        word = int.from_bytes(code[start : start + 4], "big")
        if wide is not None and wide != site.kind.startswith("R_PPC64_"):
            yield RelocSite(site.offset, site.kind, "invalid", "wrong PowerPC ABI")
        elif start + 4 > len(code) or not instruction_offset_ok(site.kind, site.offset):
            yield RelocSite(site.offset, site.kind, "invalid", "misaligned instruction field")
        elif not compatible_instruction(site.kind, word, linked=linked):
            yield RelocSite(site.offset, site.kind, "invalid", f"{site.kind} on {word:#010x}")
        elif site.kind.startswith("R_PPC64_TOC") and (linked or site.target_name == "unresolved"):
            yield RelocSite(site.offset, site.kind, "invalid", "unresolved TOC base")
        else:
            yield site


def _signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value >> (bits - 1) else value


def _completed(insn: InsnView, xenon: bool) -> InsnView:
    """An instruction that came out as raw data, decoded; anything else unchanged. On Xenon the
    vector opcodes never keep capstone's answer, which is an embedded processor's instruction."""
    if insn.size != 4:
        return insn
    vector = xenon and insn.raw_bytes[0] >> 2 in VECTOR_OPCODES
    if not vector and not insn.mnemonic.startswith("."):
        return insn
    word = int.from_bytes(insn.raw_bytes, "big")
    text = decode_vector(word) if vector else decode_other(word)
    if text is None:
        text = (".byte", ", ".join(f"0x{b:02x}" for b in insn.raw_bytes)) if vector else None
    return InsnView(insn.offset, 4, *text, insn.raw_bytes) if text else insn


def _words(code: bytes) -> Iterator[tuple[int, int]]:
    whole = len(code) & ~3
    return ((4 * i, word) for i, (word,) in enumerate(struct.iter_unpack(">I", code[:whole])))


class PpcAdapter(ArchAdapter):
    """`ppc_32_be` is what 32-bit ELF objects and most loaders report, GameCube ones included,
    so it decodes paired singles like `ppc_gekko_be`. `ppc_xenon_be` must not: the paired-single
    opcodes hold vector instructions there."""

    def __init__(self, bits: int, variant: str = "") -> None:
        if variant not in _VARIANTS or (variant and bits != 32):
            raise ArchError(f"no PowerPC variant {variant!r} with {bits} bits")
        self.name = f"ppc_{variant or bits}_be"
        self._bits, self._xenon = bits, variant == "xenon"
        mode = capstone.CS_MODE_64 if bits == 64 or variant == "xenon" else capstone.CS_MODE_32
        if bits == 32 and variant != "xenon":
            mode |= capstone.CS_MODE_PS
        mode |= capstone.CS_MODE_BIG_ENDIAN
        self._decoders = DecoderPool(capstone.CS_ARCH_PPC, mode)

    def checked_sites(
        self, code: bytes, sites: Sequence[RelocSite], *, linked: bool, base_va: int = 0
    ) -> Sequence[RelocSite]:
        if self.name not in ("ppc_32_be", "ppc_64_be"):
            return sites
        return tuple(checked_instruction_sites(code, sites, linked=linked, wide=self._bits == 64))

    def disasm(self, code: bytes, base_va: int = 0) -> list[InsnView]:
        return [
            _completed(
                InsnView(
                    address - base_va, size, mnemonic, op_str, code[address - base_va :][:size]
                ),
                self._xenon,
            )
            for address, size, mnemonic, op_str in self._decoders.get().disasm_lite(code, base_va)
        ]

    def reloc_field(self, kind: str, offset: int) -> tuple[int, bytes]:
        if kind in _IN_WORD:
            return offset & ~3, _IN_WORD[kind]
        if kind in _DATA:
            return offset, _DATA[kind]
        raise ArchError(f"{self.name}: unknown relocation kind {kind!r}")

    def trailing_padding(
        self, code: bytes, relocated: Sequence[int] = (), *, nops_only: bool = False
    ) -> int:
        """Zero words after an unconditional branch, as many as an alignment can need."""
        fields = {offset & ~3 for offset in relocated}
        end = len(code)
        while end >= 4 and not any(code[end - 4 : end]) and end - 4 not in fields:
            end -= 4
        padding = len(code) - end
        if nops_only or len(code) % 4 or not end or not 0 < padding < _MAX_ALIGNMENT:
            return 0
        (last,) = struct.unpack_from(">I", code, end - 4)
        jumps = last in (_BLR, _BCTR) or last >> 26 == 18 and not last & 1
        reached = any(end <= field.target < len(code) for field in self.pcrel_fields(code[:end], 0))
        return padding if jumps and not reached else 0

    def pcrel_fields(
        self,
        code: bytes,
        base_va: int,
        relocs: Sequence[RelocSite] = (),
        *,
        linked: bool = False,
    ) -> list[PcRelField]:
        fields = []
        for offset, word in _words(code):
            opcode, absolute = word >> 26, word & 2
            if opcode == 18 and (not absolute or self._bits == 64):
                kind, distance = _REL24, _signed(word & 0x03FFFFFC, 26)
            elif opcode == 16 and (not absolute or self._bits == 64):
                kind, distance = _REL14, _signed(word & 0xFFFC, 16)
            else:
                continue
            if self._bits == 64:
                kind = "R_PPC64_" + ("ADDR" if absolute else "REL") + kind[-2:]
            target = ((0 if absolute else base_va + offset) + distance) & ((1 << self._bits) - 1)
            fields.append(PcRelField(offset, 4, kind, target, offset + 4))
        return fields

    def analyze_frame(self, code: bytes, relocs: Sequence[RelocSite] = ()) -> FrameInfo:
        """See ArchAdapter. Registers saved by a `_savegpr_N` call are known only from the call's
        relocation, because N is not in the code."""
        stack, saved, frame_ptr, link_in = 0, [], False, None
        constants: dict[int, int] = {}  # registers loaded with a large frame size
        targets = {reloc.offset: reloc.target_name for reloc in relocs}

        def save(prefix: str, first: int, last: int) -> None:
            names = [f"{prefix}{n}" for n in range(max(first, _FIRST_SAVED), last + 1)]
            saved.extend(name for name in names if name not in saved)

        for offset, word in _words(code[: 4 * _PROLOGUE_WORDS]):
            opcode, rs, ra = word >> 26, word >> 21 & 31, word >> 16 & 31
            immediate = _signed(word & 0xFFFF, 16)
            if opcode == 18 and word & 1:
                helper = _SAVE_HELPER.fullmatch(targets.get(offset, ""))
                if targets.get(offset) == _STACK_PROBE:
                    continue
                if not helper:
                    break
                kind, first = helper[1], int(helper[2])
                if kind == "vmx":
                    save("v", first, 31 if first < 32 else 127)
                else:
                    save("f" if kind == "fpr" else "r", first, 31)
                if kind == "gprlr" and "lr" not in saved:  # it also stores r12, the caller
                    saved.append("lr")
                    link_in = None
            elif opcode in (16, 18) or word == _BLR:
                break
            elif word == _MFLR_R0 or self._xenon and word == _MFLR_R12:
                link_in = rs
            elif opcode == 37 and rs == ra == 1:  # stwu r1, d(r1)
                stack = stack or -immediate
            elif opcode == 62 and word & 3 == 1 and rs == ra == 1:  # stdu r1, d(r1)
                stack = stack or -(immediate & ~3)
            elif word & 0xFFFF07FF in (0x7C21016E, 0x7C21016A):  # stwux/stdux r1, r1, rB
                stack = stack or -constants.get(word >> 11 & 31, 0)
            elif opcode == 15 and ra == 0:  # lis
                constants[rs] = immediate << 16
            elif opcode == 14 and (ra == 0 or ra in constants):  # li, or addi after lis
                constants[rs] = immediate + (constants[ra] if ra else 0)
            elif opcode == 24 and rs in constants:  # ori rA, rS after lis
                constants[ra] = constants[rs] | word & 0xFFFF
            elif opcode == 31 and word >> 1 & 0x3FF == 444 and ra >= _FIRST_SAVED:
                frame_ptr |= rs == 1 and word >> 11 & 31 == 1  # mr rA, r1
            elif ra == 1 and (opcode == 36 or opcode == 62 and word & 3 == 0):  # stw, std
                if rs == link_in:
                    link_in = None
                    saved.append("lr")
                save("r", rs, rs)
            elif ra == 1 and opcode == 47:  # stmw
                save("r", rs, 31)
            elif ra == 1 and opcode == 54:  # stfd
                save("f", rs, rs)
            elif self._xenon and (vector := stored_vector(word)):  # stvx vN, r1, rB
                if vector[1] == 1 and vector[2] in constants and not 32 <= vector[0] < 64:
                    save("v", vector[0], vector[0])
        return FrameInfo(stack, tuple(saved), frame_ptr)
