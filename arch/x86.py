"""x86-32 and x86-64: relocation fields, PC-relative references and prologue analysis."""
from __future__ import annotations

import re
from typing import Iterator, Sequence

import capstone
from capstone import x86_const

from arch.base import ArchAdapter, ArchError, FrameInfo, InsnView, PcRelField
from core.schema import RelocSite

# Bytes written by each relocation kind. PCREL* marks a reference that an assembler or linker had
# already resolved, so that no relocation record exists for it.
_FIELD_BYTES = {
    1: "PCREL8 R_386_8 R_386_PC8 R_X86_64_8 R_X86_64_PC8",
    2: "PCREL16 IMAGE_REL_I386_DIR16 IMAGE_REL_I386_REL16 IMAGE_REL_I386_SECTION "
    "IMAGE_REL_AMD64_SECTION R_386_16 R_386_PC16 R_X86_64_16 R_X86_64_PC16",
    4: "PCREL32 IMAGE_REL_I386_DIR32 IMAGE_REL_I386_DIR32NB IMAGE_REL_I386_REL32 "
    "IMAGE_REL_I386_SECREL IMAGE_REL_I386_TOKEN IMAGE_REL_AMD64_ADDR32 IMAGE_REL_AMD64_ADDR32NB "
    "IMAGE_REL_AMD64_REL32 IMAGE_REL_AMD64_REL32_1 IMAGE_REL_AMD64_REL32_2 "
    "IMAGE_REL_AMD64_REL32_3 IMAGE_REL_AMD64_REL32_4 IMAGE_REL_AMD64_REL32_5 "
    "IMAGE_REL_AMD64_SECREL IMAGE_REL_AMD64_TOKEN "
    "R_386_32 R_386_PC32 R_386_GOT32 R_386_PLT32 R_386_GLOB_DAT R_386_JUMP_SLOT R_386_RELATIVE "
    "R_386_GOTOFF R_386_GOTPC R_386_GOT32X R_386_TLS_IE R_386_TLS_GOTIE R_386_TLS_LE "
    "R_386_TLS_GD R_386_TLS_LDM R_386_TLS_LDO_32 R_386_TLS_LE_32 "
    "R_X86_64_PC32 R_X86_64_GOT32 R_X86_64_PLT32 R_X86_64_GOTPCREL R_X86_64_32 R_X86_64_32S "
    "R_X86_64_TLSGD R_X86_64_TLSLD R_X86_64_DTPOFF32 R_X86_64_GOTTPOFF R_X86_64_TPOFF32 "
    "R_X86_64_GOTPC32 R_X86_64_GOTPCRELX R_X86_64_REX_GOTPCRELX",
    8: "IMAGE_REL_AMD64_ADDR64 R_X86_64_64 R_X86_64_PC64 R_X86_64_GOTOFF64 R_X86_64_GLOB_DAT "
    "R_X86_64_JUMP_SLOT R_X86_64_RELATIVE",
}
_MASKS = {kind: b"\xff" * size for size, kinds in _FIELD_BYTES.items() for kind in kinds.split()}

_CALLEE_SAVED = {
    32: frozenset({"ebx", "esi", "edi", "ebp"}),
    64: frozenset({"rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"}),
}
_PROLOGUE_BYTES = 256
_PAGE = 0x1000  # MSVC probes the stack from one page upwards
_LOWEST_IMAGE_BASE = 0x400000  # so a constant this large is an address, not a frame size
_READ_ONLY_INSNS = frozenset({"push", "cmp", "test"})


class X86Adapter(ArchAdapter):
    def __init__(self, bits: int) -> None:
        self.name = f"x86_{bits}"
        self._bits = bits
        self._mode = capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32
        prefix = "r" if bits == 64 else "e"
        self._sp, self._bp, self._ax = (prefix + name for name in ("sp", "bp", "ax"))

    def _decoder(self, detail: bool) -> capstone.Cs:
        decoder = capstone.Cs(capstone.CS_ARCH_X86, self._mode)
        decoder.skipdata = True
        decoder.detail = detail
        return decoder

    def disasm(self, code: bytes, base_va: int = 0) -> list[InsnView]:
        return [
            InsnView(address - base_va, size, mnemonic, op_str, code[address - base_va :][:size])
            for address, size, mnemonic, op_str in self._decoder(False).disasm_lite(code, base_va)
        ]

    def reloc_field(self, kind: str, offset: int) -> tuple[int, bytes]:
        if kind not in _MASKS:
            raise ArchError(f"{self.name}: unknown relocation kind {kind!r}")
        return offset, _MASKS[kind]

    def pcrel_fields(
        self, code: bytes, base_va: int, relocs: Sequence[RelocSite] = ()
    ) -> list[PcRelField]:
        """See ArchAdapter. Decoding stops where the first inline jump table begins.

        A table is found through the instruction that indexes it. In a linked x86-64 image that
        instruction holds an offset from the image base, which is not recognised here.
        """
        fields = []
        by_offset = {reloc.offset: reloc for reloc in relocs}
        code_end = len(code)
        for insn in self._decoder(True).disasm(code, base_va):
            offset = insn.address - base_va
            if offset >= code_end:
                break
            if insn.id == 0:  # skipped data has no operands
                continue
            table = self._indexed_table(insn, offset, base_va, by_offset)
            if table is not None and offset < table < code_end:
                code_end = table
            if field := self._pcrel_field(insn, offset):
                fields.append(field)
        return fields

    @staticmethod
    def _indexed_table(
        insn: capstone.CsInsn, offset: int, base_va: int, relocs: dict[int, RelocSite]
    ) -> int | None:
        """Offset of the inline table that a memory operand with a 32-bit displacement reads."""
        if insn.encoding.disp_size != 4:
            return None
        memory = [op.mem for op in insn.operands if op.type == x86_const.X86_OP_MEM]
        if not memory or memory[0].base == x86_const.X86_REG_RIP:
            return None
        if reloc := relocs.get(offset + insn.encoding.disp_offset):
            return reloc.addend if reloc.target_kind == "self" else None
        return (memory[0].disp & 0xFFFFFFFF) - base_va if base_va else None

    def _pcrel_field(self, insn: capstone.CsInsn, offset: int) -> PcRelField | None:
        encoding, end = insn.encoding, offset + insn.size
        if insn.group(x86_const.X86_GRP_BRANCH_RELATIVE):
            start, width, target = encoding.imm_offset, encoding.imm_size, insn.operands[0].imm
        else:
            rip = [
                op.mem.disp
                for op in insn.operands
                if op.type == x86_const.X86_OP_MEM and op.mem.base == x86_const.X86_REG_RIP
            ]
            if not rip:
                return None
            start, width = encoding.disp_offset, encoding.disp_size
            target = insn.address + insn.size + rip[0]
        target &= (1 << self._bits) - 1
        return PcRelField(offset + start, width, f"PCREL{8 * width}", target, end)

    def analyze_frame(self, code: bytes, relocs: Sequence[RelocSite] = ()) -> FrameInfo:
        """See ArchAdapter. A one-slot allocation written `push ecx` is not counted, because it
        looks the same as passing an argument."""
        stack, saved, frame_ptr = 0, [], False
        written: set[str] = set()
        constant = None  # value of the `mov eax, imm` just before, for stack probes
        insns = list(self._prologue(code))
        for index, (mnemonic, args) in enumerate(insns):
            following = insns[index + 1] if index + 1 < len(insns) else ("", [])
            immediate = _number(args[1]) if len(args) == 2 else None
            previous, constant = constant, None
            if mnemonic == "push" and args[0] in _CALLEE_SAVED[self._bits] - written:
                if args[0] not in saved:
                    saved.append(args[0])
            elif mnemonic == "enter":
                stack, frame_ptr = _number(args[0]) or 0, True
                saved.append(self._bp)
            elif mnemonic in ("mov", "lea") and args[0] == self._bp:
                frame_ptr |= self._bp in saved and self._sp in args[1]
            elif mnemonic in ("sub", "add") and args[0] == self._sp and immediate is not None:
                size = immediate if mnemonic == "sub" else -immediate
                if not stack and size > 0:
                    stack = size
            elif mnemonic == "mov" and args[0] == "eax" and immediate is not None:
                constant = immediate
            elif mnemonic == "call":
                if previous is None:
                    break
                if self._bits == 64:
                    if following != ("sub", [self._sp, self._ax]):
                        break
                    stack = previous
                elif _PAGE <= previous < _LOWEST_IMAGE_BASE:
                    stack = stack or previous
                elif index == 1:  # `mov eax, handler; call __EH_prolog` sets up ebp itself
                    saved.append(self._bp)
                    frame_ptr = True
                else:
                    break
            elif self._bits == 64 and mnemonic == "mov" and "[rsp" in args[0]:
                register = args[1]  # saved in the caller's home space
                if register in _CALLEE_SAVED[64] - written and register not in saved:
                    saved.append(register)
            if args and mnemonic not in _READ_ONLY_INSNS:
                written.add(args[0])
        return FrameInfo(stack, tuple(saved), frame_ptr)

    def _prologue(self, code: bytes) -> Iterator[tuple[str, list[str]]]:
        """Instructions up to the first jump or return."""
        for insn in self.disasm(code[:_PROLOGUE_BYTES]):
            if insn.mnemonic.startswith(("j", "ret", "loop", ".byte", "int")):
                return
            yield insn.mnemonic, insn.op_str.split(", ") if insn.op_str else []


def _number(text: str) -> int | None:
    return int(text, 0) if re.fullmatch(r"-?(0x[0-9a-f]+|\d+)", text) else None
