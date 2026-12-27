"""x86-32 and x86-64: relocation fields, PC-relative references and prologue analysis."""
from __future__ import annotations

import re
from typing import Iterator, Sequence

import capstone
from capstone import x86_const

from arch.base import ArchAdapter, ArchError, DecoderPool, FrameInfo, InsnView, PcRelField
from arch.x86_tables import CodeMap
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
_JUMPS = frozenset({"ret", "repz ret", "bnd ret", "retf", "retfq", "jmp", "bnd jmp", "ljmp"})
_NOP = 0x90
_IP_BASES = (x86_const.X86_REG_RIP, x86_const.X86_REG_EIP)
_BYTE_LOADS = (x86_const.X86_INS_MOV, x86_const.X86_INS_MOVZX)
_READ_ONLY_INSNS = frozenset({"push", "cmp", "test"})


class X86Adapter(ArchAdapter):
    def __init__(self, bits: int) -> None:
        self.name = f"x86_{bits}"
        self._bits = bits
        mode = capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32
        self._decoders = DecoderPool(capstone.CS_ARCH_X86, mode)
        prefix = "r" if bits == 64 else "e"
        self._sp, self._bp, self._ax = (prefix + name for name in ("sp", "bp", "ax"))

    def disasm(self, code: bytes, base_va: int = 0) -> list[InsnView]:
        return [
            InsnView(address - base_va, size, mnemonic, op_str, code[address - base_va :][:size])
            for address, size, mnemonic, op_str in self._decoders.get().disasm_lite(code, base_va)
        ]

    def reloc_field(self, kind: str, offset: int) -> tuple[int, bytes]:
        if kind not in _MASKS:
            raise ArchError(f"{self.name}: unknown relocation kind {kind!r}")
        return offset, _MASKS[kind]

    def checked_sites(
        self, code: bytes, sites: Sequence[RelocSite], *, linked: bool, base_va: int = 0
    ) -> Sequence[RelocSite]:
        """ELF fields must occupy an entire encoded operand of the right addressing mode."""
        if self._bits != 64 or not sites:
            return sites
        operands = {}
        relative_fields = set()
        for insn in self._decoders.get(detail=True).disasm(code, 0):
            if not insn.id:
                continue
            enc = insn.encoding
            relative = self._pcrel_field(insn, insn.address)
            for start, width in ((enc.imm_offset, enc.imm_size), (enc.disp_offset, enc.disp_size)):
                if not start or not width:
                    continue
                at = insn.address + start
                if relative and at == relative.offset:
                    width = relative.width
                    relative_fields.add(at)
                    kinds = {relative.kind, f"R_X86_64_PC{8 * width}"}
                    if width == 4:
                        kinds.add("R_X86_64_PLT32" if start == enc.imm_offset else "R_X86_64_GOTPCREL")
                else:
                    kinds = {f"R_X86_64_{8 * width}"}
                    if width == 4:
                        kinds.add("R_X86_64_32S")
                operands[at] = kinds
        return tuple(
            site if site.kind in operands.get(site.offset, ()) or (
                site.kind.startswith("IMAGE_REL_AMD64_") and
                (site.offset not in relative_fields or site.kind.startswith("IMAGE_REL_AMD64_REL32"))
            )
            else RelocSite(site.offset, site.kind, "invalid", "incompatible x86-64 operand")
            for site in sites
        )

    def trailing_padding(
        self, code: bytes, relocated: Sequence[int] = (), *, nops_only: bool = False
    ) -> int:
        """`nop` and `int3` after an instruction that never falls through.

        A call may return, so an `int3` after one may run; `nop` there can only be padding, since
        the function would otherwise run on into the next one.
        """
        if code[-1:] not in (b"\x90", b"\xcc") and b"\x0f\x1f" not in code[-16:]:
            return 0
        fields, insns, jumps_to = set(relocated), [], []
        for offset, size, mnemonic, args in self._decoders.get().disasm_lite(code, 0):
            if offset in fields:  # an address where an opcode should be: a jump table begins
                entries = sorted(field for field in fields if field >= offset)
                return _padding_after_table(code, entries, nops_only)
            insns.append((offset, mnemonic))
            if mnemonic[0] in "jl" and fields.isdisjoint(range(offset, offset + size)):
                jumps_to.append(_number(args))  # of jcc, jmp and loop; None for `jmp eax`
        padding = {"nop"} if nops_only else {"nop", "int3"}
        first = len(insns)
        while first and insns[first - 1][1] in padding:
            first -= 1
        if first in (0, len(insns)):
            return 0
        start, before = insns[first][0], insns[first - 1][1]
        only_nops = all(mnemonic == "nop" for _, mnemonic in insns[first:])
        if before not in _JUMPS and not (before == "call" and only_nops):
            return 0
        return 0 if any(to in range(start, len(code)) for to in jumps_to) else len(code) - start

    def pcrel_fields(
        self,
        code: bytes,
        base_va: int,
        relocs: Sequence[RelocSite] = (),
        *,
        linked: bool = False,
    ) -> list[PcRelField]:
        """See ArchAdapter. Inline jump tables are left out, and decoding goes on behind them.

        A table is found through the instruction that indexes it, by its relocation or, in a linked
        image, by the address it holds. A linked x86-64 image has an offset from the image base
        there, which is not recognised.
        """
        fields: list[PcRelField] = []
        layout = CodeMap(code, base_va if linked else None, {r.offset: r for r in relocs})
        self._walk(layout, base_va, 0, fields)
        while missed := layout.missed():
            self._walk(layout, base_va, missed[0], fields)
        return list({field.offset: field for field in fields}.values())

    def _walk(self, layout: CodeMap, base_va: int, start: int, fields: list[PcRelField]) -> None:
        """Read code and tables in turn, to the end or to where an instruction was read before."""
        size = len(layout.code)
        while start is not None and start < size:
            if start not in layout.tables:
                start = self._decode_until_table(layout, base_va, start, size, fields)
                continue
            start, limit = layout.after_table(start)
            if start < limit:  # neither table nor known to be reached: it may be code all the same
                start = self._decode_until_table(layout, base_va, start, limit, fields)

    def _decode_until_table(
        self, layout: CodeMap, base_va: int, start: int, end: int, fields: list[PcRelField]
    ) -> int | None:
        """Collect the fields from `start` on; returns the next table's offset, or `end`. None
        where an instruction was read before, so that all behind it is known."""
        end = min((table for table in layout.tables if start < table < end), default=end)
        layout.bounds.forget()
        decoder = self._decoders.get(detail=True)
        for insn in decoder.disasm(layout.code[start:], base_va + start):
            offset = insn.address - base_va
            if offset >= end:
                break
            if offset in layout.decoded:
                return None
            layout.decoded.add(offset)
            if insn.id == 0:  # skipped data has no operands
                continue
            if offset in layout.reached:
                layout.bounds.forget()  # another way leads here
            if indexed := self._byte_table(insn, offset, layout.base_va, layout.relocs):
                layout.add_indexes(*indexed)
            elif table := self._indexed_table(insn, offset, layout.base_va, layout.relocs):
                if offset < table[0] < len(layout.code):
                    layout.add_table(*table)
                    inside = (place for place in layout.tables if offset < place < end)
                    end = min(inside, default=end)
            layout.bounds.step(insn)
            if found := self._pcrel_field(insn, offset):
                fields.append(found)
                site = layout.relocs.get(found.offset)
                if site is None:
                    layout.reached.add(found.target - base_va)
                elif site.target_kind == "self":
                    layout.reached.add(site.addend)
        return end

    @staticmethod
    def _byte_table(
        insn: capstone.CsInsn, offset: int, base_va: int | None, relocs: dict[int, RelocSite]
    ) -> tuple[int, int] | None:
        """(offset, register) for `mov r8, [register + table]` or `movzx` with a table that lies
        in the function."""
        if insn.id not in _BYTE_LOADS or insn.encoding.disp_size != 4:
            return None
        source = insn.operands[1]
        if source.type != x86_const.X86_OP_MEM or source.size != 1:
            return None
        registers = [r for r in (source.mem.base, source.mem.index) if r]
        if len(registers) != 1 or registers[0] in _IP_BASES or source.mem.scale != 1:
            return None
        if reloc := relocs.get(offset + insn.encoding.disp_offset):
            return (reloc.addend, registers[0]) if reloc.target_kind == "self" else None
        start = (source.mem.disp & 0xFFFFFFFF) - (base_va or 0)
        return (start, registers[0]) if base_va and start >= 0 else None

    @staticmethod
    def _indexed_table(
        insn: capstone.CsInsn, offset: int, base_va: int | None, relocs: dict[int, RelocSite]
    ) -> tuple[int, bool] | None:
        """(offset, whether it holds addresses) of the inline table that a memory operand with a
        32-bit displacement reads.

        Without a relocation, only `[index*4 + address]` in an image that starts at `base_va` is
        taken for one: `[esi+110h]` reads a field of a struct.
        """
        if insn.encoding.disp_size != 4:
            return None
        memory = [op.mem for op in insn.operands if op.type == x86_const.X86_OP_MEM]
        if not memory or memory[0].base in _IP_BASES:
            return None
        if reloc := relocs.get(offset + insn.encoding.disp_offset):
            return (reloc.addend, memory[0].scale == 4) if reloc.target_kind == "self" else None
        if base_va is None or not memory[0].index or memory[0].scale != 4:
            return None
        return (memory[0].disp & 0xFFFFFFFF) - base_va, True

    def _pcrel_field(self, insn: capstone.CsInsn, offset: int) -> PcRelField | None:
        encoding, end = insn.encoding, offset + insn.size
        if insn.group(x86_const.X86_GRP_BRANCH_RELATIVE):
            start, width, target = encoding.imm_offset, encoding.imm_size, insn.operands[0].imm
        else:
            memory = next((op.mem for op in insn.operands
                           if op.type == x86_const.X86_OP_MEM and op.mem.base in _IP_BASES), None)
            if memory is None:
                return None
            # RIP/EIP-relative memory always encodes disp32, even when 0x66 makes
            # Capstone report the operand width as the displacement width.
            start, width = encoding.disp_offset, 4
            target = insn.address + insn.size + memory.disp
            if memory.base == x86_const.X86_REG_EIP:
                target &= 0xFFFFFFFF  # address-size override wraps before zero extension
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


def _padding_after_table(code: bytes, fields: list[int], nops_only: bool) -> int:
    """Padding after an inline jump table with entries at `fields`.

    Only a table of byte indexes may stand in between, and each index is below the entry count.
    """
    tail = code[fields[-1] + 4 :]
    indexes = tail.rstrip(b"\x90" if nops_only else b"\x90\xcc")
    is_table = len(fields) <= _NOP and all(index < len(fields) for index in indexes)
    return len(tail) - len(indexes) if is_table else 0


def _number(text: str) -> int | None:
    return int(text, 0) if re.fullmatch(r"-?(0x[0-9a-f]+|\d+)", text) else None
