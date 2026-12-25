"""The adapter for the MC68000, big-endian, as in the Mega Drive."""
from __future__ import annotations

from typing import Iterable, Sequence

from arch.base import ArchAdapter, ArchError, FrameInfo, InsnView, PcRelField
from arch.m68k_decode import PC_DISP, PC_INDEX, M68kInsn, decode, register_list, shape_of, signed
from arch.m68k_flow import M68kFlow, discover, reader
from core.schema import RelocSite

_WIDTHS = {
    "R_68K_32": 4, "R_68K_16": 2, "R_68K_8": 1, "R_68K_PC32": 4, "R_68K_PC16": 2, "R_68K_PC8": 1,
}  # fmt: skip
_PROLOGUE_INSNS = 16


class M68kAdapter(ArchAdapter):
    name, endian, pointer_size = "m68k_be", "big", 4

    def insns(self, code: bytes, base_va: int = 0) -> list[M68kInsn | int]:
        """One after the other from the start. Two bytes that are no instruction are their offset."""
        found: list[M68kInsn | int] = []
        at = 0
        while at < len(code):
            insn = decode(code, at, base_va + at)
            found.append(at if insn is None else insn)
            at += 2 if insn is None else insn.size
        return found

    def disasm(self, code: bytes, base_va: int = 0) -> list[InsnView]:
        rows = []
        for insn in self.insns(code, base_va):
            if isinstance(insn, int):
                raw = code[insn : insn + 2]
                rows.append(InsnView(insn, len(raw), "dc.b" if len(raw) < 2 else "dc.w", f"${raw.hex()}", raw))
                continue
            at = insn.va - base_va
            rows.append(InsnView(at, insn.size, insn.mnemonic, insn.op_str, code[at : at + insn.size]))
        return rows

    def reloc_field(self, kind: str, offset: int) -> tuple[int, bytes]:
        if kind not in _WIDTHS:
            raise ArchError(f"{self.name}: unknown relocation kind {kind!r}")
        return offset, b"\xff" * _WIDTHS[kind]

    def pcrel_fields(
        self,
        code: bytes,
        base_va: int,
        relocs: Sequence[RelocSite] = (),
        *,
        linked: bool = False,
    ) -> list[PcRelField]:
        fields = []
        for insn in self.insns(code, base_va):
            if isinstance(insn, int):
                continue
            at, op = insn.va - base_va, insn.opword
            end = at + insn.size
            if op >> 12 == 6 and op & 0xFF:
                fields.append(PcRelField(at + 1, 1, "R_68K_PC8", insn.target_va, end))
            elif op >> 12 == 6 or insn.flow_kind == "dbcc":
                fields.append(PcRelField(at + 2, 2, "R_68K_PC16", insn.target_va, end))
            else:
                for place in shape_of(op).operands:
                    if place.kind == PC_DISP:
                        target = insn.target_va if insn.pcrel_read_va is None else insn.pcrel_read_va
                        fields.append(PcRelField(at + 2 * place.word, 2, "R_68K_PC16", target, end))
                    elif place.kind == PC_INDEX:
                        where = at + 2 * place.word + 1
                        fields.append(PcRelField(where, 1, "R_68K_PC8", insn.pcrel_read_va, end))
        return fields

    def analyze_frame(self, code: bytes, relocs: Sequence[RelocSite] = ()) -> FrameInfo:
        """LINK, room made on the stack, and the registers pushed one by one or with MOVEM."""
        stack, saved, pointer, at = 0, [], False, 0
        for _ in range(_PROLOGUE_INSNS):
            insn = decode(code, at, at)
            if insn is None or insn.flow_kind != "step":
                break
            op, last = insn.opword, int.from_bytes(code[at + insn.size - 2 : at + insn.size], "big")
            if op & 0xFFF8 == 0x4E50:
                stack, pointer = stack - signed(last, 16), True
                saved.append(f"a{op & 7}")
            elif op in (0x48E7, 0x48A7):  # MOVEM to -(a7)
                saved += register_list(last, reversed_order=True)
            elif op & 0xFFF0 == 0x2F00:  # MOVE.L to -(a7)
                saved.append(f"{'a' if op & 8 else 'd'}{op & 7}")
            elif op == 0x4FEF:  # LEA d16(a7),a7
                stack -= signed(last, 16)
            elif op & 0xF1FF in (0x514F, 0x518F):  # SUBQ #n,a7
                stack += op >> 9 & 7 or 8
            elif op == 0x9EFC:  # SUBA.W #n,a7
                stack += signed(last, 16)
            else:
                break
            at += insn.size
        return FrameInfo(max(stack, 0), tuple(dict.fromkeys(saved)), pointer)

    def discover_blocks(
        self, rom: bytes, entries: Iterable[int], *spans: tuple[int, int]
    ) -> dict[int, int]:
        """The block of each instruction that the entries reach, as `modes.mode_c_blocks` has them."""
        return self.follow(rom, entries, *spans).blocks

    def follow(self, rom: bytes, entries: Iterable[int], *spans: tuple[int, int]) -> M68kFlow:
        return discover(reader(rom), entries, spans)

    def extract_callees(self, rom: bytes, va: int, size: int) -> tuple[int, ...]:
        """Subroutines that the function at `va` calls, through tables as well, and its tail jumps."""
        flow = self.follow(rom, (va,), (va, va + size))
        return tuple(sorted({*flow.callees, *(at for at in flow.exits if at != va + size)}))
