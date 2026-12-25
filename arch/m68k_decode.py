"""Single MC68000 instructions: how long each one is, where it goes and what it reads beside the code.

Length and flow come from the instruction's own bits. Capstone only gives the text, because version 5
misreads three things that the MC68000 does otherwise. It is given a copy of the instruction, cut to
its true length, in which they are put right:

- `sbcd -(ay),-(ax)` has no extension word, although Capstone takes one;
- the high byte of a byte-sized immediate is ignored by the processor, but stops Capstone;
- bit 8 of an index word is ignored too. Capstone takes it for the 68020's long form, and shows an
  index without a displacement in another way than one that has it.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, NamedTuple, Sequence

import capstone

from arch.base import DecoderPool

Flow = Literal[
    "step", "branch", "cond_branch", "dbcc", "call", "indirect_call", "jump", "indirect_jump",
    "rts", "rte", "trap",
]  # fmt: skip
# How an operand is given: modes 0 to 6, then the five of mode 7.
DN, AN, IND, POST, PRE, DISP, INDEX, ABS_W, ABS_L, PC_DISP, PC_INDEX, IMM = range(12)
_ANY = frozenset(range(12))
_DATA = _ANY - {AN}
_ALTERABLE = frozenset(range(DN, PC_DISP))
_DATA_ALTERABLE = _ALTERABLE - {AN}
_MEMORY_ALTERABLE = _DATA_ALTERABLE - {DN}
_CONTROL = frozenset({IND, DISP, INDEX, ABS_W, ABS_L, PC_DISP, PC_INDEX})
_SAVE = (_CONTROL - {PC_DISP, PC_INDEX}) | {PRE}
_RESTORE = _CONTROL | {POST}
_EXTENSION = {DISP: 1, INDEX: 1, ABS_W: 1, ABS_L: 2, PC_DISP: 1, PC_INDEX: 1}
_CAPSTONE = DecoderPool(capstone.CS_ARCH_M68K, capstone.CS_MODE_M68K_000 | capstone.CS_MODE_BIG_ENDIAN)
ILLEGAL = 0x4AFC


class Operand(NamedTuple):
    kind: int
    register: int
    word: int  # which word of the instruction its extension starts at


@dataclass(frozen=True, slots=True)
class Shape:
    """`size` is the operands' size in bytes. `immediate` counts words that stand before them."""

    words: int
    size: int
    operands: tuple[Operand, ...] = ()
    immediate: int = 0


@dataclass(frozen=True, slots=True)
class M68kInsn:
    va: int
    size: int
    opword: int
    mnemonic: str
    op_str: str
    flow_kind: Flow
    target_va: int | None = None
    pcrel_read_va: int | None = None  # what `d16(pc)` reads, or where a table at `d8(pc,xn)` starts

    @property
    def end(self) -> int:
        return self.va + self.size

    @property
    def falls_through(self) -> bool:
        return self.flow_kind not in ("branch", "jump", "indirect_jump", "rts", "rte", "trap")


def operand_kind(bits: int) -> int | None:
    """The kind of a six-bit operand field, or None where there is no such operand."""
    mode, register = bits >> 3 & 7, bits & 7
    if mode < 7:
        return mode
    return 7 + register if register < 5 else None


def _shaped(size: int, allowed: frozenset[int], *fields: int, immediate: int = 0) -> Shape | None:
    """`fields` are six-bit operand fields in the order of their extension words."""
    at, operands = 1 + immediate, []
    for field in fields:
        kind = operand_kind(field)
        if kind is None or kind not in allowed or (kind == AN and size == 1):
            return None
        operands.append(Operand(kind, field & 7, at))
        at += (2 if size == 4 else 1) if kind == IMM else _EXTENSION.get(kind, 0)
    return Shape(at, size, tuple(operands), immediate)


def _line_0(op: int, field: int, size: int) -> Shape | None:
    kind, sort = op >> 9 & 7, op >> 6 & 3
    if op & 0x100 or kind == 4:  # bit operations, and MOVEP among them
        if op & 0x100 and field >> 3 == 1:
            return Shape(2, 4 if op & 0x40 else 2)
        allowed = _DATA_ALTERABLE if sort else _DATA if op & 0x100 else _DATA - {IMM}
        return _shaped(4 if field < 8 else 1, allowed, field, immediate=0 if op & 0x100 else 1)
    if kind == 7 or size == 0:
        return None
    if field == 0x3C:  # to the condition codes, or the whole status register
        return Shape(2, size, immediate=1) if kind in (0, 1, 5) and size < 4 else None
    return _shaped(size, _DATA_ALTERABLE, field, immediate=2 if size == 4 else 1)


def _line_4(op: int, field: int, size: int) -> Shape | None:
    top, mode = op & 0xFFC0, field >> 3
    if op & 0x100:
        if op & 0xC0 == 0xC0:
            return _shaped(4, _CONTROL, field)
        return _shaped(2, _DATA, field) if op & 0xC0 == 0x80 else None
    if top == 0x4E40:
        if mode == 2:
            return Shape(2, 4)  # LINK
        if mode < 6:
            return Shape(1, 4)
        return Shape(2 if op == 0x4E72 else 1, 2) if op in range(0x4E70, 0x4E78) and op != 0x4E74 else None
    if top in (0x4E80, 0x4EC0, 0x4840) and not (top == 0x4840 and mode == 0):
        return _shaped(4, _CONTROL, field)
    if op & 0xFB80 == 0x4880 and not (mode == 0 and not op & 0x400):
        return _shaped(4 if op & 0x40 else 2, _RESTORE if op & 0x400 else _SAVE, field, immediate=1)
    if mode == 0 and top in (0x4840, 0x4880, 0x48C0) or op == ILLEGAL:
        return Shape(1, 4)
    if top in (0x44C0, 0x46C0):
        return _shaped(2, _DATA, field)
    if top == 0x40C0:
        return _shaped(2, _DATA_ALTERABLE, field)
    if top in (0x4800, 0x4AC0):
        return _shaped(1, _DATA_ALTERABLE, field)
    known = op >> 8 in (0x40, 0x42, 0x44, 0x46, 0x4A) and size
    return _shaped(size, _DATA_ALTERABLE, field) if known else None


def _arithmetic(op: int, field: int, size: int) -> Shape | None:
    """Lines 8, 9, B, C and D: a register and an operand, either of which may be written."""
    line, sort, mode = op >> 12, op >> 6 & 7, field >> 3
    if sort in (3, 7):
        if line in (8, 12):
            return _shaped(2, _DATA, field)
        return _shaped(4 if sort == 7 else 2, _ANY, field)
    if sort < 3:
        return _shaped(size, _DATA if line in (8, 12) else _ANY, field)
    if line == 11:
        return Shape(1, size) if mode == 1 else _shaped(size, _DATA_ALTERABLE, field)
    if mode < 2:
        known = line in (9, 13) or sort == 4 or line == 12 and (sort == 5 or mode == 1)
        return Shape(1, 1 if sort == 4 else size) if known else None
    return _shaped(size, _MEMORY_ALTERABLE, field)


def shape_of(op: int) -> Shape | None:
    """What the first word says of the rest, or None if the MC68000 has no such instruction."""
    line, field, size = op >> 12, op & 0x3F, (1, 2, 4, 0)[op >> 6 & 3]
    if line == 0:
        return _line_0(op, field, size)
    if line < 4:
        size, target = {1: 1, 2: 4, 3: 2}[line], (op >> 3 & 0x38) | (op >> 9 & 7)
        kind = operand_kind(target)
        if kind is None or kind not in _ALTERABLE:
            return None
        return _shaped(size, _ANY, field, target)
    if line == 4:
        return _line_4(op, field, size)
    if line == 5:
        if size:
            return _shaped(size, _ALTERABLE, field)
        return Shape(2, 2) if field >> 3 == 1 else _shaped(1, _DATA_ALTERABLE, field)
    if line == 6:
        return Shape(1 if op & 0xFF else 2, 2)
    if line == 7:
        return None if op & 0x100 else Shape(1, 4)
    if line in (8, 9, 11, 12, 13):
        return _arithmetic(op, field, size)
    if line == 14:
        if size:
            return Shape(1, size)
        return None if op & 0x800 else _shaped(2, _MEMORY_ALTERABLE, field)
    return None


def signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value >> (bits - 1) & 1 else value


def _normal(op: int, shape: Shape, words: list[int]) -> list[int]:
    """The words with the bits cleared that the processor ignores and Capstone does not."""
    words = list(words)
    if shape.immediate == 1 and (shape.size == 1 or op & 0xFF00 == 0x0800) and op >> 12 == 0:
        words[1] &= 0xFF
    for operand in shape.operands:
        if operand.kind in (INDEX, PC_INDEX):
            words[operand.word] &= 0xF8FF
        elif operand.kind == IMM and shape.size == 1:
            words[operand.word] &= 0xFF
    return words


def _index_text(word: int) -> str:
    return f"{'a' if word & 0x8000 else 'd'}{word >> 12 & 7}.{'l' if word & 0x800 else 'w'}"


def _text(op: int, shape: Shape, words: list[int], va: int) -> tuple[str, str]:
    if op & 0xF1F8 == 0x8108:
        return "sbcd", f"-(a{op & 7}), -(a{op >> 9 & 7})"
    code = b"".join(word.to_bytes(2, "big") for word in _normal(op, shape, words))
    found = next(iter(_CAPSTONE.get().disasm_lite(code, va)), None)
    if found is None or found[1] != len(code) or found[2].startswith("dc."):
        return "dc.w", ", ".join(f"${word:04x}" for word in words)
    text = found[3]
    for operand in shape.operands:
        if operand.kind == PC_INDEX and not words[operand.word] & 0xFF:
            index = _index_text(words[operand.word])  # the same form as with a displacement
            text = text.replace(f"(pc,{index})", f"(pc, {index})")
    return found[2], text


def _flow(op: int, shape: Shape, words: list[int], va: int) -> tuple[Flow, int | None]:
    line = op >> 12
    if line == 6:
        near = signed(op & 0xFF, 8) if op & 0xFF else signed(words[1], 16)
        kind: Flow = {0: "branch", 1: "call"}.get(op >> 8 & 15, "cond_branch")
        return kind, (va + 2 + near) & 0xFFFFFFFF
    if op & 0xF0F8 == 0x50C8:
        return "dbcc", (va + 2 + signed(words[1], 16)) & 0xFFFFFFFF
    if op & 0xFF80 == 0x4E80:
        place = shape.operands[0]
        is_jump, target = bool(op & 0x40), None
        if place.kind == ABS_W:
            target = signed(words[place.word], 16) & 0xFFFFFFFF
        elif place.kind == ABS_L:
            target = words[place.word] << 16 | words[place.word + 1]
        elif place.kind == PC_DISP:
            target = (va + 2 * place.word + signed(words[place.word], 16)) & 0xFFFFFFFF
        if target is not None:
            return "jump" if is_jump else "call", target & 0xFFFFFF
        return "indirect_jump" if is_jump else "indirect_call", None
    if op in (0x4E75, 0x4E77):
        return "rts", None
    if op == 0x4E73:
        return "rte", None
    return ("trap" if op == ILLEGAL or op & 0xFFF0 == 0x4E40 else "step"), None


def decode(code: bytes, offset: int, va: int) -> M68kInsn | None:
    """The instruction at `offset` of `code`, or None where there is none or it is cut short."""
    if offset < 0 or offset + 2 > len(code):
        return None
    op = code[offset] << 8 | code[offset + 1]
    shape = shape_of(op)
    if shape is None or offset + 2 * shape.words > len(code):
        return None
    words = [code[at] << 8 | code[at + 1] for at in range(offset, offset + 2 * shape.words, 2)]
    kind, target = _flow(op, shape, words, va)
    name, text = _text(op, shape, words, va)
    read = None
    for place in shape.operands:
        if place.kind == PC_DISP and op & 0xFF80 != 0x4E80:
            read = va + 2 * place.word + signed(words[place.word], 16)
        elif place.kind == PC_INDEX:
            read = va + 2 * place.word + signed(words[place.word] & 0xFF, 8)
    return M68kInsn(
        va, 2 * shape.words, op, name, text, kind, target, None if read is None else read & 0xFFFFFFFF
    )


def register_list(mask: int, *, reversed_order: bool) -> tuple[str, ...]:
    """The registers of a MOVEM mask from d0 to a7. Before `-(an)` the mask is the other way round."""
    names: Sequence[str] = [f"d{number}" for number in range(8)] + [f"a{number}" for number in range(8)]
    return tuple(name for bit, name in enumerate(names) if mask >> (15 - bit if reversed_order else bit) & 1)
