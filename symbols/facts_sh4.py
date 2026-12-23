"""Facts of SH-4 functions, which keep their constants in tables between the code."""
from __future__ import annotations

import struct

from symbols.function_facts import Notes


def _signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value >> (bits - 1) else value


def read_sh4(code: bytes, va: int, notes: Notes) -> None:
    """Follow the registers loaded from the tables to where they are called or read."""
    known: dict[int, int] = {}
    loaded: list[int] = []
    fpul: int | None = None
    pool: set[int] = set()  # places in `code` that hold constants
    for index, (word,) in enumerate(struct.iter_unpack("<H", code[: len(code) & ~1])):
        at = va + 2 * index
        if at in pool:
            continue
        group, target, source, low = word >> 12, word >> 8 & 15, word >> 4 & 15, word & 0xFF
        if group == 0xD:  # mov.l @(disp,pc),Rn
            place = (at & ~3) + 4 + 4 * low
            pool |= {place, place + 2}
            value = notes.memory.number(place)
            known.pop(target, None)
            if value is not None:
                known[target] = value
                loaded.append(value)
                if value not in notes.starts and not notes.address(value):
                    notes.number(value)
        elif group == 9:  # mov.w @(disp,pc),Rn
            place = at + 4 + 2 * low
            pool.add(place)
            value = notes.memory.number(place, 2)
            known.pop(target, None)
            if value is not None:
                notes.number(_signed(value, 16) & 0xFFFFFFFF)
        elif group == 0xB:  # bsr
            notes.calls.append(at + 4 + 2 * _signed(word & 0xFFF, 12))
        elif group == 0xA:  # bra, out of the function
            place = at + 4 + 2 * _signed(word & 0xFFF, 12)
            if not va <= place < va + len(code):
                notes.calls.append(place)
        elif word & 0xF0FF in (0x400B, 0x402B):  # jsr @Rn, jmp @Rn
            if target in known and notes.memory.is_code(known[target]):
                notes.calls.append(known[target])
        elif word & 0xF0FF == 0x405A:  # lds Rn,FPUL
            fpul = known.get(target)
        elif word & 0xF0FF == 0xF00D:  # fsts FPUL,FRn
            if fpul is not None:
                notes.float_bits(fpul)
        elif group == 0xF and word & 15 in (8, 9) and source in known:  # fmov.s @Rm,FRn
            notes.load_float(known[source], 4)
        elif word >> 8 == 0xC7:  # mova @(disp,pc),R0
            known[0] = (at & ~3) + 4 + 4 * low
        elif group in (6, 0xE, 7, 5) or group in (2, 3):
            if group == 6 and word & 15 == 3 and source in known:  # mov Rm,Rn
                known[target] = known[source]
            else:
                known.pop(target, None)
    called = set(notes.calls)
    notes.pointers += [va for va in loaded if va in notes.starts and va not in called]
