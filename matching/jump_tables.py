"""Which of a function's compiler-made objects are the jump tables of its own `switch`es.

CodeWarrior keeps those in writable data under names such as `@16`, where equal content proves
nothing of any other object. A jump table is told from one by two things. All of it is addresses
inside the function itself, which nothing else has a use for. And the function's code loads one of
its words into the count register and branches there, so an array that merely looks like one is not
taken for it. PowerPC only. In doubt an object is no jump table.
"""
from __future__ import annotations

import struct
from collections.abc import Callable, Collection

from core.schema import RelocSite, SliceRecord

ENTRY = 4
_POINTERS = frozenset({"R_PPC_ADDR32", "R_PPC_UADDR32"})
_LOW = "R_PPC_ADDR16_LO"
REFERENCES = frozenset({"R_PPC_ADDR16_HA", _LOW, "R_PPC_ADDR32"})  # how code gets at a table
_BCTR = 0x4E800420
_MTCTR, _MTCTR_BITS = 0x7C0903A6, 0xFC1FFFFF
_LWZX, _LWZX_BITS = 0x7C00002E, 0xFC0007FF
_ADDI = 14
# Of the instructions with opcode 31: those that write rA, and those that write no general register.
_INTO_A = frozenset({24, 26, 28, 60, 124, 284, 316, 412, 444, 476, 536, 792, 824, 922, 954})
_INTO_NONE = frozenset({0, 32, 144, 151, 215, 407, 467, 535, 599, 663, 727})
_VOLATILE = frozenset({0, *range(3, 13)})


def is_code_table(site: RelocSite, size: int) -> bool:
    """Whether what the site refers to is nothing but two or more addresses of instructions inside
    the function, which is `size` bytes long. One that has only the function's start is an array of
    pointers to it: a `switch` there would never end."""
    content, entries = site.target_const_bytes or b"", site.target_relocs
    return (
        site.target_kind in ("const", "data", "unclassified")
        and len(entries) >= 2
        and content == bytes(ENTRY * len(entries))  # the fields are zeroed, and nothing is between
        and sorted(entry.offset for entry in entries) == list(range(0, len(content), ENTRY))
        and all(
            entry.kind in _POINTERS and entry.target_kind == "self"
            and 0 <= entry.addend < size and entry.addend % 4 == 0
            for entry in entries
        )
        and any(entry.addend for entry in entries)
    )  # fmt: skip


def is_whole_table(
    base: int, size: int, span: range, edges: Collection[int], pointer_at: Callable[[int], int]
) -> bool:
    """Whether a linked jump table for the function at `span` is these bytes and no more of it: no
    other object begins inside, and the words around it are not entries too, unless something is
    known to begin or end there. `edges` are the places where that is known."""
    if base % ENTRY or any(place in edges for place in range(base + 1, base + size)):
        return False
    end = base + size
    goes_on = end not in edges and pointer_at(end) in span
    return not goes_on and (base in edges or pointer_at(base - ENTRY) not in span)


def dispatched_tables(record: SliceRecord) -> frozenset[str]:
    """The names of the objects of which the function loads a word and jumps to it: `addi rT, rT,
    table@l`, `lwzx rX, rT, rI`, `mtctr rX`, `bctr`, whatever stands between them."""
    if record.arch != "ppc_32_be":
        return frozenset()
    code = record.raw_bytes
    words = struct.unpack(f">{len(code) // 4}I", code[: len(code) & ~3])
    lows = {site.offset & ~3: site.target_name for site in record.relocs if site.kind == _LOW}
    found = set()
    for at, word in enumerate(words):
        if word != _BCTR or (move := _count_register_set(words, at)) is None:
            continue
        load = _written_at(words, words[move] >> 21 & 31, move)
        if load is None or words[load] & _LWZX_BITS != _LWZX:
            continue
        for register in (words[load] >> 16 & 31, words[load] >> 11 & 31):
            made = _written_at(words, register, load)
            if made is not None and words[made] >> 26 == _ADDI and 4 * made in lows:
                found.add(lows[4 * made])
    return frozenset(found)


def _count_register_set(words: tuple[int, ...], before: int) -> int | None:
    """Where the `mtctr` of a `bctr` is, if no other branch is between them."""
    for at in range(before - 1, -1, -1):
        if words[at] & _MTCTR_BITS == _MTCTR:
            return at
        if words[at] >> 26 in (16, 18, 19):
            return None
    return None


def _written_at(words: tuple[int, ...], register: int, before: int) -> int | None:
    """The last instruction before a place that writes a general register."""
    return next((at for at in range(before - 1, -1, -1) if _writes(words[at], register)), None)


def _writes(word: int, register: int) -> bool:
    opcode, first, second = word >> 26, word >> 21 & 31, word >> 16 & 31
    if opcode in (16, 18, 19):  # a call leaves nothing in these
        return bool(word & 1) and register in _VOLATILE
    if opcode == 31:
        extended = word >> 1 & 0x3FF
        if extended in _INTO_NONE:
            return False
        return register == (second if extended in _INTO_A else first)
    if opcode in (46, 47):  # lmw, stmw
        return opcode == 46 and register >= first
    if 32 <= opcode <= 55:
        is_load = opcode in (32, 33, 34, 35, 40, 41, 42, 43)
        return is_load and register == first or bool(opcode & 1) and register == second
    if 20 <= opcode <= 29:
        return register == second
    return opcode in (7, 8, 12, 13, 14, 15) and register == first
