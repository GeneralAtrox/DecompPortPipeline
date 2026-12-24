"""Arrays of places in a function that its code does not jump through, although it loads their
address ahead of a jump: on another way through it, in a register that the jump does not use or that
is written in between. And jump tables whose register other ways do use. For gate 4 of `dp.py verify
--plant`, beside `jump_table_plants`.

The small functions are written here word by word. The rest is from the real CodeWarrior, if there is
one: GC 1.2.5 loads a table ahead of the loop, and a block that returns uses the register again.
"""
from __future__ import annotations

import base64
import dataclasses
import struct
from collections.abc import Iterator, Sequence

from core.schema import RelocSite, SliceRecord
from formats.base import SectionView, make_slice
from matching.jump_table_plants import Pair, _HEAD, _ORDER, _PLACES, _cases, _function, _linked, compilers

_CASES = 4
_LONG = 32  # the bytes of a `switch` over `_ORDER`
_BLR, _MTCTR, _BCTR = 0x4E800020, 0x7C0903A6, 0x4E800420
_SCALE = 0x5464103A  # slwi r4, r3, 2
_LOAD = 0x7C05202E  # lwzx r0, r5, r4
_IF = 0x2C030000  # cmpwi r3, 0
Word = int | tuple[int, str, str]  # with what its lower half refers to


def _address(register: int, name: str, upper: int | None = None) -> list[Word]:
    """`lis rU, name@ha`, `addi rN, rU, name@l`, where rU is rN too if not said."""
    upper = register if upper is None else upper
    high, low = 0x3C000000 | upper << 21, 0x38000000 | register << 21 | upper << 16
    return [(high, "R_PPC_ADDR16_HA", name), (low, "R_PPC_ADDR16_LO", name)]


def _beq(words: int) -> int:
    return 0x41820000 | 4 * words


def _written(*words: Word) -> SliceRecord:
    """The function `f` of these words, and behind them the cases, to which each array leads."""
    code = [word if isinstance(word, int) else word[0] for word in words]
    first = 4 * len(code)
    for case in range(_CASES):
        code += [0x38600000 | case, _BLR]
    entries = tuple(
        RelocSite(4 * case, "R_PPC_ADDR32", "self", "f", first + 8 * case) for case in range(_CASES)
    )
    content = base64.b64encode(bytes(4 * _CASES)).decode("ascii")
    sites = [
        RelocSite(4 * at + 2, word[1], "data", word[2], target_const_bytes_b64=content, target_relocs=entries)
        for at, word in enumerate(words) if not isinstance(word, int)
    ]  # fmt: skip
    text = struct.pack(f">{len(code)}I", *code)
    section = SectionView(0, ".text", 0, len(text), 0, text, executable=True)
    return make_slice("ppc_32_be", section, text, 0, "f", sites, "plant", "plant")


_JUMP = (_LOAD, _MTCTR, _BCTR)
_ONE, _TWO = "@1", "@2"
WRITTEN_FAULTS: dict[str, Sequence[Word]] = {
    "an array on a way that ends in `blr`": (
        _IF, _beq(4), *_address(4, _ONE), _BLR, *_address(5, _TWO), *_JUMP
    ),
    "an array on a way that ends in a branch past the jump": (
        _IF, _beq(4), *_address(4, _ONE), 0x48000018, *_address(5, _TWO), *_JUMP
    ),
    "an array in r0, for which the load takes 0": (
        *_address(4, _TWO), *_address(0, _ONE, 6), 0x7C00202E, _MTCTR, _BCTR  # lwzx r0, 0, r4
    ),
    "arrays in both registers of the load": (*_address(4, _ONE), *_address(5, _TWO), *_JUMP),
    "two arrays, one on each way": (
        _SCALE, _IF, _beq(4), *_address(5, _ONE), 0x4800000C, *_address(5, _TWO), *_JUMP
    ),
    "an array on one of two ways": (_SCALE, _IF, _beq(3), *_address(5, _ONE), *_JUMP),
    "an array whose upper half is another's": (
        _SCALE, _address(5, _TWO)[0], _address(5, _ONE)[1], *_JUMP
    ),
    "an array in a register that a call leaves": (_SCALE, *_address(5, _ONE), 0x4E800021, *_JUMP),
}  # fmt: skip
# Each of these changes r5 where it stands, by an update or as what it loads.
_CHANGES = {
    "lwzux r6, r5, r7": 0x7CC5386E, "lbzux r6, r5, r7": 0x7CC538EE, "lhzux r6, r5, r7": 0x7CC53A6E,
    "lhaux r6, r5, r7": 0x7CC53AEE, "lwzux r5, r6, r7": 0x7CA6386E, "stwux r6, r5, r7": 0x7CC5396E,
    "stbux r6, r5, r7": 0x7CC539EE, "sthux r6, r5, r7": 0x7CC53B6E, "lfsux f1, r5, r7": 0x7C253C6E,
    "lfdux f1, r5, r7": 0x7C253CEE, "stfsux f1, r5, r7": 0x7C253D6E, "stfdux f1, r5, r7": 0x7C253DEE,
    "psq_lu f1, 8(r5)": 0xE4250008, "psq_stu f1, 8(r5)": 0xF4250008, "lmw r5, 0(r6)": 0xB8A60000,
    "lwzu r6, 4(r5)": 0x84C50004, "psq_lux f1, r5, r7": 0x1025384C,
}  # fmt: skip
_CLOBBER = (0x38A00000, 0x4BFFFFF0)  # li r5, 0; b to the jump ahead of it
_SUM = (0x80C50000, 0x38C6FFF8)  # lwz r6, 0(r5); addi r6, r6, -8
_LOAD_14, _MFLR_15, _MTLR_15 = 0x7C0E202E, 0x7DE802A6, 0x7DE803A6  # lwzx r0, r14, r4
_LEAVE = (0x80010014, 0x7C0803A6, 0x38210010, _BLR)  # lwz r0, 20(r1); mtlr r0; addi r1, r1, 16
_ENTER = (0x7C0802A6, 0x90010004, 0x9421FFF0, _SCALE)  # mflr r0; stw r0, 4(r1); stwu r1, -16(r1)
_CALLS_ITSELF = (  # with the table in r14 over the call, which is the eighth word
    _MFLR_15, 0x91E1000C, *_address(14, _ONE), _IF, _beq(2), 0x4BFFFFE5, _MTLR_15, _SCALE,
    _LOAD_14, _MTCTR, _BCTR,
)  # fmt: skip
WRITTEN_FAULTS |= {
    "an array behind a `bl` that goes on elsewhere": (
        *_address(14, _ONE), 0x48000015, _LOAD_14, _MTCTR, _BCTR, 0x60000000, _MTLR_15, 0x3860002A, _BLR
    ),
    "an array in a register that a `blr` to a sum leads past": (
        0x7D0802A6, _SCALE, *_address(5, _ONE), _IF, _beq(5), *_SUM, 0x7CC803A6, _BLR, *_JUMP, *_CLOBBER
    ),
    "an array in a register that a `bctr` to a sum leads past": (
        _SCALE, *_address(5, _ONE), _IF, _beq(5), *_SUM, 0x7CC903A6, _BCTR, *_JUMP, *_CLOBBER
    ),
    "an array in a register that a `blr` leads past, as another word is over the caller's address": (
        *_ENTER, *_address(5, _ONE), _IF, _beq(6), 0x90C10014, *_LEAVE, *_JUMP, *_CLOBBER
    ),
    "an array in a register that the function itself changes when it is called": (
        0x60000000, *_CALLS_ITSELF
    ),
}
WRITTEN_FAULTS |= {
    f"an array in r5 ahead of `{text}`": (_SCALE, *_address(5, _ONE), word, *_JUMP)
    for text, word in _CHANGES.items()
}
# These only read r5, or name a float register, a condition or nothing with the same field.
_KEEPS = {
    "stwux r5, r6, r7": 0x7CA6396E, "stbux r5, r6, r7": 0x7CA639EE, "sthux r5, r6, r7": 0x7CA63B6E,
    "lfsux f5, r6, r7": 0x7CA63C6E, "lfdux f5, r6, r7": 0x7CA63CEE, "stfsux f5, r6, r7": 0x7CA63D6E,
    "stfdux f5, r6, r7": 0x7CA63DEE, "stwcx. r5, r6, r7": 0x7CA6392D, "stwbrx r5, r6, r7": 0x7CA63D2C,
    "sthbrx r5, r6, r7": 0x7CA63F2C, "stfiwx f5, r6, r7": 0x7CA63FAE, "dcbf r5, r7": 0x7C0538AC,
    "dcbst r5, r7": 0x7C05386C, "dcbt r5, r7": 0x7C053A2C, "dcbz r5, r7": 0x7C053FEC,
    "icbi r5, r7": 0x7C053FAC, "sync": 0x7C0004AC, "psq_l f5, 8(r6)": 0xE0A60008,
    "psq_lu f5, 8(r6)": 0xE4A60008,
}  # fmt: skip
WRITTEN_SOUND: dict[str, Sequence[Word]] = {
    "a table whose load has 0 in the other place": (*_address(4, _TWO), 0x7C00202E, _MTCTR, _BCTR),
    "a table in the second register of the load": (
        0x5465103A, *_address(4, _TWO), *_JUMP  # slwi r5, r3, 2
    ),
    "a table in a register that was copied": (_SCALE, *_address(6, _TWO), 0x7CC53378, *_JUMP),
    "a table beside a `blr` with the caller's address back in LR": (
        *_ENTER, *_address(5, _ONE), _IF, _beq(6), 0x60000000, *_LEAVE, *_JUMP, *_CLOBBER
    ),
    "a table in a register that the function stores ahead of a call of itself": (
        0x91C10008, *_CALLS_ITSELF  # stw r14, 8(r1)
    ),
    "a table over a call inside the function that comes back": (
        _MFLR_15, _SCALE, *_address(5, _ONE), 0x48000015, _MTLR_15, *_JUMP, 0x60000000, _BLR
    ),
    "a table behind a way that uses its register and returns": (
        _SCALE, *_address(5, _TWO), _IF, _beq(4), 0x80A30000, 0x7CA32B78, _BLR, *_JUMP
    ),  # lwz r5, 0(r3); mr r3, r5
} | {
    f"a table in r5 ahead of `{text}`": (_SCALE, *_address(5, _ONE), word, *_JUMP)
    for text, word in _KEEPS.items()
}  # fmt: skip

_LOOP = (
    "int f(int a, int n, int* p) {{ int r = 0; for (int i = 0; i < n; i++) {{"
    " if (p[i] == a) {{ {0} }} {1} }} return r; }}\n"
)
_SWITCH = f"switch (p[i]) {{ {_cases(_ORDER, 'r += p[{}]; break;')} }}"
_AGAIN = f"switch (r) {{ {_cases(_ORDER[::-1], 'r -= p[{}]; break;')} }}"
_ARRAY = f"char* t[4] = {_PLACES}; return (int)t[a & 3];"
_BUSY = "return p[1] * p[2] + p[3] * p[4] - p[5] * p[6] + p[7] * p[8];"


def _as_const(record: SliceRecord) -> SliceRecord:
    """The function as if its `switch` had its table in read-only data. That proves it, so that
    whether the pair passes is up to the array."""
    return dataclasses.replace(record, relocs=tuple(
        dataclasses.replace(site, target_kind="const")
        if len(site.target_const_bytes or b"") == _LONG else site
        for site in record.relocs
    ))  # fmt: skip


def flow_faults() -> Iterator[Pair]:
    for name, words in WRITTEN_FAULTS.items():
        record = _written(*words)
        yield Pair(f"no jump table: {name}", _linked(record, ".data"), record)
    for version in compilers():
        record = _function(version, _HEAD + _LOOP.format(_ARRAY, _SWITCH), ".data")
        name = f"GC {version}: no jump table: an array that a loop returns from, beside a `switch`"
        yield Pair(name, _as_const(_linked(record, ".data")), _as_const(record))


def sound_flows() -> Iterator[Pair]:
    for name, words in WRITTEN_SOUND.items():
        record = _written(*words)
        yield Pair(name, _linked(record, ".data"), record)
    for version in compilers():
        for name, source in {
            "a `switch` in a loop that returns early": _LOOP.format(_BUSY, _SWITCH),
            "two of them in one loop": _LOOP.format(_BUSY, _SWITCH + _AGAIN),
            "one in a case of the other": _LOOP.format(
                _BUSY, _SWITCH.replace("r += p[8];", f"{_AGAIN} r += p[8];")
            ),
            "one loop behind another": _LOOP.format(_BUSY, _SWITCH).replace(
                "return r; }\n", f"for (int i = 0; i < a; i++) {{ {_AGAIN} }} return r; }}\n"
            ),
        }.items():
            record = _function(version, _HEAD + source, ".data")
            yield Pair(f"GC {version}: {name}", _linked(record, ".data"), record)
