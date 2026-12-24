"""Wrong functions that ask for some bits of an index only, by a mask, a shift, a `char` or a `short`, ahead of or behind
where ways meet, or that write only some of a register. What is asked for tells that the index is out of its array, though
no comparison is of the index itself. Beside them right functions that come as close as they may.

The programs are those of `msvc_lost_plants`, with other functions. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import Cases
from projects.msvc_lost_plants import DECLARED, FAR, HELPERS, NEAR, Case, cases_beside

_ON, _MINE = "g_ahead[v + 16]", "a_row[v]"


def _two(name: str) -> tuple[str, str, str]:
    return f"?{name}@@YIHHH@Z", f"int {name}(int v, int w)", f"{name}(1, 2)"


def _asked(name: str, what: str, guard: str, far: str = _ON, near: str = _MINE, ahead: str = "") -> dict[str, Case]:
    """An index of which a guard only asks for some bits."""
    body = f"{ahead}if ({guard}) {{ return @ * 9 + long_one(w); }} return w;"
    return {name: Case(what, *_two(name), body, far, near)}


def _right(name: str, guard: str, ahead: str = "", place: str = _MINE) -> dict[str, Case]:
    return _asked(name, "", guard, place, "", ahead)


def _plain(name: str, what: str, body: str, far: str, near: str = "") -> dict[str, Case]:
    return {name: Case(what, *_two(name), body, far, near)}


_MET = "int k = v; if (w & 1) { k = long_one(w); w += k; } "
_K_FAR, _K_NEAR = "g_ahead[k + 15]", "a_row[k - 1]"
_PART = "int k; __asm {{ mov eax, v }} __asm {{ mov {}, {} }} __asm {{ mov k, eax }} return @ * 3 + long_one(w);"
_HIGH = "((short*)&%s)[1]"
_WAYS = "int z = 0; if ((v & 0xff) == 5) z = long_one(w); else if ((v & 0xff) == 6) z = 1; else return w; "

_BITS = {
    **_asked("split_meet_hi_short_ahead", "the upper half of an index that two ways set",
             f"{_HIGH % 'k'} == -1", _K_FAR, _K_NEAR, _MET),
    **_asked("split_meet_low_byte_over", "the lowest byte of one", "(signed char)k == 5",
             "g_ahead[k + 16]", "a_row[k]", _MET),
    **_asked("meet_mask_over", "a mask of one", "(k & 0xff00) == 0x500", "g_ahead[k + 16]", "a_row[k]", _MET),
    **_asked("meet_shift_ahead", "a shift of one", "(k >> 3) == -1", _K_FAR, _K_NEAR, _MET),
    **_asked("mask_byte_over", "a mask of the second byte", "(v & 0xff00) == 0x500"),
    **_asked("mask_low_over", "a mask of the low bits", "(v & 0x3ff) == 5"),
    **_asked("shift_short_ahead", "the upper half, moved down", "(short)(v >> 16) == -1", FAR, NEAR),
    **_asked("shift_short_over", "the same behind its array", "(short)(v >> 16) == 1"),
    **_asked("shift_over", "a shift", "(v >> 3) == 1", "big_row[v]", ""),
    **_asked("mask_high_ahead", "a mask of all but the lowest bits", "(v & ~3) == -4", FAR, NEAR),
    **_asked("mask_bits_over", "two bits", "(v & 12) == 12"),
    **_asked("mask_neg_over", "a mask of an index with the other sign", "(-v & 0xff) == 0x80"),
    **_asked("byte_sum_over", "the lowest byte of an index with a number added", "(signed char)(v + 1) == 9"),
    **_asked("shift_sign_ahead", "the highest bits, moved down without a sign", "((unsigned)v >> 28) == 0xf", FAR, NEAR),
    **_asked("mask_ways_over", "a mask that two ways ask for", "z", ahead=_WAYS),
    **_asked("mask_moved_over", "a mask of an index with a number added", "((v + 7) & 0xff00) == 0x500"),
    **_asked("shift_mask_over", "a mask of a shift", "((v >> 4) & 0xff) == 3"),
    **_asked("shift_least_over", "the least of a shift", "((unsigned)v >> 3) == 2"),
    **_plain("partial_reg_al_over", "a register of which one byte is written", _PART.format("al", 9), "big_row[k]"),
    **_plain("partial_reg_ah_over", "the same of its second byte", _PART.format("ah", 1), "g_ahead[k + 16]", "a_row[k]"),
}  # fmt: skip
_RIGHT_BITS = {
    **_right("valid_ctrl_byte_guard_only", "(signed char)v != 2"),
    **_plain("valid_ctrl_union_byte_init", "",
             "union { int i; unsigned char c[4]; } u; u.i = 0; u.c[0] = (unsigned char)(v & 3); "
             "return @ * 3 + long_one(w);", "a_row[u.i]"),
    **_right("right_parity", "v & 1"),
    **_right("right_even", "(v & 1) == 0"),
    **_right("right_low_byte", "(signed char)v == 3"),
    **_right("right_low_mask", "(v & 0xff) == 2"),
    **_right("right_not_mask", "(v & 0xff) != 255"),
    **_right("right_high_zero", "(v & 0xff00) == 0"),
    **_right("right_high_short", "((short*)&v)[1] == 0 && v < 4"),
    **_right("right_shift", "(v >> 2) == 0"),
    **_right("right_shift_over", "(v >> 3) == 1", place="big_row[v]"),
    **_right("right_mask_all", "(v & ~3) == 0"),
    **_right("right_meet_byte", "(signed char)k == 3", _MET, "a_row[k]"),
    **_right("right_meet_half", f"{_HIGH % 'k'} == 0 && k < 4", _MET, "a_row[k]"),
    **_right("right_neg", "(-v & 0xff) == 0xfe"),
    **_right("right_byte_sum", "(signed char)(v + 1) == 3"),
    **_right("right_moved", "((v + 7) & 0xff) == 9"),
    **_plain("right_partial_al", "", _PART.format("al", 3), "a_row[k]"),
}  # fmt: skip


def look_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    return cases_beside(root / "bits", HELPERS, DECLARED, _BITS, _RIGHT_BITS)
