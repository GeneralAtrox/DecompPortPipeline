"""Wrong functions of which a proof drops what it was told: an end that is further away than any program is long, though
more is added to it or taken off it; what is asked of a number that was made of the index where ways met, or of two
masks of it; and the bytes of an index that a write beside them leaves alone. Beside them right functions that come as
close as they may.

The programs are linked as those of `msvc_lost_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import Cases, joined
from projects.msvc_lost_plants import DECLARED, FAR, HELPERS, NEAR, Case, cases_beside

_ON, _MINE = "g_ahead[v + 16]", "a_row[v]"


def _of(name: str, what: str, body: str, far: str = _ON, near: str = _MINE) -> dict[str, Case]:
    return {name: Case(what, f"?{name}@@YIHHH@Z", f"int {name}(int v, int w)", f"{name}(1, 2)", body, far, near)}


def _asked(name: str, what: str, guard: str, ahead: str = "", far: str = _ON, near: str = _MINE) -> dict[str, Case]:
    """An index that is used where a guard holds."""
    return _of(name, what, f"{ahead}if ({guard}) {{ return @ * 9 + long_one(w); }} return w;", far, near)


def _right(name: str, guard: str, ahead: str = "", place: str = _MINE) -> dict[str, Case]:
    return _asked(name, "", guard, ahead, place, "")


# --- ends that are far away -----------------------------------------------------------------------


def _over(name: str, what: str, index: str) -> dict[str, Case]:
    """An index that is behind an array of 8 whatever it is, but not behind one of 16."""
    return _of(name, what, f"int i = {index}; w = long_one(i); return @ * 3 + w;", "big_row[i]", "")


def _index(name: str, index: str) -> dict[str, Case]:
    return _of(name, "", f"int i = {index}; w = long_one(i); return @ * 3 + w;", "a_row[i]", "")


def _moved(name: str, what: str, guard: str, moved: str) -> dict[str, Case]:
    return _of(name, what, f"if ({guard}) {{ int q = {moved}; w = long_one(w); return @ * 9 + w; }} return w;",
               "g_ahead[q + 16]", "a_row[q]")  # fmt: skip


def _least(name: str, what: str, guard: str, index: str, far: str = "big_row[k]", near: str = "") -> dict[str, Case]:
    """An index that is made of one of which a guard asks where it is, so far away."""
    body = f"if ({guard}) {{ int k = {index}; w += long_one(k); return @ * 3 + w; }} return w;"
    return _of(name, what, body, far, near)


_PART = "(int)((unsigned)v / (unsigned)((w & 3) + 16))"
_AWAY = {
    **_over("far_udiv_add_over", "the part of any number that a few divide, with a number added", f"{_PART} + 8"),
    **_moved("far_sdiv_moved_over", "a tenth of any number, moved up and down again", "w & 1",
             "(v / 10 + 0x10000000) >> 4"),
    **_moved("far_wrap_sar4_over", "an index that a shift asks for, moved up and down again",
             "(v >> 28) == 0", "(v + 0x70000000) >> 4"),
    **_moved("far_less_sar4_over", "the same moved down twice", "((unsigned)v >> 28) == 2", "(v - 0x10000000) >> 4"),
    **_moved("far_mask_sar4_ahead", "the same of one that a mask tells to be far below 0",
             "(v & 0xf0000000) == 0x90000000", "(v + 0x10000000) >> 4"),
    **_least("far_sar_window_over", "an index told to be far away, moved down and back", "v >= 0x7fffff80",
             "(v >> 3) - 0x0ffffff0"),
    **_least("far_mask_window_over", "the same of one that a mask asks for", "(v & ~15) == 0x08000000",
             "v - 0x08000000"),
    **_least("far_div10_ahead", "a tenth of one, brought back too far", "v >= 2147483600", "v / 10 - 214748365",
             "g_ahead[k + 16]", "a_row[k]"),
}  # fmt: skip
_RIGHT_AWAY = {
    **_least("right_far_window", "", "(v & ~3) == 0x08000000", "v - 0x08000000", "a_row[k]"),
    **_least("right_far_tenth_told", "", "v >= 2147483600", "v / 10 - 214748361", "big_row[k + 1]"),
    **_index("right_far_tenth", "v / 10"),
    **_index("right_far_part", _PART),
    **_index("right_far_sixteenth", "v >> 4"),
    **_index("right_far_less", f"{_PART} - 8"),
    **_right("right_far_shift", "(v >> 28) == 0"),
    **_right("right_far_mask", "(v & 0xf0000000) == 0"),
    **_of("right_far_moved", "", "if ((v >> 28) == 0) { int q = (v + 0x70000000 - 0x70000000) >> 4; w = long_one(w); "
          "return @ * 9 + w; } return w;", "a_row[q]", ""),
}  # fmt: skip

# --- what is asked of something that was made of the index ------------------------------------------

_ABS = "int a = v; if (a < 0) { w = long_one(w); a = -a; } "
_SECOND = "int m = (w & 1) ? (v & 12) : (v & 8); "
_TWO = "int a = v & 8, b = v & 4; "
_APART = ("int m1 = v & ~1, m2 = v & 255; v = long_one(w); w = long_one(v); "
          "if (m2 == %d) { return @ * 9 + w; } return m1 + w;")  # fmt: skip
_FLAG = "int f = 0; if (v == 9) { f = long_one(w) | 1; } else { w = long_one(w); } w += long_one(v); "
_MET = {
    **_asked("mod16_over", "the rest of an index with a sign", "v % 16 == 9"),
    **_asked("mod16_ahead", "the same below 0", "v % 16 == -3", far=FAR, near=NEAR),
    **_asked("mod16_least_over", "the least of such a rest", "v % 16 > 7"),
    **_asked("mod16_one_ahead", "the last of them", "v % 16 == -1", far=FAR, near=NEAR),
    **_asked("abs_meet_over", "an index of which a way has turned the sign", "a == 9", _ABS),
    **_asked("abs_moved_over", "the same with a number added", "a + 7 == 16", _ABS),
    **_asked("second_mask_aside", "one of two masks of an index", "m == 8", _SECOND),
    **_asked("flag_over", "a number that only one way sets, which is that of an index out of its array", "f", _FLAG),
    **_of("separate_masks_over", "a mask of an index, asked for by another one", _APART % 8,
          "g_ahead[m1 + 16]", "a_row[m1]"),
    **_of("separate_masks_few_over", "the same with a few numbers", _APART.replace("==", ">") % 251,
          "g_ahead[m1 + 16]", "a_row[m1]"),
    **_asked("sum_two_masks_over", "the sum of two masks of an index", "a + b == 12", _TWO),
    **_asked("sum_least_over", "the least of such a sum", "a + b > 8", _TWO),
    **_asked("less_two_masks_over", "the difference of two", "a - b == 8", _TWO),
    **_asked("sum_three_masks_over", "the sum of three", "a + b + (v & 16) == 28", _TWO),
}  # fmt: skip
_RIGHT_MET = {
    **_right("right_mod16", "v % 16 == 3"),
    **_right("right_mod16_most", "v % 16 < 4"),
    **_right("right_abs", "a == 3", _ABS),
    **_right("right_abs_not", "a != 9", _ABS),
    **_right("right_second_mask", "m == 0", _SECOND),
    **_right("right_flag", "!f", _FLAG),
    **_of("right_separate_masks", "", _APART % 3, "a_row[m1]", ""),
    **_right("right_sum_none", "a + b == 0", _TWO),
    **_right("right_sum_low", "a + b == 3", "int a = v & 2, b = v & 1; "),
    **_right("right_sum_other", "a + b == 12", "int a = w & 8, b = w & 4; "),
    **_right("right_sum_open", "a + b < 12", _TWO),
}

# --- bytes that a write leaves alone --------------------------------------------------------------


def _kept(name: str, what: str, ends: str, write: str, far: str = "big_row[k]", near: str = "") -> dict[str, Case]:
    """An index of which some bytes are written on the stack."""
    return _of(name, what, f"if ({ends}) {{ int k = v; w = long_one(w); {write}; return @ * 9 + w; }} return w;",
               far, near)  # fmt: skip


_FEW, _BEHIND = "v >= 0 && v < 4", "v >= 8 && v < 12"
_BYTE, _HALF = "((unsigned char*)&k)[%d] = (unsigned char)(%s)", "((short*)&k)[1] = (short)(%s)"
_UNION = "union { int i; unsigned char c[4]; } u; u.i = v; w = long_one(w); u.c[3] = (unsigned char)(w & 0); "
_BESIDE = {
    **_of("union_byte3_zero_over", "an index whose last byte is written over with what it was",
          f"if ({_BEHIND}) {{ {_UNION}return @ * 9 + w; }} return w;", "big_row[u.i]", ""),
    **_kept("partial_hi_short_zero_over", "the same of its upper half", _BEHIND, _HALF % "w & 0"),
    **_kept("partial_hi_short_any_over", "the same with any number there", _BEHIND, _HALF % "w"),
    **_kept("partial_hi_short_few_over", "the same with one of few bits", _BEHIND, _HALF % "w & 1",
            "g_ahead[k + 16]", "a_row[k]"),
    **_kept("partial_byte1_zero_over", "the same of its second byte", _BEHIND, _BYTE % (1, "w & 0")),
    **_kept("partial_byte2_zero_over", "the same of its third", _BEHIND, _BYTE % (2, "w & 0")),
    **_kept("partial_hi_short_sign_ahead", "the same of an index below 0", "v >= -4 && v < 0", _HALF % "w | -1",
            "g_ahead[k + 16]", "a_row[k]"),
}  # fmt: skip
_RIGHT_BESIDE = {
    **_kept("right_byte3", "", _FEW, _BYTE % (3, "w & 0"), "a_row[k]"),
    **_kept("right_hi_short", "", _FEW, _HALF % "w & 0", "a_row[k]"),
    **_kept("right_hi_short_any", "", _FEW, _HALF % "w", "a_row[k]"),
    **_kept("right_byte1", "", _FEW, _BYTE % (1, "w & 0"), "a_row[k]"),
}


# --- numbers that an index is none of, or that it is one of -----------------------------------------


_SAME = "if (v != %s) return w; "
_NONE = {
    **_asked("barred_all_over", "an index that is none of its array's", "(unsigned)v >= 4"),
    **_asked("barred_even_over", "the same of an even one", "(unsigned)v >= 4 && (v & 1) == 0"),
    **_asked("barred_each_over", "the same, asked for one by one", "v != 0 && v != 1 && v != 2 && v != 3"),
    **_of("met_few_over", "an index that is the same as a number of few bits",
          f"{_SAME % '(w & 3) + 7'}return @ * 3 + long_one(v);", "big_row[v]", ""),
    **_of("met_few_ahead", "the same with a number taken off", f"{_SAME % '(w & 3)'}int k = v - 4; w += long_one(k); "
          "return @ * 3 + w;", "g_ahead[k + 16]", "a_row[k]"),
}  # fmt: skip
_RIGHT_NONE = {
    **_right("right_barred_most", "(unsigned)v >= 3"),
    **_right("right_barred_odd", "(unsigned)v >= 2 && (v & 1) == 0"),
    **_right("right_barred_one", "v != 2"),
    **_of("right_met_few", "", f"{_SAME % '(w & 3)'}return @ * 3 + long_one(v);", "a_row[v]", ""),
    **_of("right_met_few_moved", "", f"{_SAME % '(w & 3) + 4'}int k = v - 4; w += long_one(k); return @ * 3 + w;",
          "a_row[k]", ""),
}  # fmt: skip


def far_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    return joined([
        cases_beside(root / name, HELPERS, DECLARED, wrong, right)
        for name, wrong, right in (
            ("away", _AWAY, _RIGHT_AWAY), ("met", _MET, _RIGHT_MET), ("beside", _BESIDE, _RIGHT_BESIDE),
            ("none", _NONE, _RIGHT_NONE),
        )
    ])  # fmt: skip
