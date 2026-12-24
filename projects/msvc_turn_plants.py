"""Wrong functions of which a proof forgets how far something gets: a loop whose rounds differ or that starts or ends at a
number of few bits, a division by a number below 0 or by a great one, the upper half of a product, a shift of a number
that has no sign, and an address that is given back as a float or put together again from few bits. Beside them right
functions that come as close as they may.

The programs are those of `msvc_carry_plants` and `msvc_lost_plants`, with other functions. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import Cases, joined
from projects.msvc_carry_plants import LONGER, MORE, SHORTER
from projects.msvc_lost_plants import MINE, ON, WASHERS, WASHING, Case, cases_beside, near


def _two(name: str) -> tuple[str, str, str]:
    return f"?{name}@@YIHHH@Z", f"int {name}(int v, int w)", f"{name}(1, 2)"


def _of(name: str, what: str, body: str, far: str = "", near: str = "") -> dict[str, Case]:
    return {name: Case(what, *_two(name), body, far, near)}


# --- the rounds of loops ---------------------------------------------------------------------------

_PLACE = "int y = g_tab[2], a = v; char* p = &bytes_tab[y]; "
_INDEX = "int y = g_tab[2], a = v; "
_VARIED = "for (int c = 0; c < %d; ++c) { int t = long_one(c); a += %s * t; if (t & 1) { %s; a += long_one(a); } %s; } return a;"
_DOWN = "for (int c = 0; c < %d; ++c) { int t = long_one(c); a += *p * t; if (t & 1) { --p; a += long_one(a); } --p; } return a;"
_INNER = (
    "for (int c = 0; c < %d; ++c) { int t = long_one(c); a += *p * t; "
    "for (int d = t & 3; d > 0; --d) { ++p; a += long_one(d); } ++p; } return a;"
)
_COUNTED = "for (int c = %s; c < %s; ++c, ++p) { int t = long_one(c); a += *p * t; } return a;"
_ROUNDS = {
    **_of("span_ptr_var_step", "a pointer that some rounds move twice", _PLACE + _VARIED % (200, "*p", "++p", "++p")),
    **_of("span_idx_var_step", "an index that some rounds move twice",
          _INDEX + _VARIED % (200, "bytes_tab[y]", "++y", "++y")),
    **_of("span_ptr_var_down", "a pointer that some rounds move down twice", _PLACE + _DOWN % 200),
    **_of("span_ptr_inner_step", "a pointer that a loop within the loop moves too", _PLACE + _INNER % 200),
    **_of("span_count_from_mask", "a loop that starts at one of two numbers", _PLACE + _COUNTED % ("v & 1", "200")),
    **_of("span_count_until_200_plus_mask", "a loop that ends at one of two numbers",
          _PLACE + _COUNTED % ("0", "200 + (w & 1)")),
}  # fmt: skip
_RIGHT_ROUNDS = {
    **_of("right_ptr_var_step", "", _PLACE + _VARIED % (100, "*p", "++p", "++p")),
    **_of("right_idx_var_step", "", _INDEX + _VARIED % (100, "bytes_tab[y]", "++y", "++y")),
    **_of("right_ptr_some_step", "", _PLACE + _VARIED % (300, "*p", "++p", "a += c")),
    **_of("right_ptr_var_down", "", _PLACE + _DOWN % 100),
    **_of("right_ptr_inner_step", "", _PLACE + _INNER % 100),
    **_of("right_count_from_mask", "", _PLACE + _COUNTED % ("v & 1", "100")),
    **_of("right_count_until", "", _PLACE + _COUNTED % ("0", "100 + (w & 1)")),
}

# --- divisions, products and shifts ----------------------------------------------------------------

_HALF = "unsigned __int64 s = (unsigned __int64)(unsigned)v * (unsigned)((w & 7) + %d); "
_HALF_OF = "__int64 s = (__int64)v * ((w & 7) + %d); "
_LONG_W = "int d = (w & 3) - 7; "  # from -7 to -4


def _over(name: str, what: str, index: str, ahead: str = "") -> dict[str, Case]:
    return _of(name, what, f"{ahead}return @ * 3 + long_one(v);", f"big_row[{index}]")


def _ahead(name: str, what: str, index: str, ahead: str = "") -> dict[str, Case]:
    return _of(name, what, f"{ahead}int i = {index}; return @ * 3 + long_one(v);", "g_ahead[i + 132]", "a_row[i]")


def _right(name: str, index: str, ahead: str = "") -> dict[str, Case]:
    return _of(name, "", f"{ahead}return @ * 3 + long_one(v);", f"a_row[{index}]")


_FEW = {
    **_ahead("idiv_neg_divisor_zero", "a part of few bits by a number below 0", "(v & 15) / d", _LONG_W),
    **_ahead("idiv_neg_divisor_ahead1", "the same with a number added", "(v & 15) / d + 1", _LONG_W),
    **_over("idiv_neg_rest_over", "the rest of a division by a number below 0", "(v & 63) % d + 2",
            "int d = (w & 3) - 12; "),
    **_over("udiv_large_divisor_over", "a part of any number by a great one",
            "(unsigned)v / (unsigned)((w & 3) + 0x20000000) + 2"),
    **_over("mul_64_high_over", "the upper half of a product without a sign", "(int)(s >> 32)", _HALF % 8),
    **_ahead("imul_64_high_over", "the same with a sign", "(int)(s >> 32)", _HALF_OF % 1),
    **_over("index_met_few_over", "an index that met a number of few bits", "v", "if (v != (w & 3) + 8) return w; "),
    **_over("index_from_few_over", "an index that is no less than one", "v", "if (v < (w & 3) + 8) return w; "),
    **_over("shr_cl_7fffffff_over", "a number without a sign that others move down",
            "(unsigned)(v & 0x7fffffff) >> ((w & 1) + 27)"),
}
_RIGHT_FEW = {
    **_right("right_neg_part", "(v & 15) / d + 3", _LONG_W),
    **_right("right_neg_rest", "(v & 63) % d", "int d = (w & 1) - 4; "),
    **_right("right_neg_negative", "(-(v & 15)) / d", _LONG_W),
    **_right("right_index_met_few", "v", "if (v != (w & 3)) return w; "),
    **_right("right_large_part", "(unsigned)v / (unsigned)((w & 3) + 0x40000000)"),
    **_right("right_any_divisor", "(unsigned)v / (unsigned)((w & 3) + 3)"),
    **_right("right_high", "(int)(s >> 32)", "unsigned __int64 s = (unsigned __int64)(unsigned)v * (unsigned)((w & 1) + 3); "),
    **_right("right_shr_cl", "(unsigned)(v & 0x7fffffff) >> ((w & 1) + 29)"),
}

# --- what is given back ----------------------------------------------------------------------------


def _back(name: str, kind: str, letter: str) -> tuple[str, str, str]:
    """What gives a float back is only asked whether it is great: no run-time library is there to make a number of it."""
    return f"?{name}@@YI{letter}HH@Z", f"{kind} {name}(int v, int z)", f"({name}(16, 1) > 3)"


_WASHED = "int* p = wash(&@); long_one(v); "
# Another function may have put a number there by then, or have left what this one put there.
_KEPT = "int k = z; int a = stash(&k); %sreturn a + k * 2 + long_one(z);"
_WASHERS = f"{WASHERS}double wide_of(int* p) {{ return *p * 2.0; }}\n"
_WASHING = f"{WASHING}double wide_of(int* p);\nextern double g_wide;\ndouble g_wide = 2.5;\n"
_BACK = {
    "ret_washed_double": Case("an address that another function has moved, given back as a `double`",
                              *_back("ret_washed_double", "double", "N"), near(f"{_WASHED}return (double)(int)p;"), ON, MINE),
    "ret_washed_float": Case("the same as a `float`", *_back("ret_washed_float", "float", "M"),
                             near(f"{_WASHED}return (float)(int)p;"), ON, MINE),
    "ret_washed_double_sum": Case("the same with a number added", *_back("ret_washed_double_sum", "double", "N"),
                                  near(f"{_WASHED}return (double)(int)p * 2.0 + z;"), ON, MINE),
    "ret_washed_low16_base": Case("its low half beside a great number", *_back("ret_washed_low16_base", "int", "H"),
                                  near(f"{_WASHED}return ((int)p & 0xffff) + 0x00400000;"), ON, MINE),
    "ret_washed_two_bytes_base": Case("two of its bytes beside one", *_back("ret_washed_two_bytes_base", "int", "H"),
                                      near(f"{_WASHED}int b0 = (int)p & 0xff, b1 = ((int)p >> 8) & 0xff; "
                                           "return b1 * 256 + b0 + 0x00400000;"), ON, MINE),
    "ret_washed_kept": Case("the same, twice, read again from a local that others may write", *_back("ret_washed_kept", "int", "H"),
                            near(_KEPT % "if (a & 1) k = (int)wash(&@); "), ON, MINE),
}  # fmt: skip
_RIGHT_BACK = {
    "right_double": Case("", *_back("right_double", "double", "N"), near("return wide_of(&@) * 3.0 + z;"), MINE),
    "right_double_of": Case("", *_back("right_double_of", "double", "N"), near("return (double)(stash(&@) * 3 + z);"), MINE),
    "right_double_read": Case("", *_back("right_double_read", "double", "N"),
                              near("int a = stash(&@); return g_wide * 3.0 + (a > 3);"), MINE),
    "right_low_number": Case("", *_back("right_low_number", "int", "H"),
                             near(f"{_WASHED}return ((int)p & 0xff) * 3 + 5;"), MINE),
    "right_kept": Case("", *_back("right_kept", "int", "H"), near("long_one((int)&@); " + _KEPT % ""), MINE),
    "right_number_base": Case("", *_back("right_number_base", "int", "H"),
                              near("return stash(&@) * 3 + 0x00400000;"), MINE),
}  # fmt: skip


def turn_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    return joined([
        cases_beside(root / "rounds", MORE, LONGER, _ROUNDS, _RIGHT_ROUNDS, cut=SHORTER),
        cases_beside(root / "few", MORE, LONGER, _FEW, _RIGHT_FEW, cut=SHORTER),
        cases_beside(root / "back", _WASHERS, _WASHING, _BACK, _RIGHT_BACK),
    ])  # fmt: skip
