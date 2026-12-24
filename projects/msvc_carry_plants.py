"""Wrong functions of which a proof forgets how few numbers an instruction can make of few: a carry, a product, a shift by
a number that is not told, the upper half of a product, or how far the rounds of a loop move an address that is chosen
anew in each of them. Beside them right functions that come as close as they may.

The programs are linked as those of `msvc_lost_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import LONG, Cases, joined
from projects.msvc_lost_plants import CUT, DECLARED, HELPERS, Case, cases_beside

MORE = HELPERS + (
    "int g_tab[16];\nint of_tab(int v) { g_tab[v & 15] = v; return g_tab[0]; }\n"
    f"int far_one(int v) {LONG % (6, 7)}"
)
LONGER = DECLARED + (
    "extern int g_tab[16];\nstatic char bytes_tab[400];\n"
    "int third(int v) { bytes_tab[0] = (char)v; return v * 11; }\n"
    "int fourth(int v) { return bytes_tab[0] * 3 + bytes_tab[200] * 17 + v; }\n"
)  # fmt: skip
SHORTER = (
    *CUT, ("static char bytes_tab[400];", "static char bytes_tab[128];\nstatic char z_bytes[272];"),
    ("bytes_tab[200] * 17", "z_bytes[72] * 17"),
)  # fmt: skip


def _two(name: str) -> tuple[str, str, str]:
    return f"?{name}@@YIHHH@Z", f"int {name}(int v, int w)", f"{name}(1, 2)"


def _of(name: str, what: str, body: str, far: str, near: str = "") -> dict[str, Case]:
    return {name: Case(what, *_two(name), body, far, near)}


def _over(name: str, what: str, index: str, ahead: str = "") -> dict[str, Case]:
    """An index that gets behind an array of 8, but not behind one of 16."""
    return _of(name, what, f"{ahead}return @ * 3 + long_one(v);", f"big_row[{index}]")


def _ahead(name: str, what: str, index: str, ahead: str = "") -> dict[str, Case]:
    """One that gets ahead of an array of 4, which `g_ahead`, `g_tab` and `bytes_tab` are linked ahead of."""
    return _of(name, what, f"{ahead}int i = {index}; return @ * 3 + long_one(v);", "g_ahead[i + 132]", "a_row[i]")


def _right(name: str, index: str, ahead: str = "") -> dict[str, Case]:
    return _of(name, "", f"{ahead}return @ * 3 + long_one(v);", f"a_row[{index}]")


_SUM = "unsigned __int64 s = (unsigned __int64)(unsigned)v + (unsigned)w; "
_LESS = "__int64 s = (__int64)(unsigned)v - (unsigned)w; "
_FEW = {
    **_over("adc_carry_over", "the carry of a sum of 64 bits", "(int)(s >> 32) + 7", _SUM),
    **_over("adc_more_over", "the same with a number added", "(int)(s >> 32)", _SUM.replace("; ", " + 0x700000000; ")),
    **_ahead("sbb_borrow_ahead", "what a difference of 64 bits borrows", "(int)(s >> 32)", _LESS),
    **_over("imul_masks_over", "the product of two numbers of few bits", "(v & 3) * (w & 3)"),
    **_over("imul_square_over", "the square of one", "(v & 3) * (v & 3)"),
    **_ahead("imul_sign_ahead", "the product with one that may be below 0", "(v >> 30) * (w & 1) + 1"),
    **_over("shl_mask_over", "a bit that a mask chooses", "(1 << (v & 1)) + 6"),
    **_over("shl_both_over", "few bits that others move up", "(v & 7) << (w & 1)", "w = long_one(w); "),
    **_over("shr_mask_over", "few bits that others move down", "(unsigned)(v & 15) >> (w & 1)"),
    **_over("sar_mask_over", "the same with a sign", "(v & 15) >> (w & 1)"),
    **_over("shr_any_over", "the same by any number", "(unsigned)(v & 15) >> w"),
    **_ahead("sar_mask_ahead", "a sign that others move down", "(v >> 28) >> (w & 1)"),
    **_over("part_over", "a tenth of few bits", "(v & 127) / 10"),
    **_over("part_wide_over", "the same of a number without a sign", "(unsigned)(v & 127) / 10"),
    **_over("part_any_over", "the part of few bits that a number of few bits leaves", "(v & 63) / ((w & 3) + 4)"),
    **_over("rest_any_over", "the rest of a division by such a number", "(unsigned)v % ((w & 3) + 9)"),
    **_over("not_over", "few bits turned round", "~(v & 7) + 15"),
}
_RIGHT_FEW = {
    **_right("right_carry", "(int)(s >> 32)", _SUM),
    **_right("right_borrow", "(int)(s >> 32) + 1", _LESS),
    **_right("right_product", "(v & 1) * (w & 3)"),
    **_right("right_shl", "1 << (v & 1)"),
    **_right("right_shr", "(unsigned)(v & 3) >> (w & 1)"),
    **_right("right_sar", "((v >> 30) >> (w & 1)) + 2"),
    **_right("right_part", "(v & 31) / 10"),
    **_right("right_quarter", "(v & 15) / 4"),
    **_right("right_not", "~(v & 1) + 3"),
    **_right("right_any_part", "v / 10"),
    **_right("right_few_part", "(v & 15) / ((w & 3) + 4)"),
    **_right("right_few_rest", "(unsigned)v % ((w & 1) + 3)"),
}

# --- the rounds of loops ---------------------------------------------------------------------------

_START = "int y = g_tab[2], a = v; char* p = &%s[y%s]; "
_ROUND = "for (int c = 0; c < %d; ++c, ++p) { int t = long_one(c); char* q = %s; a += *q * t; } return a;"
_CHOICE = "(t & 1) ? p + 1 : p"
_TWICE = "if (t & 1) { ++q; t += long_one(t); } if (t & 2) { ++q; t += long_one(t); } a += *q * t; } return a;"
_TWO_STARTS = "if (w > 5) { p += 3; a += long_one(w); } "
_NESTED = (
    "for (int c = 0; c < %d; ++c, p += 10) { char* r = p; for (int d = 0; d < 10; ++d, ++r) { int t = long_one(d); "
    f"char* q = {_CHOICE.replace('p', 'r')}; a += *q * t; }} }} return a;"
)


def _moved(name: str, what: str, body: str, more: str = "") -> dict[str, Case]:
    return _of(name, what, _START % ("bytes_tab", more) + body, "")


_ROUNDS = {
    **_moved("span_ptr_meet", "a loop from an unknown place that chooses its address", _ROUND % (200, _CHOICE)),
    **_moved("span_ptr_mask_meet", "the same with a bit beside the place", _ROUND % (200, _CHOICE), " + (v & 1)"),
    **_moved("span_ptr_twice", "the same with two choices",
             _ROUND.partition("a +=")[0] % (200, "p") + _TWICE),
    **_moved("span_ptr_starts", "the same from one of two places", _TWO_STARTS + _ROUND % (200, "p")),
    **_moved("span_ptr_nested", "the same in two loops", _NESTED % 20),
}
_RIGHT_MOVED = {
    **_moved("right_ptr_meet", "", _ROUND % (300, _CHOICE)),
    **_moved("right_ptr_mask", "", _ROUND % (300, _CHOICE), " + (v & 1)"),
    **_moved("right_ptr_nested", "", _NESTED % 30),
}


def carry_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    return joined([
        cases_beside(root / "few", MORE, LONGER, _FEW, _RIGHT_FEW, cut=SHORTER),
        cases_beside(root / "rounds", MORE, LONGER, _ROUNDS, _RIGHT_MOVED, cut=SHORTER),
    ])  # fmt: skip
