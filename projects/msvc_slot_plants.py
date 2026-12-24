"""Wrong functions of which a proof forgets what a place on the stack held once somebody was given its address, or what was
asked of its upper bytes, and those that give an address back as a number: moved, turned round, or as the upper half of
64 bits. Beside them right functions that come as close as they may.

The programs are those of `msvc_lost_plants`, with other functions. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import Cases, joined
from projects.msvc_lost_plants import (
    AWAY, DECLARED, FAR, FIVE, HELPERS, IN, MINE, NEAR, ON, OVER, SUM, WASHERS, WASHING, Case, cases_beside, given, near,
    part_of,
)  # fmt: skip

# --- whose address somebody has --------------------------------------------------------------------

_CALLS = f"{FIVE % 'a1'}return @ * 9 + {SUM} + a2 + s; }} return a1 + s;"


def _shared(ends: str, then: str = "") -> str:
    """A number that somebody was given the address of ahead of what is asked of it, over five calls."""
    return f"int s = seen(&v); if ({ends}) {{ {then}{_CALLS}"


_SHARED = {
    "shared_ahead": Case("an index that somebody has the address of, asked for ahead of calls",
                         *given("shared_ahead", "int", "H"), _shared(AWAY), FAR, NEAR),
    "shared_over": Case("the same behind its array", *given("shared_over", "int", "H"), _shared(OVER), "big_row[v]"),
    "shared_short": Case("the same of a `short`", *given("shared_short", "short", "F"),
                         _shared(AWAY).replace("&v", "(int*)&v"), FAR, NEAR),
    "shared_again": Case("the same, given away once more", *given("shared_again", "int", "H"),
                         _shared(AWAY, "s += seen(&v); "), FAR, NEAR),
    "shared_store": Case("the same ahead of a write by an unknown address", *given("shared_store", "int", "H"),
                         f"int s = seen(&v); if ({AWAY}) {{ *(int*)a1 = a2; return @ * 9 + s; }} return s;", FAR, NEAR),
}  # fmt: skip
_RIGHT_SHARED = {
    "right_shared": Case("", *given("right_shared", "int", "H"),
                         f"int s = seen(&v); if ({IN}) {{ int own = @; {FIVE % 'a1'}return own * 9 + {SUM} + s; }} return s;",
                         NEAR),
    "right_filled": Case("", *given("right_filled", "int", "H"),
                         "int own; int s = seen(&own); return a_row[own] * 9 + long_one(s) + v;"),
    "right_set": Case("", *given("right_set", "int", "H"),
                      "int own = 0; int s = seen(&own); return a_row[own] * 9 + long_one(s) + v;"),
}  # fmt: skip

# --- the upper bytes of a place --------------------------------------------------------------------

_TWO = "struct TwoShorts { short s1; short s2; };\nstruct FourChars { signed char c1, c2, c3, c4; };\n"
_HIGH, _TOP = "((short*)&v)[1]", "((signed char*)&v)[%d]"


def _two(name: str, kind: str = "TwoShorts") -> tuple[str, str, str]:
    return f"?{name}@@YIHHHU{kind}@@@Z", f"int {name}(int a1, int a2, {kind} v)", f"{name}(1, 2, {kind}())"


def _half(ends: str, half: str) -> str:
    return part_of(ends.replace("v", half))


def _stepped(ends: str, step: str) -> str:
    """A `short` that is moved behind what was asked of it."""
    return f"if ({ends}) {{ {step} {FIVE % 'a1'}return @ * 9 + {SUM} + a2; }} return a1;"


_UPPER = {
    "unaligned_hi_ahead": Case("an index of which only the upper half was asked for",
                               *given("unaligned_hi_ahead", "int", "H"), part_of(f"{_HIGH} == -1"), FAR, NEAR),
    "unaligned_hi_over": Case("the same behind its array", *given("unaligned_hi_over", "int", "H"),
                              part_of(f"{_HIGH} == 1"), "g_ahead[v + 16]", "a_row[v]"),
    "unaligned_top": Case("the same of its last byte", *given("unaligned_top", "int", "H"),
                          part_of(f"{_TOP % 3} < 0"), FAR, NEAR),
    "unaligned_second": Case("the same of its second byte", *given("unaligned_second", "int", "H"),
                             part_of(f"{_TOP % 1} == 5"), "g_ahead[v + 16]", "a_row[v]"),
    "low_byte": Case("an index of which only the lowest byte was asked for", *given("low_byte", "int", "H"),
                     part_of("(signed char)v == 5"), "g_ahead[v + 16]", "a_row[v]"),
    "unaligned_held": Case("the same of an index that a register holds", *given("unaligned_held", "int", "H"),
                           f"a2 += leaf(v); {part_of(f'{_HIGH} == -1')}", FAR, NEAR),
    "unaligned_set": Case("an index of which the upper half was set", *given("unaligned_set", "int", "H"),
                          f"{_HIGH} = 1; {part_of('a2 != 7')}", "g_ahead[v + 16]", "a_row[v]"),
    "two_shorts": Case("the second `short` of a struct", *_two("two_shorts"), _half(AWAY, "v.s2"),
                       "g_ahead[v.s2 + 15]", "a_row[v.s2 - 1]"),
    "two_shorts_over": Case("the same behind its array", *_two("two_shorts_over"), _half(OVER, "v.s2"), "big_row[v.s2]"),
    "four_chars": Case("the third `char` of a struct", *_two("four_chars", "FourChars"), _half(AWAY, "v.c3"),
                       "g_ahead[v.c3 + 15]", "a_row[v.c3 - 1]"),
    "short_inc_ahead": Case("a `short` that is moved up", *given("short_inc_ahead", "short", "F"),
                            _stepped("v >= -6 && v <= -1", "++v;"), FAR, NEAR),
    "short_inc_over": Case("the same behind its array", *given("short_inc_over", "short", "F"),
                           _stepped("v >= 7 && v < 15", "++v;"), "big_row[v]"),
}  # fmt: skip
_RIGHT_UPPER = {
    "right_two_shorts": Case("", *_two("right_two_shorts"), _half(IN, "v.s2"), "a_row[v.s2 - 1]"),
    "right_first_short": Case("", *_two("right_first_short"), _half(f"{IN} && w == 5", "v.s1").replace("w", "v.s2"),
                              "a_row[v.s1 - 1]"),
    "right_four_chars": Case("", *_two("right_four_chars", "FourChars"), _half(IN, "v.c3"), "a_row[v.c3 - 1]"),
    "right_short_inc": Case("", *given("right_short_inc", "short", "F"), _stepped("v >= 0 && v <= 3", "++v;"), NEAR),
    "right_short_dec": Case("", *given("right_short_dec", "short", "F"), _stepped("v >= 2 && v <= 5", "--v;"), NEAR),
}  # fmt: skip

# --- what is given back as a number ----------------------------------------------------------------


def _number(name: str, kind: str = "int", letter: str = "H") -> tuple[str, str, str]:
    return f"?{name}@@YI{letter}HH@Z", f"{kind} {name}(int v, int z)", f"{name}(16, 1)"


_STASHED = "g_slot = &@; stash(g_slot); return %s;"
_UNION = "union { struct { int lo, hi; } s; __int64 q; } u; u.s.lo = v; u.s.hi = 0; "
_BACK = {
    "ret_washed_sum": Case("an address that another function has moved, given back as a number with one added",
                           *_number("ret_washed_sum"), near("int* p = wash(&@); long_one(v); return (int)(p + z);"),
                           ON, MINE),
    "ret_stashed_sum": Case("the same of one that is found again", *_number("ret_stashed_sum"),
                            near(_STASHED % "(int)(g_slot + z)"), ON, MINE),
    "ret_washed_neg": Case("the same, turned round", *_number("ret_washed_neg"),
                           near("int* p = wash(&@); long_one(v); return -(int)p;"), ON, MINE),
    "ret_stashed_twice": Case("the same, twice", *_number("ret_stashed_twice"),
                              near(_STASHED % "(int)g_slot * 2 + 1"), ON, MINE),
    "ret_i64_union_sum": Case("the same in the upper half of 64 bits", *_number("ret_i64_union_sum", "__int64", "_J"),
                              _UNION + near("int* p = wash(&@); long_one(v); u.s.hi = (int)(p + z);", "return u.q;"),
                              ON, MINE),
}  # fmt: skip
_RIGHT_BACK = {
    "right_number_sum": Case("", *_number("right_number_sum"), near("return stash(&@) * 3 + z;"), MINE),
    "right_number_neg": Case("", *_number("right_number_neg"), near("return z - stash(&@);"), MINE),
    "right_number": Case("", *_number("right_number"), near("return stash(&@);"), MINE),
}


def slot_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    return joined([
        cases_beside(root / "shared", HELPERS, DECLARED, _SHARED, _RIGHT_SHARED),
        cases_beside(root / "upper", HELPERS, _TWO + DECLARED, _UPPER, _RIGHT_UPPER),
        cases_beside(root / "numbers", WASHERS, WASHING, _BACK, _RIGHT_BACK),
    ])  # fmt: skip
