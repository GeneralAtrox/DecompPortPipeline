"""Wrong functions of which a proof takes less than it was told: an index that is made of what is the same as some low
bits, the lower bytes of one that a write above them leaves alone, the rounds of an inner loop that a sum or a multiple
tells, and an address that is read as a float from where nobody has named a float. Beside them right functions that come
as close as they may.

The programs are linked as those of `msvc_carry_plants` and `msvc_lost_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import Cases, joined
from projects.msvc_carry_plants import LONGER, MORE, SHORTER
from projects.msvc_lost_plants import DECLARED, HELPERS, MINE, ON, WASHERS, WASHING, Case, cases_beside


def _of(name: str, what: str, body: str, far: str = "", near: str = "") -> dict[str, Case]:
    return {name: Case(what, f"?{name}@@YIHHH@Z", f"int {name}(int v, int w)", f"{name}(1, 2)", body, far, near)}


# --- what is the same as some low bits ------------------------------------------------------------


def _same(name: str, what: str, index: str, far: str = "big_row[q]", near: str = "", most: int = 15) -> dict[str, Case]:
    body = f"if (v != (w & {most})) return w; int q = {index}; w += long_one(q); return @ * 3 + w;"
    return _of(name, what, body, far, near)


_SAME = {
    **_same("low_shift_ahead", "half of what is the same as four bits, brought back too far", "(v >> 1) - 8",
            "g_ahead[q + 16]", "a_row[q]"),
    **_same("low_shift_over", "the same moved up", "(v >> 1) + 8"),
    **_same("low_or_over", "another bit beside what is the same as three", "v | 8", most=7),
    **_same("low_or_same_over", "another bit in what is the same as four", "v | 8"),
    **_same("low_part_over", "a third of it, moved up", "v / 3 + 8"),
    **_same("low_sum_over", "what is the same as three bits, moved up", "v + 8", most=7),
    **_same("low_twice_over", "twice what is the same as two bits, moved up", "v * 2 + 8", most=3),
    **_same("low_less_ahead", "a number less what is the same as two bits", "-1 - v", "g_ahead[q + 16]", "a_row[q]", 3),
}  # fmt: skip
_RIGHT_SAME = {
    **_same("right_low_same", "", "v", "a_row[q]"),
    **_same("right_low_quarter", "", "v >> 2", "a_row[q]"),
    **_same("right_low_fourth", "", "v / 4", "a_row[q]"),
    **_same("right_low_up", "", "(v >> 1) + 1", "big_row[q]"),
    **_same("right_low_or", "", "v | 1", "a_row[q]", most=3),
    **_same("right_low_sum", "", "v + 8", "big_row[q]", most=7),
}

# --- what a write above the lower bytes leaves of them --------------------------------------------


def _put(name: str, what: str, index: str, write: str, far: str = "big_row[k]") -> dict[str, Case]:
    return _of(name, what, f"int k = {index}; int z = long_one(v); {write} return @ * 9 + z;", far)


def _put_in(name: str, what: str, one: str, other: str, far: str = "big_row[k]") -> dict[str, Case]:
    """The same of an index that is in one of two rows of numbers."""
    body = f"if (({one}) || ({other})) {{ int k = v; int z = long_one(v); {_HIGH} return @ * 9 + z; }} return w;"
    return _of(name, what, body, far)


_HIGH, _SECOND = "((short*)&k)[1] = (short)w;", "((unsigned char*)&k)[1] = 0;"
_THIRD = "((unsigned char*)&k)[2] = 0;"
_LEFT = {
    **_put("left_two_over", "the lower half of one of two numbers", "(v & 1) ? 0x10009 : 9", _HIGH),
    **_put("left_two_sum_over", "the same of two that differ below as well", "(v & 1) ? 0x1000a : 9", _HIGH),
    **_put("left_bits_over", "the same of a number beside bits that are moved up", "(v & 3) << 16 | 9", _HIGH),
    **_put("left_byte_over", "the first byte ahead of the second one", "(w & 1) ? 0x109 : 9", _SECOND),
    **_put("left_third_over", "the first two bytes ahead of the third one", "(v & 1) ? 0x10009 : 9", _THIRD),
    **_put_in("left_rows_over", "the lower half of what is in one of two rows", "v >= 8 && v < 12",
              "v >= 0x10008 && v < 0x1000c"),
    **_put_in("left_row_over", "the same of what is a number or in a row", "v == 9", "v >= 0x2000a && v < 0x2000c"),
}  # fmt: skip
_RIGHT_LEFT = {
    **_put("right_left_two", "", "(v & 1) ? 0x10003 : 3", _HIGH, "a_row[k]"),
    **_put("right_left_byte", "", "(w & 1) ? 259 : 3", _SECOND, "a_row[k]"),
    **_put("right_left_bits", "", "(v & 3) << 16 | 2", _HIGH, "a_row[k]"),
    **_put("right_left_third", "", "(v & 1) ? 0x10003 : 3", _THIRD, "a_row[k]"),
    **_put_in("right_left_rows", "", "v >= 0 && v < 4", "v >= 0x10000 && v < 0x10004", "a_row[k]"),
    **_of("right_left_byte_late", "", f"int z = long_one(v); int k = (z & 1) ? 259 : 3; {_SECOND} return @ * 9 + z + w;",
          "a_row[k]"),
}  # fmt: skip

# --- the rounds of an inner loop ------------------------------------------------------------------


def _inner(name: str, what: str, steps: str, rounds: int = 100, more: str = "") -> dict[str, Case]:
    """A pointer that goes up by 128 bytes at least if it is wrong."""
    return _of(name, what, (
        f"char* p = bytes_tab; int s = 0; for (int c = 0; c < {rounds}; ++c) {{ int t = long_one(c + v); {more}"
        f"for (int d = {steps}; d > 0; --d) {{ s += *p; ++p; }} s += *p; ++p; }} return s + w;"
    ))  # fmt: skip


def _from(name: str, what: str, most: int) -> dict[str, Case]:
    """A loop from what is the same as two bits."""
    return _of(name, what, (
        "int y = g_tab[2], a = v; char* p = &bytes_tab[y]; if (v != (w & 3)) return a; "
        f"for (int c = v; c < {most}; ++c, ++p) {{ int t = long_one(c); a += *p * t; }} return a;"
    ))  # fmt: skip


_OTHER = "int u = long_one(c + w); "
_ROUNDS = {
    **_from("low_loop_over", "a loop from what is the same as two bits", 200),
    **_inner("inner_scaled", "an inner loop that a multiple tells to go round", "(t & 1) * 2 + 1"),
    **_inner("inner_scaled_more", "the same of another one", "(t & 3) * 5 + 1"),
    **_inner("inner_sum", "the same that a sum tells", "(t & 1) + (u & 1) + 1", more=_OTHER),
    **_inner("inner_sum_scaled", "the same that a sum of multiples tells", "(t & 1) * 2 + (u & 3) + 1", more=_OTHER),
    **_inner("inner_less", "the same that a difference tells", "(t & 1) - (u & 1) + 2", more=_OTHER),
}
_RIGHT_ROUNDS = {
    **_from("right_low_loop", "", 100),
    **_inner("right_inner_scaled", "", "(t & 1) * 2"),
    **_inner("right_inner_sum", "", "(t & 1) + (u & 1)", more=_OTHER),
    **_inner("right_inner_scaled_few", "", "(t & 1) * 2 + 1", 60),
    **_inner("right_inner_sum_few", "", "(t & 1) + (u & 1) + 1", 60, _OTHER),
}

# --- floats that are none -------------------------------------------------------------------------

_INTO = "int wash_into(int* out, int* p)"
_WASHERS = (
    f"{WASHERS}{_INTO} {{ *out = (int)(p - 10); return long_one(3); }}\nint* g_other = &g_dummy;\n"
    "float g_parts[4] = {1.5f, 2.5f, 3.5f, 4.5f};\n"
)
_WASHING = f"{WASHING}{_INTO};\nextern int* g_other;\nextern float g_parts[4];\n"


def _float(name: str, what: str, body: str) -> dict[str, Case]:
    """What gives a float back is only asked whether it is great, as no run-time library is there."""
    symbol, head = f"?{name}@@YIMHH@Z", f"float {name}(int v, int z)"
    whole = f"if (v >= 16 && v < 26) {{ {body} }} return 0;"
    return {name: Case(what, symbol, head, f"({name}(16, 1) > 3)", whole, ON if what else MINE, MINE if what else "")}


_CHOSEN = "int** pp = (z & 1) ? &g_slot : &g_other; stash(&@); "
_FLOATS = {
    **_float("float_local", "a local that another function has put an address into, read as a float",
             "int k = z; wash_into(&k, &@); return *(float*)&k;"),
    **_float("float_local_sum", "the same in a sum", "int k = z; wash_into(&k, &@); return *(float*)&k + z;"),
    **_float("float_chosen", "one of two variables that may hold one, read as a float", f"{_CHOSEN}return *(float*)pp;"),
    **_float("float_chosen_twice", "a multiple of it", f"{_CHOSEN}return *(float*)pp * 2.0f;"),
}
_RIGHT_FLOATS = {
    **_float("right_float_local", "", "float k = (float)z; stash(&@); return k * 2.0f;"),
    **_float("right_float_const", "", "stash(&@); return 2.5f;"),
    **_float("right_float_row", "", "stash(&@); return g_parts[z & 3];"),
}


def row_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    return joined([
        cases_beside(root / "same", HELPERS, DECLARED, _SAME, _RIGHT_SAME),
        cases_beside(root / "left", HELPERS, DECLARED, _LEFT, _RIGHT_LEFT),
        cases_beside(root / "rounds", MORE, LONGER, _ROUNDS, _RIGHT_ROUNDS, cut=SHORTER),
        cases_beside(root / "floats", _WASHERS, _WASHING, _FLOATS, _RIGHT_FLOATS),
    ])  # fmt: skip
