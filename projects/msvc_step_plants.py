"""Wrong functions of which a proof takes the rounds of a loop for fewer than they are, where the number that a loop
starts from is only told ahead of it or an inner loop has its own least; and those that give an address back beside a
number that nobody knows the most of, or by a local that another function has written to. Beside them right functions
that come as close as they may.

The programs are linked as those of `msvc_carry_plants` and `msvc_lost_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import Cases, joined
from projects.msvc_carry_plants import LONGER, MORE, SHORTER
from projects.msvc_lost_plants import MINE, ON, WASHERS, WASHING, Case, cases_beside, near

_START = "int y = g_tab[2], a = v; char* p = &bytes_tab[y]; "


def _loop(name: str, what: str, body: str) -> dict[str, Case]:
    """A pointer that goes up from an unknown index, by more than 128 bytes if it is wrong."""
    head = f"int {name}(int v, int w)"
    return {name: Case(what, f"?{name}@@YIHHH@Z", head, f"{name}(1, 2)", f"{_START}{body} return a;")}


def _up(most: int) -> str:
    return ("if (v < 0 || v > 1) return a; "
            f"for (int c = v; c < {most}; ++c, ++p) {{ int t = long_one(c); a += *p * t; }}")  # fmt: skip


def _down(least: int) -> str:
    return (f"if (w < {least} || w > {least + 1}) return a; "
            "for (int n = w; n > 0; --n, ++p) { int t = long_one(n); a += *p * t; }")  # fmt: skip


def _inner(steps: str, body: str) -> str:
    """A loop of 100 rounds, with another one in it."""
    return (f"for (int c = 0; c < 100; ++c) {{ int t = long_one(c); a += *p * t; "
            f"for (int d = {steps}; d > 0; --d) {{ {body} }} }}")  # fmt: skip


_TWICE = ("p = bytes_tab; int s = 0; for (int c = 0; c < 100; ++c) { int t = long_one(c + v); "
          "for (int d = (t & 1) + %d; d > 0; --d) { s += *p; ++p; } s += *p; ++p; } a = s + w;")  # fmt: skip
_PLAIN, _CALLED = "++p; a += long_one(d);", "a += *p * long_one(d); ++p; w = long_one(a + (int)*p);"
_ROUNDS = {
    **_loop("span_count_from_if_range", "a loop from a number that is asked for ahead of it", _up(200)),
    **_loop("span_count_down_if_range", "one down from such a number", _down(200)),
    **_loop("span_ptr_inner_two_step", "a loop in which another one goes round twice at least",
            _inner("(t & 1) + 2", _PLAIN)),
    **_loop("span_ptr_inner_used", "the same where the inner one uses the pointer", _inner("(t & 1) + 2", _CALLED)),
    **_loop("span_ptr_inner_do", "the same with a loop that is asked behind its round",
            "for (int c = 0; c < 100; ++c) { int d = (c & 1) + 2; "
            "do { a += *p * long_one(d); ++p; } while (--d > 0); }"),
    **_loop("span_ptr_inner_once", "the same with another step behind it", _TWICE % 1),
}  # fmt: skip
_RIGHT_ROUNDS = {
    **_loop("right_inner_any", "", _TWICE % 0),
    **_loop("right_count_from", "", _up(100)),
    **_loop("right_count_down", "", _down(100)),
    **_loop("right_inner_one", "", _inner("(t & 1) + 1", _PLAIN)),
    **_loop("right_inner_none", "", _inner("t & 3", _CALLED)),
}

# --- what is given back ----------------------------------------------------------------------------

_INTO = "int wash_into(int* out, int* p)"
_WASHERS = f"{WASHERS}{_INTO} {{ *out = (int)(p - 10); return long_one(3); }}\n"
_WASHING = f"{WASHING}{_INTO};\nextern float g_part;\nfloat g_part = 2.5f;\n"
_WASHED = "int* p = wash(&@); long_one(v); "


def _back(name: str, what: str, body: str, args: str = "16, 1") -> dict[str, Case]:
    return {name: Case(what, f"?{name}@@YIHHH@Z", f"int {name}(int v, int z)", f"{name}({args})", near(body), ON, MINE)}


def _float(name: str, what: str, body: str, near_: str = "") -> dict[str, Case]:
    """What gives a float back is only asked whether it is great, as no run-time library is there."""
    symbol, head = f"?{name}@@YIMHH@Z", f"float {name}(int v, int z)"
    return {name: Case(what, symbol, head, f"({name}(16, 1) > 3)", near(body), ON if near_ else MINE, near_)}


def _right(name: str, body: str) -> dict[str, Case]:
    return {name: Case("", f"?{name}@@YIHHH@Z", f"int {name}(int v, int z)", f"{name}(16, 1)", near(body), MINE)}


_BACK = {
    **_back("ret_washed_low16_param_base", "the lower half of an address beside a number that was given",
            f"{_WASHED}return ((int)p & 0xffff) + z;", "16, 0x00400000"),
    **_back("ret_washed_low16_call_base", "the same beside one that another function gave",
            f"{_WASHED}return ((int)p & 0xffff) + long_one(z);"),
    **_back("ret_washed_low16_twice_base", "the same beside a multiple",
            f"{_WASHED}return ((int)p & 0xffff) + z * 65536;"),
    **_back("ret_washed_callee_into_local", "an address that another function put into a local",
            "int k = z; int a = wash_into(&k, &@); return a + k * 2 + long_one(z);"),
    **_back("ret_half_local", "half an address that the function itself put there",
            "int k = (int)&@ >> 1; int a = stash(&k); return a + k * 2 + long_one(z);"),
    **_float("ret_stash_float_pun", "an address that another function has put into memory, read as a float",
             "stash(&@); return *(float*)&g_slot;", MINE),
    **_float("ret_stash_float_sum", "the same in a sum", "stash(&@); return *(float*)&g_slot * 2.0f + z;", MINE),
}  # fmt: skip
_RIGHT_BACK = {
    **_right("right_low_few", f"{_WASHED}return ((int)p & 0xff) * 3 + (z & 7);"),
    **_right("right_into_own",
             "long_one((int)&@); int k = z; int a = wash_into(&k, 0); return a + k * 2 + long_one(z);"),
    **_float("right_float_read", "", "stash(&@); return g_part * 3.0f;"),
    **_float("right_float_ahead", "", "float f = *(float*)&g_slot; stash(&@); return f;"),
    **_right("right_low_other", "long_one((int)&@); return (v & 0xffff) + z;"),
}


def step_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    return joined([
        cases_beside(root / "rounds", MORE, LONGER, _ROUNDS, _RIGHT_ROUNDS, cut=SHORTER),
        cases_beside(root / "back", _WASHERS, _WASHING, _BACK, _RIGHT_BACK),
    ])  # fmt: skip
