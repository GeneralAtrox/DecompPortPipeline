"""Wrong functions of which a proof forgets a part of what it had been told: a byte that a later write leaves of an
earlier one, a float that a function may write by a pointer that nobody follows, and what several sums tell together of
the numbers in them. Beside them right functions that come as close as they may, one with a gap that a loop keeps.

The programs are linked as those of `msvc_loose_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import Cases, joined
from projects.msvc_carry_plants import LONGER, MORE
from projects.msvc_lost_plants import CUT, DECLARED, HELPERS, MINE, ON, WASHERS, WASHING, Case, cases_beside


def _of(name: str, what: str, body: str, far: str = "", near: str = "") -> dict[str, Case]:
    return {name: Case(what, f"?{name}@@YIHHH@Z", f"int {name}(int v, int w)", f"{name}(1, 2)", body, far, near)}


# --- what is left of a write -------------------------------------------------------------------------

_HUGE = (
    "static int huge_row[1200];\nint fill(int v) { huge_row[0] = v; huge_row[300] = v; return v * 3; }\n"
    "int fold(int v) { return huge_row[0] * 3 + huge_row[300] * 5 + v; }\n"
)
_SMALL = (
    *CUT, ("static int huge_row[1200];", "static int huge_row[8];\nstatic int huge_row_z[1192];"),
    ("huge_row[300] = v", "huge_row_z[292] = v"), ("+ huge_row[300]", "+ huge_row_z[292]"),
)  # fmt: skip


def _put(name: str, what: str, first: str, then: str, last: str, far: str = "huge_row[k]") -> dict[str, Case]:
    """Three writes into an index, each behind a function."""
    return _of(name, what, (
        f"int k = v; {first} int z = long_one(v); {then} int y = long_one(z); {last} return @ * 9 + y + w;"
    ), far)  # fmt: skip


_LOW, _FIRST, _SECOND = "((short*)&k)[0] = (short)(%s);", "((unsigned char*)&k)[0] = %s;", "((unsigned char*)&k)[1] = %s;"
_HIGH, _NO_HIGH = "((short*)&k)[1] = (short)w;", "((short*)&k)[1] = 0;"
_LEFT = {
    **_put("gap_second", "the second byte of one of two numbers, the first of which is written over",
           _LOW % "((v & 1) + 1) << 8", _FIRST % 1, _HIGH),
    **_put("gap_first", "the first byte of one of two numbers ahead of the second one",
           _LOW % "(v & 1) + 9", _SECOND % 0, _HIGH, "big_row[k]"),
    **_put("gap_second_few", "the second byte of more numbers", _LOW % "((v & 3) + 1) << 8", _FIRST % 0, _HIGH),
}  # fmt: skip
_RIGHT_LEFT = {
    **_of("right_gap_users", "", "return @ + w;", "fill(v) * 3 + fold(w)"),  # the linker only keeps what is called
    **_put("right_gap_second", "", _LOW % "(v & 1) << 8", _FIRST % 3, _NO_HIGH),
    **_put("right_gap_first", "", _LOW % "(v & 1) + 2", _SECOND % 0, _NO_HIGH, "a_row[k]"),
    **_of("right_gap_loop", "", (
        "int s = 0; for (int c = 0; c < 4; ++c) { int k = (v & 1) ? 0x10009 : 2; int z = long_one(c + v); "
        f"{_NO_HIGH} if (k == 9) continue; s += @ * 3 + z; }} return s;"
    ), "a_row[k]"),
    **_of("right_gap_loop_more", "", (
        "int s = 0; for (int c = 0; c < w; ++c) { int k = (v & 1) ? 0x10009 : 3; int z = long_one(c + v); "
        f"{_NO_HIGH} if (k == 9) {{ s += z; continue; }} s += @ * 3 + z; }} return s;"
    ), "a_row[k]"),
}  # fmt: skip

# --- floats that a function may write --------------------------------------------------------------

_INTO, _FLOAT = "int wash_into(int* out, int* p)", "int wash_float(float* out, int* p)"
_WASH_BOX, _WASH_FAR = "int wash_box(FBox* out, int* p)", "int wash_far(float** out, int* p)"
_LATER = "int wash_later(float* out)"
_BOX = "struct FBox { int n; float* p; };\n"
_WASHERS = (
    f"{WASHERS}{_BOX}{_INTO} {{ *out = (int)(p - 10); return long_one(3); }}\n"
    f"{_FLOAT} {{ *(int*)out = (int)(p - 10); return long_one(3); }}\n"
    f"{_WASH_BOX} {{ *(int*)out->p = (int)(p - 10); return long_one(3); }}\n"
    f"{_WASH_FAR} {{ *(int*)*out = (int)(p - 10); return long_one(3); }}\n"
    f"{_LATER} {{ *(int**)out = g_slot; return long_one(3); }}\n"
    "float g_fslot = 1.5f;\nfloat g_fother = 2.5f;\nFBox g_fbox = {1, &g_fslot};\nfloat* g_fptr = &g_fslot;\n"
    "float* g_fptr2 = &g_fother;\nfloat* g_fptrs[2] = {&g_fslot, &g_fother};\nint* g_iptr = (int*)&g_fslot;\n"
    "void* g_vptr = &g_fslot;\n"
)
_WASHING = _BOX + WASHING + "".join(f"{one};\n" for one in (_INTO, _FLOAT, _WASH_BOX, _WASH_FAR, _LATER)) + (
    "extern float g_fslot;\nextern float g_fother;\nextern FBox g_fbox;\nextern float* g_fptr;\nextern float* g_fptr2;\n"
    "extern float* g_fptrs[2];\nextern int* g_iptr;\nextern void* g_vptr;\n"
)


def _float(name: str, what: str, body: str) -> dict[str, Case]:
    symbol, head = f"?{name}@@YIMHH@Z", f"float {name}(int v, int z)"
    whole = f"if (v >= 16 && v < 26) {{ {body} return g_fslot; }} return 0;"
    return {name: Case(what, symbol, head, f"({name}(16, 1) > 3)", whole, ON if what else MINE, MINE if what else "")}


_FLOATS = {
    **_float("gap_float_box", "a `float` that a function was given by a pointer in a class", "wash_float(g_fbox.p, &@);"),
    **_float("gap_float_row", "the same by one of a row of pointers", "wash_float(g_fptrs[z & 1], &@);"),
    **_float("gap_float_either", "the same by one of two pointers",
             "float* fp = (z & 1) ? g_fptr : g_fptr2; wash_float(fp, &@);"),
    **_float("gap_float_int", "the same by a pointer to whole numbers", "wash_into(g_iptr, &@);"),
    **_float("gap_float_void", "the same by a pointer to anything", "wash_float((float*)g_vptr, &@);"),
    **_float("gap_float_whole", "the same by a class that holds a pointer", "wash_box(&g_fbox, &@);"),
    **_float("gap_float_local", "the same by a class on the stack", "FBox b = g_fbox; b.n = z; wash_box(&b, &@);"),
    **_float("gap_float_far", "the same by a pointer's address", "wash_far(&g_fptr, &@);"),
    **_float("gap_float_later", "the same by a function that comes later", "stash(&@); wash_later(g_fbox.p);"),
}  # fmt: skip
_RIGHT_FLOATS = {
    **_float("right_gap_float", "", "stash(&@);"),
    **_float("right_gap_float_number", "", "stash(&@); long_one(3);"),
    **_float("right_gap_float_ahead", "", "wash_later(g_fbox.p); stash(&@);"),
    **_float("right_gap_float_other", "", "wash_into((int*)&g_fother, &@);"),
}

# --- what sums tell of the rounds of a loop ------------------------------------------------------------

_LONG = LONGER.replace("bytes_tab[400]", "bytes_tab[512]")
_SHORT = (
    *CUT, ("static char bytes_tab[512];", "static char bytes_tab[128];\nstatic char z_bytes[384];"),
    ("bytes_tab[200] * 17", "z_bytes[72] * 17"),
)  # fmt: skip


def _loop(name: str, what: str, body: str, rounds: int = 100) -> dict[str, Case]:
    """A pointer that goes up by 128 bytes at least if it is wrong."""
    return _of(name, what, (
        f"char* p = bytes_tab; int s = 0; for (int c = 0; c < {rounds}; ++c) {{ int t = long_one(c + v); "
        f"int u = long_one(c + w); {body} }} return s + w;"
    ))  # fmt: skip


_STEP = "s += *p; ++p; "
_MOVED = "int q = %s; if (q < %d || q > %d) return s; s += *p; p += %s;"
_THREE = "int r = long_one(c + 77); int a = t & %d, b = u & %d, d = r & %d; "


def _never(name: str, what: str, most: int, asked: str, rounds: int = 100) -> dict[str, Case]:
    """The first of two steps is left out only if what is asked is wrong."""
    return _loop(name, what, f"{_THREE % (most, most, most)}if (!({asked})) {{ {_STEP}}} {_STEP}", rounds)


_ROUNDS = {
    **_loop("gap_scaled_mask", "a pointer moved by what a multiple beside some bits tells the least of",
            _MOVED % ("t * 3 + (u & 3)", 6, 30, "t + 1")),
    **_loop("gap_scaled_pair", "a pointer moved by a sum that its multiple tells the least of",
            _MOVED % ("t * 2 + u * 2", 4, 20, "t + u")),
    **_loop("gap_scaled_less", "the same of a difference", _MOVED % ("t * 3 - u * 3", 6, 30, "t - u")),
    **_never("gap_three", "a step that only three sums which can't all be odd leave out", 7,
             "a + b == 1 && b + d == 1 && a + d == 1"),
    **_never("gap_three_bits", "the same of more bits", 63, "a + b == 5 && b + d == 5 && a + d == 7"),
    **_never("gap_two", "the same of a sum and a difference", 7, "a + b == 4 && a - b == 1"),
}  # fmt: skip
_RIGHT_ROUNDS = {
    **_loop("right_gap_scaled_mask", "", _MOVED % ("t * 3 + (u & 3)", 0, 30, "t + 1")),
    **_loop("right_gap_scaled_pair", "", _MOVED % ("t * 2 + u * 2", 2, 20, "t + u")),
    **_never("right_gap_three", "", 7, "a + b == 1 && b + d == 1 && a + d == 2"),
    **_never("right_gap_three_even", "", 7, "a + b == 2 && b + d == 2 && a + d == 2"),
    **_never("right_gap_three_few", "", 7, "a + b == 1 && b + d == 1 && a + d == 1", 60),
    **_never("right_gap_two", "", 7, "a + b == 4 && a - b == 2"),
}


def gap_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    return joined([
        cases_beside(root / "left", HELPERS, DECLARED + _HUGE, _LEFT, _RIGHT_LEFT, cut=_SMALL),
        cases_beside(root / "floats", _WASHERS, _WASHING, _FLOATS, _RIGHT_FLOATS),
        cases_beside(root / "rounds", MORE, _LONG, _ROUNDS, _RIGHT_ROUNDS, cut=_SHORT),
    ])  # fmt: skip
