"""Wrong functions of which a proof lost what it had been told: the most of an index that is the same as some low bits,
once a number is taken off it or it is multiplied, a lower half that was written ahead of the upper one, zeros that a
shift leaves, how a sum of even numbers can never be odd, and a float that others were given the address of. Beside
them right functions that come as close as they may.

The programs are linked as those of `msvc_row_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import Cases, joined
from projects.msvc_carry_plants import LONGER, MORE, SHORTER
from projects.msvc_lost_plants import CUT, DECLARED, HELPERS, MINE, ON, WASHERS, WASHING, Case, cases_beside


def _of(name: str, what: str, body: str, far: str = "", near: str = "") -> dict[str, Case]:
    return {name: Case(what, f"?{name}@@YIHHH@Z", f"int {name}(int v, int w)", f"{name}(1, 2)", body, far, near)}


# --- an index that is the same as some low bits ----------------------------------------------------


def _same(name: str, what: str, index: str, most: int = 15, least: int = 0, near: str = "",
          row: str = "big_row", more: str = "") -> dict[str, Case]:  # fmt: skip
    asked = f"if (v < {least}) return w; " if least else ""
    body = f"if (v != (w & {most})) return w; {asked}w += long_one(w); return @ * 3 + w;"
    return _of(name, what, body, index if near else f"{row}[{index}]{more}", near)


_TWO = "int u = long_one(w); if (v != (w & 15)) return 0; if (u != ((w >> 4) & 15)) return 0; "
_LOCAL = "if (v != (w & %d)) return w; static int %s; local_row[w & 7] = v; w += long_one(w); return @ * 3 + w;"
# The records of `Op::kind_of` spell the path of the unit, which `projects/msvc_target.py` leaves out of names.
_SHAPES = (
    "namespace { enum Kind { ONE, TWO }; }\nclass Op { public: static int kind_of(Kind one) { static const int kept[2][2] = "
    "{{5, 6}, {7, 8}}; return kept[one][1]; } };\n"
    "struct Spot { int x, y; };\nstatic short short_row[16];\nstatic int grid[8][2];\nstatic Spot spots[16];\n"
    "int fill(int v) { short_row[0] = (short)v; grid[0][0] = v; spots[0].x = v; short_row[12] = 3; grid[6][1] = v; "
    "spots[12].y = v; return Op::kind_of((Kind)(v & 1)) * 3; }\n"
    "int fold(int v) { return short_row[0] * 3 + grid[0][0] + spots[0].x + short_row[12] + grid[6][1] + spots[12].y; }\n"
)
_HALVES = (
    *CUT, ("static short short_row[16];", "static short short_row[8];\nstatic short z_shorts[8];"),
    ("short_row[12] = 3", "z_shorts[4] = 3"), ("+ short_row[12]", "+ z_shorts[4]"),
    ("static Spot spots[16];", "static Spot spots[8];\nstatic Spot z_spots[8];"),
    ("spots[12].y = v", "z_spots[4].y = v"), ("+ spots[12].y", "+ z_spots[4].y"),
    ("static int local_row[16];", "static int local_row[8];"),
)  # fmt: skip
_SAME = {
    **_same("loose_less_over", "an index from 1 to 15, less 1", "g_ahead[v + 15]", 15, 1, "a_row[v - 1]"),
    **_same("loose_less_two_over", "the same from 2 on, less 2", "g_ahead[v + 14]", 15, 2, "a_row[v - 2]"),
    **_same("loose_less_ahead", "the same less 2 from 1 on", "g_ahead[v + 14]", 3, 1, "a_row[v - 2]"),
    **_same("loose_twice", "twice what is the same as three bits", "v * 2", 7),
    **_same("loose_twice_more", "the same and 1", "v * 2 + 1", 7),
    **_same("loose_fourth_more", "four times what is the same as two bits, and 3", "v * 4 + 3", 3),
    **_same("loose_third", "three times the same", "v * 3", 3),
    **_of("loose_two_twice", "twice the second one of two that are the same as few bits",
          _TWO.replace("4) & 15", "4) & 7") + "return a_row[v] + @;", "big_row[u * 2]"),
}  # fmt: skip
_RIGHT_SAME = {
    **_same("right_loose_less", "", "v - 2", 15, 2),
    **_same("right_loose_less_one", "", "v - 1", 15, 1),
    **_same("right_loose_as_is", "", "v", 15, row="a_row"),
    **_same("right_loose_from_one", "", "v", 15, 1, row="a_row"),
    **_same("right_loose_twice", "", "v * 2 + 1", 3),
    **_of("right_loose_two", "", f"{_TWO}return a_row[v] + @;", "a_row[u]"),
    **_of("right_loose_three", "", _TWO + "int t = long_one(u); if (t != (v & 7)) return 0; return a_row[v] + a_row[u] "
          "+ @;", "a_row[t]"),
}  # fmt: skip

_SHAPED = {
    **_same("loose_short_twice", "twice the same in a row of `short`", "v * 2", 7, row="short_row"),
    **_same("loose_field_twice", "twice the same in an array of a class", "v * 2].y * spots[v", 7,
            row="spots", more=".x"),
    **_of("loose_local_twice", "twice the same in a `static` array of a function",
          _LOCAL % (7, "local_row[16]"), "local_row[v * 2]"),
}  # fmt: skip
_RIGHT_SHAPED = {
    **_same("right_loose_short", "", "v", 31, row="short_row"),
    **_same("right_loose_row", "", "v][1", 15, row="grid"),
    **_same("right_loose_field", "", "v].y * spots[v", 31, row="spots", more=".x"),
    **_of("right_loose_local", "", _LOCAL % (15, "local_row[8]"), "local_row[v]"),
    **_of("right_loose_local_row", "", (_LOCAL % (15, "local_row[8][2]")).replace("] =", "][1] ="), "local_row[v][1]"),
}

# --- what writes leave of an index -----------------------------------------------------------------


def _put(name: str, what: str, index: str, first: str, then: str = "", far: str = "big_row[k]") -> dict[str, Case]:
    body = f"int k = {index}; {then and first} int z = long_one(v); {then or first} return @ * 9 + z + w;"
    return _of(name, what, body, far)


_LOW, _HIGH, _NO_HIGH = "((short*)&k)[0] = 9;", "((short*)&k)[1] = (short)w;", "((short*)&k)[1] = 0;"
_NO_SECOND = "((unsigned char*)&k)[1] = 0;"
_FIRST = "((unsigned char*)&k)[0] = %d;"
_LEFT = {
    **_put("write_low_high", "a lower half that is written ahead of the upper one", "v", _LOW, _HIGH),
    **_put("write_first_high", "the same of the first byte", "v", _FIRST % 9, _HIGH),
    **_put("write_first_second", "the same ahead of the second byte", "v", _FIRST % 9, _NO_SECOND),
    **_put("write_low_none", "the same where the upper half is 0", "v", _LOW, _NO_HIGH),
    **_put("write_three", "the first two bytes, each written, ahead of the others", "v", f"{_FIRST % 9} {_NO_SECOND}", _HIGH),
    **_put("write_shift_five", "five bits that are moved up beside a number", "((v & 31) << 16) | 9", _HIGH),
    **_put("write_shift_any", "any number that is moved up beside one", "(v << 16) | 9", _HIGH),
    **_put("write_shift_few", "a number moved up by less than a write leaves", "(v << 4) | 9", _HIGH),
    **_put("write_shift_byte", "the same of five bits a byte up", "((v & 31) << 8) | 9", _NO_SECOND),
}  # fmt: skip
_RIGHT_LEFT = {
    **_put("right_write_low_high", "", "v", _LOW, _NO_HIGH),
    **_put("right_write_bytes", "", "v", _FIRST % 3, "((unsigned char*)&k)[1] = 0; ((short*)&k)[1] = 0;", "a_row[k]"),
    **_put("right_write_shift", "", "((v & 31) << 8) | 3", _NO_SECOND, far="a_row[k]"),
    **_put("right_write_shift_any", "", "(v << 16) | 3", _NO_HIGH, far="a_row[k]"),
    **_put("right_write_less", "", "(v & 1) ? 0x10002 : 2", _NO_HIGH, far="a_row[k - 2]"),
    **_put("right_write_less_two", "", "(v & 1) ? 0x10003 : 2", _NO_HIGH, far="a_row[k - 2]"),
}

# --- the rounds of a loop --------------------------------------------------------------------------


def _loop(name: str, what: str, body: str, rounds: int = 100) -> dict[str, Case]:
    """A pointer that goes up by 128 bytes at least if it is wrong."""
    return _of(name, what, (
        f"char* p = bytes_tab; int s = 0; for (int c = 0; c < {rounds}; ++c) {{ int t = long_one(c + v); {body} }} "
        "return s + w;"
    ))  # fmt: skip


_STEP, _U = "s += *p; ++p; ", "int u = long_one(c + w); "


def _never(name: str, what: str, asked: str, rounds: int = 100) -> dict[str, Case]:
    """The first of two steps is left out only if what is asked is wrong."""
    return _loop(name, what, f"{_U}if ({asked}) {{ {_STEP}}} {_STEP}", rounds)


_SCALED = "int q = t * %d; if (q < %d || q > %d) return s; s += *p; p += t + 1;"
_ROUNDS = {
    **_loop("move_scaled", "a pointer moved by what a multiple tells the least of", _SCALED % (3, 3, 30)),
    **_loop("move_scaled_five", "the same of another one", _SCALED % (5, 10, 15)),
    **_never("skip_even", "a step that only an odd sum of even numbers leaves out", "(t & 1) * 2 + (u & 1) * 2 != 1"),
    **_never("skip_even_more", "the same of more bits", "(t & 63) * 2 + (u & 63) * 2 != 5"),
    **_never("skip_even_less", "the same of a difference", "(t & 63) * 2 - (u & 63) * 2 != 3"),
    **_never("skip_third", "the same of what three divides", "(t & 7) * 3 + (u & 7) * 6 != 4"),
}
_RIGHT_ROUNDS = {
    **_loop("right_move_scaled", "", _SCALED % (3, 0, 30)),
    **_never("right_skip_even", "", "(t & 1) * 2 + (u & 1) * 2 != 2"),
    **_never("right_skip_even_few", "", "(t & 1) * 2 + (u & 1) * 2 != 1", 60),
    **_never("right_skip_odd", "", "(t & 1) * 2 + (u & 1) != 1"),
    **_never("right_skip_third", "", "(t & 7) * 3 + (u & 7) * 6 != 9"),
}

# --- floats whose address others have --------------------------------------------------------------

_INTO = "int wash_into(int* out, int* p)"
_WASHERS = (
    f"{WASHERS}{_INTO} {{ *out = (int)(p - 10); return long_one(3); }}\nfloat g_fslot = 1.5f;\nfloat g_fother = 2.5f;\n"
    "float g_parts[4] = {1.5f, 2.5f, 3.5f, 4.5f};\nfloat* g_fptr = &g_fslot;\n"
)
_WASHING = (
    f"{WASHING}{_INTO};\nextern float g_fslot;\nextern float g_fother;\nextern float g_parts[4];\nextern float* g_fptr;\n"
)


def _float(name: str, what: str, body: str) -> dict[str, Case]:
    symbol, head = f"?{name}@@YIMHH@Z", f"float {name}(int v, int z)"
    whole = f"if (v >= 16 && v < 26) {{ {body} }} return 0;"
    return {name: Case(what, symbol, head, f"({name}(16, 1) > 3)", whole, ON if what else MINE, MINE if what else "")}


_FLOATS = {
    **_float("float_given", "a `float` that a function was given the address of",
             "wash_into((int*)&g_fslot, &@); return g_fslot;"),
    **_float("float_row_given", "the same of one in a row", "wash_into((int*)&g_parts[1], &@); return g_parts[z & 3];"),
    **_float("float_given_sum", "a multiple of one", "wash_into((int*)&g_fslot, &@); return g_fslot * 2.0f;"),
    **_float("float_stored", "a `float` that what a function gave back is written over",
             "*(int*)&g_fslot = (int)wash(&@); return g_fslot;"),
    **_float("float_row_stored", "the same of one in a row",
             "((int*)g_parts)[z & 3] = (int)wash(&@); return g_parts[z & 1];"),
    **_float("float_pointed", "the same by a pointer", "*(int*)g_fptr = (int)wash(&@); return g_fslot;"),
    **_float("float_pointer_given", "a `float` that a function was given by a pointer",
             "wash_into((int*)g_fptr, &@); return g_fslot;"),
}  # fmt: skip
_RIGHT_FLOATS = {
    **_float("right_float_named", "", "stash(&@); return g_fslot;"),
    **_float("right_float_other", "", "wash_into((int*)&g_fslot, &@); return g_fother;"),
    **_float("right_float_set", "", "stash(&@); g_fslot = g_fother * 2.0f; return g_fslot + g_fother;"),
    **_float("right_float_number", "", "stash(&@); *(int*)&g_fslot = z; return g_fslot;"),
}


def loose_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    return joined([
        cases_beside(root / "same", HELPERS, DECLARED, _SAME, _RIGHT_SAME),
        cases_beside(root / "shaped", HELPERS, DECLARED + _SHAPES, _SHAPED, _RIGHT_SHAPED, cut=_HALVES),
        cases_beside(root / "left", HELPERS, DECLARED, _LEFT, _RIGHT_LEFT),
        cases_beside(root / "rounds", MORE, LONGER, _ROUNDS, _RIGHT_ROUNDS, cut=SHORTER),
        cases_beside(root / "floats", _WASHERS, _WASHING, _FLOATS, _RIGHT_FLOATS),
    ])  # fmt: skip
