"""Wrong functions that read behind a variable, or between two, where no field alone says so: an address that was
chosen by another field or handed on, a wide read across the end, a pointer that a function put away, a search that
found nothing, a sum that wraps, and a number that is no pointer but compared with one. Beside them right functions
that come as close as they may.

The programs are linked as those of `msvc_alias_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import LONG, PUBLIC_BEHIND, Cases, cases_of, changed, joined, started, verifies
from projects.msvc_compile import MsvcUnitCompiler
from projects.msvc_fixture import build_project
from projects.msvc_layout import read_layout
from projects.msvc_wash_plants import cases_in

# --- an array that is said to end sooner, with another variable behind it --------------------------

_CHOSEN = "int k = 1; if (long_one(v) & 1) { v += long_one(v); k = 2; } "
_SPLIT = {
    "split_lea": ("an address with an index that two ways set",
                  f"{_CHOSEN}int* p = &table[k]; int a = seen(p); return *p * 3 + a;"),
    "split_handed": ("the same that is only handed on", f"{_CHOSEN}return read_ptr(&table[k]) * 3 + v;"),
    "split_walk": ("a pointer that a loop leaves at the end",
                   "int* p = table; for (int i = 0; i < 2; ++i, ++p) { v += *p + long_one(i); } return v + *p * 3;"),
    "split_straddle": ("a read of four bytes across the end",
                       "return *(int*)(bytes_tab + 2) * 3 + long_one(v);"),
    "split_short": ("a read of two bytes across the end",
                    "return *(short*)(bytes_tab + 3) * 3 + long_one(v);"),
    "split_written": ("a write of four bytes across the end",
                      "*(int*)(bytes_tab + 1) = v; return long_one(v);"),
    "split_search": ("an index that a search leaves behind",
                     "int i; for (i = 0; i < 2; ++i) if (table[i] == v) break; int a = long_one(v); "
                     "return table[i] * 3 + a;"),
}  # fmt: skip
_WHOLE = (
    f"int long_one(int v) {LONG % (3, 5)}"
    "int seen(int* one) { return long_one((int)one); }\nint read_ptr(int* one) { return *one; }\n"
    "static int table[3];\nstatic char bytes_tab[8];\n"
    "int put(int v) { table[0] = v; bytes_tab[0] = (char)v; return v * 5; }\n"
    "int get(int v) { return table[0] * 7 + bytes_tab[0] + v; }\n"
    + "".join(f"int {name}(int v) {{ {body} }}\n" for name, (_, body) in _SPLIT.items())
    + "int third(int v) { return table[2] * 11 + bytes_tab[5] * 13 + v; }\n"
)
_CUT = changed(
    _WHOLE,
    ("static int table[3];", "static int table[2];\nstatic int z_fake;"),
    ("table[2] * 11", "z_fake * 11"),
    ("static char bytes_tab[8];", "static char bytes_tab[4];\nstatic char z_bytes[4];"),
    ("bytes_tab[5] * 13", "z_bytes[1] * 13"),
)

# --- a variable that is said to be behind another one ----------------------------------------------

_HELPERS = (
    f"int long_one(int v) {LONG % (3, 5)}int g_keep = 3;\nint g_other = 4;\n"
    "int back_keep(int v) { g_keep -= 40; return long_one(v); }\n"
    "int seen(int* one) { return long_one((int)one); }\nint read_ptr(int* one) { return *one; }\n"
    "int stash_back(int* one) { g_other = (int)one - 40; return long_one(3); }\n"
    "int g_ahead[16];\nint of_ahead(int v) { g_ahead[v & 7] = v; return g_ahead[1]; }\n"
)
_DECLARED = (
    "int long_one(int v);\nint back_keep(int v);\nextern int g_keep;\nextern int g_other;\nint seen(int* one);\n"
    "int read_ptr(int* one);\nint stash_back(int* one);\nextern int g_ahead[16];\n"
    "int g_my_pub[16];\nunsigned char g_flag = 1;\nunsigned short g_half = 1;\n"
    "int put(int v) { g_my_pub[0] = v; return v * 5; }\nint get(int v) { return g_my_pub[0] * 7 + v; }\n"
)
_NEAR = "if (v >= 16 && v < 32) { int* p = &g_ahead[v]; int a = long_one(v); "
_MADE = ("&g_ahead[v]", "&g_my_pub[v - 16]")
_BY_S, _BY_M = ("g_ahead[s]", "g_my_pub[s - 16]"), ("g_ahead[m]", "g_my_pub[m - 16]")
_OVER = "int a = long_one(v); int m = 20; if (a & 1) { m = 21; a += long_one(a); } "
_USE_M = "return g_ahead[m] * 9 + a;"
_BACK = {
    "kept_and_moved": (
        "an address in a variable that a function without it moves",
        f"{_NEAR}g_keep = (int)p; a += back_keep(a); int u = g_keep; return a + *(int*)u * 9; }} return v;", _MADE,
    ),
    "kept_and_handed": (
        "the same that is only handed on",
        f"{_NEAR}g_keep = (int)p; a += back_keep(a); return a + read_ptr((int*)g_keep) * 9; }} return v;", _MADE,
    ),
    "kept_by_other": (
        "an address that a function moves and puts in a variable",
        f"{_NEAR}a += stash_back(p); int u = g_other; return a + *(int*)u * 9; }} return v;", _MADE,
    ),
    "sum_of_three": (
        "a sum of three numbers that wraps",
        "int y = g_my_pub[1]; int z = g_my_pub[2]; if (v >= 10 && y >= 10 && z >= 10) { "
        "int s = (int)((unsigned)v + (unsigned)y + (unsigned)z); if (s < 32) return g_ahead[s] * 9; } return v;", _BY_S,
    ),
    "sum_of_two": (
        "a sum of two that wraps",
        "int y = g_my_pub[1]; if (v >= 10 && y >= 6) { int s = (int)((unsigned)v + (unsigned)y); "
        "if (s < 32) return g_ahead[s] * 9; } return v;", _BY_S,
    ),
    "product_wraps": (
        "a product that wraps",
        "if (v >= 16) { unsigned s = (unsigned)v * 4u; if (s < 124u) return *(int*)((char*)g_ahead + s) * 9; } "
        "return v;", ("(char*)g_ahead + s", "(char*)g_my_pub + s - 64"),
    ),
    "place_wraps": (
        "a pointer less a number, compared without a sign",
        f"{_OVER}char* p = (a & 2) ? (char*)&g_my_pub[0] : (char*)&g_my_pub[1]; "
        "unsigned s = (unsigned)p - 0x10000000u; if (s >= (unsigned)g_my_pub && p < (char*)&g_my_pub[2]) { "
        f"a += long_one((int)s); m = v; }} {_USE_M}", _BY_M,
    ),
    "no_place": (
        "a number that is no pointer, less with a sign and more without one",
        f"{_OVER}int x = g_my_pub[2]; if (x < (int)g_my_pub) {{ a += long_one(x); "
        f"if ((unsigned)x >= (unsigned)g_my_pub) {{ a += long_one(a); m = v; }} }} {_USE_M}", _BY_M,
    ),
}  # fmt: skip

# --- a walk that is said to end sooner ---------------------------------------------------------------

_END = ("&g_pub_target", "&z_local[2]")
_WALKS = {
    "walk_search_after": (
        "the index of a walk that stops early, behind it",
        "int i = 0; for (int* p = z_local; p < &g_pub_target; ++p, ++i) { if (*p == 999999) break; "
        "v += *p + long_one(i); } return v + z_local[i] * 3;", _END,
    ),
}

# --- right functions -------------------------------------------------------------------------------

_BROUGHT = "if (v >= 16 && v < 32) { int* p = &g_my_pub[v - 16]; int a = long_one(v); "
_SEARCH = "int i; for (i = 0; i < 16; ++i) if (g_my_pub[i] == v) break; int a = long_one(v); "
_RIGHT = {
    "right_kept": f"{_BROUGHT}g_keep = (int)p; int u = g_keep; a += *(int*)u * 9; return a + long_one(a); }} return v;",
    "right_kept_alone": f"{_BROUGHT}g_keep = (int)p; a += back_keep(a); return a + *p * 9; }} return v;",
    "right_chosen": "int k = 14; if (long_one(v) & 1) { v += long_one(v); k = 15; } return read_ptr(&g_my_pub[k]) + v;",
    "right_last": "return *(int*)((char*)g_my_pub + 60) * 3 + long_one(v);",
    "right_flag": "return (v & g_flag) * 3 + (g_half & 255) * 5;",
    "right_halves": "unsigned short a = (unsigned short)(v >> 1); a &= g_half; g_my_pub[1] = a; return a + v;",
    "right_search_left": f"{_SEARCH}if (i == 16) return a; return g_my_pub[i] * 3 + a;",
    "right_search_asked": f"{_SEARCH}if (i < 16) return g_my_pub[i] * 3 + a; return a;",
    "right_search_beside": f"{_SEARCH}return i * 3 + a;",
    "right_search_place": "int* p; for (p = g_my_pub; p < g_my_pub + 16; ++p) if (*p == v) break; int a = long_one(v); "
                          "if (p == g_my_pub + 16) return a; return *p * 3 + a;",
    "right_sum": "int y = g_my_pub[1]; if (v >= 10 && v < 20 && y >= 6 && y < 12) return g_my_pub[v + y - 16] * 9; "
                 "return v;",
    "right_sum_of_three": "int y = g_my_pub[1]; int z = g_my_pub[2]; "
                          "if (v >= 6 && v < 10 && y >= 5 && y < 10 && z >= 5 && z < 10) "
                          "return g_my_pub[v + y + z - 16] * 9; return v;",
    "right_place": "int* p = (long_one(v) & 1) ? &g_my_pub[0] : &g_my_pub[1]; if (p < &g_my_pub[1]) return p[15] * 3; "
                   "return v;",
}  # fmt: skip
_RIGHT_WALKS = {
    "right_walk_after": "int i = 0; for (int* p = z_local; p < &z_local[2]; ++p, ++i) { if (*p == 999999) break; "
                        "v += *p + long_one(i); } if (i < 2) return v + z_local[i] * 3; return v;",
}  # fmt: skip
_WALKER = (
    "int long_one(int v);\nextern int g_pub_target;\nstatic int z_local[2];\n"
    "int put(int v) { z_local[0] = v; return v * 5; }\nint get(int v) { return z_local[0] * 7 + v; }\n"
)


def _functions(wrong: dict[str, tuple], right: dict[str, str]) -> str:
    bodies = {name: one[1] for name, one in wrong.items()} | right
    return "".join(f"int {name}(int v) {{ {body} }}\n" for name, body in bodies.items())


def _split_cases(root: Path) -> tuple[Cases, Cases]:
    sources = started({"unit": _WHOLE}, f"put get long_one third {' '.join(_SPLIT)}")
    build_project(root, sources)
    faults = {f"{what}, `{name}`": ("unit", name, _CUT) for name, (what, _) in _SPLIT.items()}
    # What does not name the arrays is as right in the unit that says where they end.
    units = MsvcUnitCompiler(read_layout(root))
    kept = {f"`{name}` of the split unit.cpp": verifies(units, "unit", name, _CUT) for name in ("put", "get")}
    return joined([cases_of(root, sources, faults, ", split"), ({}, kept)])


def split_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    back = {"ahead": _HELPERS, "unit": _DECLARED + _functions(_BACK, _RIGHT)}
    walks = {"unit": _WALKER + _functions(_WALKS, _RIGHT_WALKS), "back": PUBLIC_BEHIND, "long": _HELPERS}
    return joined([
        _split_cases(root / "split"),
        cases_in(root / "back", back, "of_ahead", _BACK, _RIGHT, ", put away"),
        cases_in(root / "walks", walks, "of_back", _WALKS, _RIGHT_WALKS, ", searched"),
    ])  # fmt: skip
