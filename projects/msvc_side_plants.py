"""Wrong functions that look right as long as only one side of what is known is asked for: a sum of which the least is
told but not the most, a load of which the low bytes seem to be used alone, a place on the stack that a function wrote
to which was not given it, and a mask of which nobody asked how far it gets. Beside them right functions that come as
close as they may.

The programs are linked as those of `msvc_alias_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import LONG, Cases, cases_of, changed, joined, started, verifies
from projects.msvc_compile import MsvcUnitCompiler
from projects.msvc_fixture import build_project
from projects.msvc_layout import read_layout
from projects.msvc_wash_plants import cases_in

# --- an array that is said to end sooner, with another variable behind it --------------------------

_LOADED = "int x = *(int*)(bytes_tab + 3); "
_SPLIT = {
    "side_index": ("four bytes across the end as an index, of which the result is masked",
                   f"{_LOADED}return (lut[x] & 255) + long_one(v);"),
    "side_base": ("the same as an address", f"{_LOADED}return (((int*)x)[1] & 255) + v;"),
    "side_scaled": ("the same with something added", f"{_LOADED}return (lut + x)[v & 1] & 255;"),
    "side_private": (
        "an index that only a variable without an address holds, beside a walk",
        "if (v >= 2 && v < 3) { int dummy = v; int s = 0; for (int* q = row; q < row + 4; ++q) s += *q; "
        "int a = leaf(v), b = leaf(a), c = leaf(b), d = leaf(c), e = leaf(d); a += seen(&dummy); "
        "return table[v] * 9 + s + a + b + c + d + e; } return v;",
    ),
    "mask_and": ("a masked index with a number added", "return table[(v & 1) + 1] * 3 + long_one(v);"),
    "mask_rest": ("the rest of a division by two", "return table[((unsigned)v % 2u) + 1] * 3 + long_one(v);"),
    "mask_shift": ("the highest bit", "return table[((unsigned)v >> 31) + 1] * 3 + long_one(v);"),
    "mask_answer": ("the answer of a comparison", "return table[(v > 3) + 1] * 3 + long_one(v);"),
    "mask_byte": ("a byte with a number added", "return lut[g_bytes[v] + 1] * 3 + long_one(v);"),
    "mask_scaled": ("a mask that is multiplied", "int k = (v & 1) * 2; return table[k] * 3 + long_one(v);"),
    "mask_of_two": ("two masks together",
                    "int k = v & 1; int j = (v >> 1) & 1; return table[k + j] * 3 + long_one(v);"),
    "mask_met": ("a mask on one of two ways",
                 "int k = v & 1; if (long_one(v) & 4) { k = 0; v += long_one(v); } "
                 "return table[k + 1] * 3 + long_one(v);"),
    "mask_handed": ("a masked index that is handed on", "return read_ptr(&table[(v & 1) + 1]) + long_one(v);"),
    "mask_written": ("a masked index that is written by", "table[(v & 1) + 1] = v; return long_one(v);"),
}  # fmt: skip
_RIGHT_SPLIT = {
    "right_and": "return table[v & 1] * 3 + long_one(v);",
    "right_rest": "return table[(unsigned)v % 2u] * 3 + long_one(v);",
    "right_shift": "return table[(unsigned)v >> 31] * 3 + long_one(v);",
    "right_answer": "return table[v > 3] * 3 + long_one(v);",
    "right_unsigned": "return lut[g_bytes[v]] * 3 + long_one(v);",
    "right_byte": "return (*(int*)bytes_tab & 255) + long_one(v);",
}
_WHOLE = (
    f"int long_one(int v) {LONG % (3, 5)}int leaf(int v) {LONG % (4, 9)}"
    "int seen(int* one) { return long_one((int)one); }\nint read_ptr(int* one) { return *one; }\n"
    "unsigned char g_bytes[64];\nstatic int lut[257];\n"
    "static int row[4];\nstatic int table[3];\nstatic char bytes_tab[8];\n"
    "int put(int v) { lut[v & 255] = v; g_bytes[v & 63] = (unsigned char)v; "
    "row[0] = v; table[0] = v; bytes_tab[0] = (char)v; return v * 5; }\n"
    "int get(int v) { return lut[0] + row[0] + table[0] * 7 + bytes_tab[0] + v; }\n"
    + "".join(f"int {name}(int v) {{ {body} }}\n" for name, (_, body) in _SPLIT.items())
    + "".join(f"int {name}(int v) {{ {body} }}\n" for name, body in _RIGHT_SPLIT.items())
    + "int third(int v) { return lut[256] * 17 + table[2] * 11 + bytes_tab[5] * 13 + v; }\n"
)
_CUT = changed(
    _WHOLE,
    ("static int lut[257];", "static int lut[256];\nstatic int z_lut;"),
    ("lut[256] * 17", "z_lut * 17"),
    ("static int table[3];", "static int table[2];\nstatic int z_fake;"),
    ("table[2] * 11", "z_fake * 11"),
    ("static char bytes_tab[8];", "static char bytes_tab[4];\nstatic char z_bytes[4];"),
    ("bytes_tab[5] * 13", "z_bytes[1] * 13"),
)

# --- a variable that is said to be behind another one ----------------------------------------------

_HELPERS = (
    f"int long_one(int v) {LONG % (3, 5)}int g_dummy = 3;\nint* g_slot = &g_dummy;\n"
    "int take_slot(int* s) { g_slot = s; return long_one((int)s); }\n"
    "int stash_slot(int* p) { *g_slot = (int)p - 40; return long_one(3); }\n"
    "int read_ptr(int* one) { return *one; }\n"
    "int g_ahead[16];\nint of_ahead(int v) { g_ahead[v & 7] = v; return g_ahead[1]; }\n"
)
_DECLARED = (
    "int long_one(int v);\nint take_slot(int* s);\nint stash_slot(int* p);\nint read_ptr(int* one);\n"
    "extern int g_ahead[16];\nint g_my_pub[16];\n"
    "int put(int v) { g_my_pub[0] = v; return v * 5; }\nint get(int v) { return g_my_pub[0] * 7 + v; }\n"
)
_TAKEN = "int slot = 0; int b = take_slot(&slot); if (v >= 16 && v < 32) { int* p = &g_ahead[v]; "
_MADE = ("&g_ahead[v]", "&g_my_pub[v - 16]")
_BY_S, _BY_M = ("(char*)g_ahead + s", "(char*)g_my_pub + s - 64"), ("g_ahead[m]", "g_my_pub[m - 16]")
_USE_S = "if (s < 124) return *(int*)((char*)g_ahead + s) * 9 + a; } return v;"
_OVER = (
    "int a = long_one(v); int m = 20; if (a & 1) { m = 21; a += long_one(a); } int d = g_my_pub[2]; "
    "if (d >= 0 && d < 4) { char* q = (char*)g_my_pub + d; if ((unsigned)q < (unsigned)((char*)g_my_pub - 0x%x)) "
    "{ a += long_one(a); m = v; } } return g_ahead[m] * 9 + a;"
)
_BACK = {
    "slot_later": ("an address that a function puts where another one was told to",
                   f"{_TAKEN}int a = b + stash_slot(p); int u = slot; return a + *(int*)u * 9; }} return v + b;",
                   _MADE),
    "slot_handed": ("the same that is only handed on",
                    f"{_TAKEN}int a = b + stash_slot(p); return a + read_ptr((int*)slot) * 9; }} return v + b;",
                    _MADE),
    "slot_number": ("a multiple of that beside what the function was given back",
                    f"{_TAKEN}int a = b + stash_slot(p); return a + slot * 3; }} return v + b;", _MADE),
    "meet_product": ("a product that wraps on one of two ways",
                     "int a = long_one(v); if (v >= 16) { int m = v; if (a & 1) { m = 20; a += long_one(a); } "
                     f"int s = (int)((unsigned)m * 4u); {_USE_S}", _BY_S),
    "meet_product_twice": ("the same where ways met twice",
                           "int a = long_one(v); if (v >= 16) { int m = v; if (a & 1) { m = 20; a += long_one(a); } "
                           "int n = m; if (a & 2) { n = 21; a += long_one(a); } "
                           f"int s = (int)((unsigned)n * 4u); {_USE_S}", _BY_S),
    "meet_sum": ("a sum that wraps on one of two ways",
                 "int a = long_one(v); int y = g_my_pub[1]; if (v >= 40 && y >= 24) { int m = y; "
                 "if (a & 1) { m = 24; a += long_one(a); } "
                 f"int s = (int)((unsigned)v + (unsigned)m); {_USE_S}", _BY_S),
    "meet_sum_of_two": ("a sum of two that ways set, each of which wraps on one",
                        "int a = long_one(v); int y = g_my_pub[1]; if (v >= 40 && y >= 24) { int m = y, n = v; "
                        "if (a & 1) { m = 24; a += long_one(a); } if (a & 2) { n = 40; a += long_one(a); } "
                        f"int s = (int)((unsigned)n + (unsigned)m); {_USE_S}", _BY_S),
    "place_ahead": ("a place that is so far ahead of its variable that it wraps", _OVER % 0x08000000, _BY_M),
    "place_before_all": ("the same from the first 5 MB of a program", _OVER % 0x00500000, _BY_M),
}  # fmt: skip
_BROUGHT = _TAKEN.replace(*_MADE)
_RIGHT_BACK = {
    "right_slot": f"{_BROUGHT}slot = v - 16; int a = g_my_pub[slot] * 9; return a + b + stash_slot(p); }} return b;",
    "right_number": f"{_BROUGHT}int k = slot; int a = b + stash_slot(p); return a + k * 3 + *p; }} return v + b;",
    "right_beside": f"{_BROUGHT}int a = b + stash_slot(p); return a + *p * 9; }} return v + b;",
    "right_product": "int a = long_one(v); if (v >= 16 && v < 32) { int m = v; "
                     "if (a & 1) { m = 20; a += long_one(a); } "
                     "return *(int*)((char*)g_my_pub + m * 4 - 64) * 9 + a; } return v;",
    "right_sum": "int a = long_one(v); int y = g_my_pub[1]; if (v >= 10 && v < 20 && y >= 6 && y < 12) { int m = y; "
                 "if (a & 1) { m = 7; a += long_one(a); } return g_my_pub[v + m - 16] * 9 + a; } return v;",
    "right_place": (_OVER % 0).replace(*_BY_M),
    "right_place_near": (_OVER % 0x10000).replace(*_BY_M),
}  # fmt: skip

# --- a column or an index of which only the least is told --------------------------------------------

_GRID = {
    "column_chars": ("a column of which nothing tells the most",
                     "int y = g_tab[2]; if (v >= 7) return g_cgrid[y][v - 7] * 3; return v;"),
    "index_chars": ("an index of which nothing tells the most", "if (v >= 7) return g_chars[v - 7] * 3; return v;"),
}  # fmt: skip
_RIGHT_GRID = {
    "right_column": "int y = g_tab[2]; if (v >= 7 && v < 100) return g_cgrid[y][v - 7] * 3; return v;",
    "right_index": "if (v >= 7 && v < 100) return g_chars[v - 7] * 3; return v;",
    "right_from_one": "int y = g_tab[2]; return g_cgrid[y][v - 1] * 3;",
}
_TABLES = (
    "int g_tab[16];\nchar g_cgrid[8][128];\nchar g_chars[128];\n"
    "int put(int v) { g_tab[v & 15] = v; g_cgrid[v & 7][1] = (char)v; g_chars[v & 7] = (char)v; return v * 5; }\n"
    "int get(int v) { return g_tab[v & 1] + g_cgrid[v & 1][2] + g_chars[2]; }\n"
)


def _functions(bodies: dict[str, str]) -> str:
    return "".join(f"int {name}(int v) {{ {body} }}\n" for name, body in bodies.items())


def _split_cases(root: Path) -> tuple[Cases, Cases]:
    names = f"put get long_one leaf third {' '.join([*_SPLIT, *_RIGHT_SPLIT])}"
    sources = started({"unit": _WHOLE}, names)
    build_project(root, sources)
    faults = {f"{what}, `{name}`": ("unit", name, _CUT) for name, (what, _) in _SPLIT.items()}
    units = MsvcUnitCompiler(read_layout(root))
    kept = {f"`{name}` of the split unit.cpp, a side": verifies(units, "unit", name, _CUT) for name in _RIGHT_SPLIT}
    return joined([cases_of(root, sources, faults, ", a side"), ({}, kept)])


def _grid_cases(root: Path) -> tuple[Cases, Cases]:
    text = _TABLES + _functions({name: body for name, (_, body) in _GRID.items()} | _RIGHT_GRID)
    build_project(root, started({"near": text}, f"put get {' '.join([*_GRID, *_RIGHT_GRID])}"))
    units = MsvcUnitCompiler(read_layout(root))
    faults = {f"{what}, `{name}`": verifies(units, "near", name, text) for name, (what, _) in _GRID.items()}
    return faults, {f"`{name}` of near.cpp": verifies(units, "near", name, text) for name in _RIGHT_GRID}


def side_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    text = _DECLARED + _functions({name: one[1] for name, one in _BACK.items()} | _RIGHT_BACK)
    return joined([
        _split_cases(root / "split"),
        cases_in(root / "back", {"ahead": _HELPERS, "unit": text}, "of_ahead", _BACK, _RIGHT_BACK, ", a side"),
        _grid_cases(root / "grid"),
    ])  # fmt: skip
