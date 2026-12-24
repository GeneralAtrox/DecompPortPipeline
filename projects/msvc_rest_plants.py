"""Wrong functions of which a proof forgets something that it knew: what a local holds, that one way into a meet leaves
the most of an index open, that only a column was told and not its row, how few bits an index has that is brought back,
or that an instruction was gone through with another value before. Beside them right functions that come as close as
they may.

The programs are linked as those of `msvc_alias_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from core.schema import RelocSite
from projects.msvc_alias_plants import LONG, Cases, cases_of, changed, joined, started, verifies
from projects.msvc_bounds import ADDRESS, VariableBounds
from projects.msvc_compile import MsvcUnitCompiler
from projects.msvc_fixture import build_project
from projects.msvc_layout import read_layout
from projects.msvc_wash_plants import cases_in

_LONG_ONE = f"int long_one(int v) {LONG % (3, 5)}"
_MET = "int a = long_one(v); if (%s) { int k = v; if (a & 1) { k = %d; a += long_one(a); } "


def _functions(bodies: dict[str, str]) -> str:
    return "".join(f"int {name}(int v) {{ {body} }}\n" for name, body in bodies.items())


# --- an index that only a variable without an address holds ----------------------------------------

_HELPERS = (
    f"{_LONG_ONE}int leaf(int v) {LONG % (4, 9)}int seen(int* one) {{ return long_one((int)one); }}\n"
    "int g_ahead[16];\nint of_ahead(int v) { g_ahead[v & 7] = v; return g_ahead[1]; }\n"
)
_KEPT = (
    "int dummy = v; int s = 0; for (int* q = z_walk; q < z_walk + 4; ++q) s += *q; "
    "int a = leaf(v), b = leaf(a), c = leaf(b), d = leaf(c), e = leaf(d); a += seen(&dummy); "
)
_SUM = "* 9 + s + a + b + c + d + e; } return v;"
_AHEAD = ("g_ahead[v + 15]", "a_row[v - 1]")
_LOCAL = {
    "local_exact": ("an index ahead of its array that a local holds",
                    f"if (v >= -5 && v <= 0) {{ {_KEPT}return g_ahead[v + 15] {_SUM}", _AHEAD),
    "local_least": ("the same of which only the least is told",
                    f"if (v >= -5) {{ {_KEPT}return g_ahead[v + 15] {_SUM}", _AHEAD),
}  # fmt: skip
_RIGHT_LOCAL = {
    "right_local": f"if (v >= 1 && v < 5) {{ {_KEPT}return a_row[v - 1] {_SUM}",
    "right_local_open": f"if (v != 77) {{ {_KEPT}return a_row[v - 1] {_SUM}",
}
_LOCALS = (
    "int long_one(int v);\nint leaf(int v);\nint seen(int* one);\nextern int g_ahead[16];\n"
    "static int a_row[4];\nstatic int z_walk[4];\n"
    "int put(int v) { a_row[0] = v; z_walk[0] = v; return v * 5; }\n"
    "int get(int v) { return a_row[0] * 5 + z_walk[0] * 3 + v; }\n"
)

# --- an array that is said to start later or to end sooner ------------------------------------------

# The `@` is where the shorter array needs one less.
_CHARS = {
    "chars_met": ("an index brought back of which one way leaves the most open",
                  _MET % ("v >= 7", 10) + "return bytes_tab[k - 7] * 3 + a; } return v;"),
    "chars_met_twice": ("the same where ways met twice",
                        _MET % ("v >= 7", 10) + "int n = k; if (a & 2) { n = 12; a += long_one(a); } "
                        "return bytes_tab[n - 7] * 3 + a; } return v;"),
    "chars_met_written": ("the same that is written by",
                          _MET % ("v >= 7", 10) + "bytes_tab[k - 7] = (char)a; return a; } return v;"),
    "chars_met_over": ("one that is told to leave its array on one way",
                       _MET % ("v >= 7 && v < 250", 10) + "return bytes_tab[k - 7] * 3 + a; } return v;"),
    "ahead_byte": ("a byte of which one is subtracted", "return whole8[g_bytes[v]@] * 3 + long_one(v);"),
}  # fmt: skip
_MASKED = {
    "ahead_mask": ("a mask of which one is subtracted", "return whole8[(v & 7)@] * 3 + long_one(v);"),
    "ahead_handed": ("the same that is handed on", "return read_ptr(&whole8[(v & 7)@]) + long_one(v);"),
    "ahead_written": ("the same that is written by", "whole8[(v & 7)@] = v; return long_one(v);"),
    "ahead_shift": ("a shift of which one is subtracted", "return whole8[((unsigned)v >> 29)@] * 3 + long_one(v);"),
    "ahead_met": ("a mask of which one is subtracted, on one of two ways",
                  "int k = v & 7; if (long_one(v) & 4) { k = 2; v += long_one(v); } "
                  "return whole8[k@] * 3 + long_one(v);"),
    "ahead_over": ("one that is only told to be no 0",
                   "int k = v & 7; if (k >= 1) return whole8[k@] * 3 + long_one(v); return v;"),
}  # fmt: skip
_RIGHT_SPLIT = {
    "right_told_mask": "int k = v & 3; if (k >= 1) return whole8[k@] * 3 + long_one(v); return v;",
    "right_far_mask": "int k = v & 15; if (k >= 8) return row[k - 8] * 3 + long_one(v); return v;",
    "right_met_mask": "int k = v & 3; if (k >= 1) { if (long_one(v) & 4) { k = 2; v += long_one(v); } "
                      "return row[k - 1] * 3 + long_one(v); } return v;",
    "right_from_one": "return row[v - 1] * 3 + long_one(v);",
    "right_from_one_met": "int k = v; if (long_one(v) & 4) { k = g_bytes[1] * v; v += long_one(v); } "
                          "return row[k - 1] * 3 + long_one(v);",
    "right_chars_met": _MET % ("v >= 7 && v < 100", 10) + "return bytes_tab[k - 7] * 3 + a; } return v;",
    "right_chars_twice": _MET % ("v >= 7 && v < 100", 10) + "int n = k; if (a & 2) { n = 12; a += long_one(a); } "
                         "return bytes_tab[n - 7] * 3 + a; } return v;",
}  # fmt: skip
_SPLIT = (
    f"{_LONG_ONE}int read_ptr(int* one) {{ return *one; }}\nunsigned char g_bytes[64];\nstatic int row[8];\n"
    "static char bytes_tab[256];\nstatic int whole8[8];\n"
    "int put(int v) { bytes_tab[0] = (char)v; g_bytes[v & 63] = (unsigned char)v; row[v & 7] = v; "
    "whole8[1] = v; whole8[7] = v * 3; return v * 5; }\n"
    "int get(int v) { return bytes_tab[0] + row[0] * 3 + whole8[1] * 7 + v; }\n"
    "int third(int v) { return bytes_tab[200] * 11 + v; }\n"
    + _functions({name: body for name, (_, body) in (_CHARS | _MASKED).items()} | _RIGHT_SPLIT)
)
_WHOLE = _SPLIT.replace("@", "")
_CUT = changed(
    _SPLIT.replace("@", " - 1"),
    ("static char bytes_tab[256];", "static char bytes_tab[128];\nstatic char z_bytes[128];"),
    ("bytes_tab[200] * 11", "z_bytes[72] * 11"),
    ("static int whole8[8];", "static int z_w0;\nstatic int whole8[4];\nstatic int z_w5[3];"),
    ("whole8[1] = v; whole8[7] = v * 3;", "whole8[0] = v; z_w5[2] = v * 3;"),
    ("whole8[1] * 7", "whole8[0] * 7"),
)

# --- a column that is told of a row that is not -----------------------------------------------------

_ROW = "int y = g_tab[2]; "
_LOOP = (
    "int a = v; for (int c = %d; c < %d; ++c) { a += g_%s[%s][c - %d] * long_one(c); if (a == 77) break; } return a;"
)
_COLUMNS = {
    "column_met": ("a column of which one way leaves the most open",
                   _ROW + _MET % ("v >= 7", 10) + "return g_cgrid[y][k - 7] * 3 + a; } return v;"),
    "column_met_over": ("a column that is past its row on one way",
                        _ROW + _MET % ("v >= 7 && v < 500", 10) + "return g_cgrid[y][k - 7] * 3 + a; } return v;"),
    "column_two": ("a column of two that ways set",
                   _ROW + _MET % ("v >= 7 && v < 300", 10) + "int n = v; if (a & 2) { n = 9; a += long_one(a); } "
                   "return g_cgrid[y][k + n - 14] * 3 + a; } return v;"),
    "column_mask": ("a masked column of which one is subtracted",
                    f"{_ROW}return g_cgrid[y][(v & 63) - 1] * 3 + long_one(v);"),
    "column_rounds": ("a column that a loop moves past its row", _ROW + _LOOP % (7, 500, "cgrid", "y", 7)),
}  # fmt: skip
_GRID = {
    "grid_met": ("a column of the next table, on two ways",
                 _ROW + _MET % ("v >= 903 && v < 1020", 910)
                 + "return g_behind_grid[y - 1][k - 903] * 3 + a; } return v;",
                 ("g_behind_grid[y - 1][k - 903]", "g_cgrid[y][k - 7]")),
    "grid_rounds": ("a column of the next table that a loop moves",
                    _ROW + _LOOP % (903, 1020, "behind_grid", "y - 1", 903),
                    ("g_behind_grid[y - 1][c - 903]", "g_cgrid[y][c - 7]")),
}  # fmt: skip
_RIGHT_GRID = {
    "right_column_met": _ROW + _MET % ("v >= 7 && v < 100", 10) + "return g_cgrid[y][k - 7] * 3 + a; } return v;",
    "right_column_mask": f"{_ROW}int k = v & 63; if (k >= 1) return g_cgrid[y][k - 1] * 3 + long_one(v); return v;",
    "right_column_rounds": _ROW + _LOOP % (7, 100, "cgrid", "y", 7),
    "right_column_open": f"{_ROW}return g_cgrid[y][v - 1] * 3 + long_one(v);",
}
_TABLES = (
    "int long_one(int v);\nextern int g_tab[16];\nextern char g_behind_grid[8][128];\nchar g_cgrid[8][128];\n"
    "int put(int v) { g_cgrid[v & 7][1] = (char)v; return v * 5; }\nint get(int v) { return g_cgrid[v & 1][2]; }\n"
)
_NEXT = (
    "char g_behind_grid[8][128];\n"
    "int of_grid(int v) { g_behind_grid[v & 7][0] = (char)v; return g_behind_grid[0][0]; }\n"
)
_TAB = f"{_LONG_ONE}int g_tab[16];\nint of_tab(int v) {{ g_tab[v & 15] = v; return g_tab[0]; }}\n"

# --- an instruction that is gone through twice -------------------------------------------------------

_LUT = (
    "static int lut[256];\nint g_my_pub[16];\n"
    "int f(int v) { lut[v & 255] = v; g_my_pub[v & 15] = v; return lut[0] + g_my_pub[0]; }\n"
)
_PUBLIC = "?g_my_pub@@3PAHA"
# if (ecx >= 16 && ecx < 32) { edi = g_my_pub + ecx - 16; eax = 0; if (esi) goto far; back: a load of the low part of
# eax; return lut[eax] + *edi; } and `far` gives eax what a function makes of edi, or 0, and goes back.
_TWICE = "83f9107c2283f9207d1d 8d3c8dc0ffffff 31c0 85f6 7511 {} 8b048500000000 0307 eb03 909090 c3 {} ebe6"
_WASHED, _EMPTY = "89f9 e800000000", "31c0 9090909090"


def _is_taken(bounds: VariableBounds, load: str, far: str) -> bool:
    sites = [RelocSite(0x0D, ADDRESS, "data", _PUBLIC, -64), RelocSite(0x1C, ADDRESS, "data", "_lut", 0)]
    if far == _WASHED:
        sites.append(RelocSite(0x2B, "IMAGE_REL_I386_REL32", "code", "?wash@@YIHPAH@Z", 0))
    return not bounds.outside(bytes.fromhex(_TWICE.format(load, far)), sites)


def _twice_cases(root: Path) -> tuple[Cases, Cases]:
    build_project(root, started({"unit": _LUT}, "f"))
    unit = MsvcUnitCompiler(read_layout(root)).compile("src/unit.cpp", _LUT.encode()).needed()
    bounds = VariableBounds(unit, lambda: {"_lut": 1024, _PUBLIC: 64})
    loads = {"mov al, al": "8ac0", "mov al, dl": "8ac2", "mov al, byte [esi]": "8a06"}
    faults = {f"`{name}` into a register that was empty before": _is_taken(bounds, load, _WASHED)
              for name, load in loads.items()}  # fmt: skip
    return faults, {f"`{name}` into one that is always empty": _is_taken(bounds, load, _EMPTY)
                    for name, load in loads.items()}  # fmt: skip


def _split_cases(root: Path) -> tuple[Cases, Cases]:
    sources = started({"unit": _WHOLE}, f"put get long_one third {' '.join([*_CHARS, *_MASKED, *_RIGHT_SPLIT])}")
    build_project(root, sources)
    units = MsvcUnitCompiler(read_layout(root))
    masked = {f"{what}, `{name}`": ("unit", name, _CUT) for name, (what, _) in _MASKED.items()}
    open_ = {f"{what}, `{name}`": verifies(units, "unit", name, _CUT) for name, (what, _) in _CHARS.items()}
    kept = {f"`{name}` of the split unit.cpp, the rest": verifies(units, "unit", name, _CUT) for name in _RIGHT_SPLIT}
    return joined([cases_of(root, sources, masked, ", the rest"), (open_, kept)])


def _grid_cases(root: Path) -> tuple[Cases, Cases]:
    text = _TABLES + _functions({name: one[1] for name, one in (_COLUMNS | _GRID).items()} | _RIGHT_GRID)
    texts = {"helpers": _TAB, "unit": text, "next": _NEXT}
    found = cases_in(root, texts, f"of_tab of_grid {' '.join(_COLUMNS)}", _GRID, _RIGHT_GRID, ", the rest")
    units = MsvcUnitCompiler(read_layout(root))
    return joined([found, ({f"{what}, `{name}`": verifies(units, "unit", name, text)
                            for name, (what, _) in _COLUMNS.items()}, {})])  # fmt: skip


def rest_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    text = _LOCALS + _functions({name: one[1] for name, one in _LOCAL.items()} | _RIGHT_LOCAL)
    texts = {"ahead": _HELPERS, "unit": text}
    return joined([
        cases_in(root / "local", texts, "leaf of_ahead", _LOCAL, _RIGHT_LOCAL, ", the rest"),
        _split_cases(root / "split"), _grid_cases(root / "grid"), _twice_cases(root / "twice"),
    ])  # fmt: skip
