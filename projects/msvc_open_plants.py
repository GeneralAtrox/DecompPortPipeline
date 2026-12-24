"""Wrong functions of which a proof takes for well what it has no answer to: a local in a frame that it does not
understand, a number that was added to an unknown index ahead of its field, a column whose most nobody tells or that is
in no row, a wide read at a row's end, a mask with a sign, or the rest of a register of which one byte is written.
Beside them right functions that come as close as they may.

The programs are linked as those of `msvc_alias_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from core.schema import RelocSite
from projects.msvc_alias_plants import LONG, Cases, cases_of, changed, joined, started, swapped, verifies
from projects.msvc_bounds import ADDRESS, VariableBounds
from projects.msvc_compile import MsvcUnitCompiler
from projects.msvc_fixture import build_project
from projects.msvc_layout import read_layout
from projects.msvc_wash_plants import cases_in

_LONG_ONE = f"int long_one(int v) {LONG % (3, 5)}"
_G_AHEAD = "int g_ahead[16];\nint of_ahead(int v) { g_ahead[v & 7] = v; return g_ahead[1]; }\n"
_MET = "if (a & 1) { %s; a += long_one(a); } "


def _functions(bodies: dict[str, str]) -> str:
    return "".join(f"int {name}(int v) {{ {body} }}\n" for name, body in bodies.items())


# --- a local in a frame with a struct on the stack, or with a destructor ----------------------------

_BIG = "struct Big { int x, y, z; };\n"
_GUARD = "struct Guard { int x; Guard(int v); ~Guard(); };\n"
_HELPERS = (
    f"{_LONG_ONE}int leaf(int v) {LONG % (4, 9)}int seen(int* one) {{ return long_one((int)one); }}\n"
    f"{_BIG}int take_big(Big b) {{ return long_one(b.x + b.y + b.z); }}\n"
    f"{_GUARD}Guard::Guard(int v) : x(v) {{ long_one(v); }}\nGuard::~Guard() {{ long_one(x); }}\n{_G_AHEAD}"
)
_KEPT = (
    "int dummy = v; int s = 0; for (int* q = z_walk; q < z_walk + 4; ++q) s += *q; "
    "int a = leaf(v), b = leaf(a), c = leaf(b), d = leaf(c), e = leaf(d); a += seen(&dummy); "
)
_WITH_BIG = (
    f"Big bg = {{1, 2, 3}}; if (v >= %d && v <= %d) {{ {_KEPT}a += take_big(bg); "
    "return %s * 9 + s + a + b + c + d + e; } return v;"
)
_WITH_GUARD = f"Guard g(1); if (v >= %d && v <= %d) {{ {_KEPT}return %s * 9 + s + a + b + c + d + e + g.x; }} return v;"
_AHEAD_LOCAL = ("g_ahead[v + 15]", "a_row[v - 1]")
_LOCAL = {
    "local_with_big": ("an index that a local holds beside a struct that is handed on",
                       _WITH_BIG % (-5, 0, "g_ahead[v + 15]"), _AHEAD_LOCAL),
    "local_with_guard": ("an index that a local holds beside an object with a destructor",
                         _WITH_GUARD % (-5, 0, "g_ahead[v + 15]"), _AHEAD_LOCAL),
}  # fmt: skip
_RIGHT_LOCAL = {
    "right_with_big": _WITH_BIG % (1, 4, "a_row[v - 1]"),
    "right_with_guard": _WITH_GUARD % (1, 4, "a_row[v - 1]"),
}
_LOCALS = (
    f"int long_one(int v);\nint leaf(int v);\nint seen(int* one);\n{_BIG}int take_big(Big b);\n{_GUARD}"
    "extern int g_ahead[16];\nstatic int a_row[4];\nstatic int z_walk[4];\n"
    "int put(int v) { a_row[0] = v; z_walk[0] = v; return v * 5; }\n"
    "int get(int v) { return a_row[0] * 5 + z_walk[0] * 3 + v; }\n"
)

# --- a number that was added to an index of which nothing brings it back ------------------------------

_AHEAD_PLUS = ("g_ahead[d]", "g_my_pub[d - 16]")
_PLUS = {
    "ahead_plus_no_cmp": ("an unknown index with a number added ahead of a meet",
                          f"int a = long_one(v); int d = v + 20; {_MET % 'd = 21'}return g_ahead[d] * 9 + a;",
                          _AHEAD_PLUS),
    "ahead_plus_le0": ("the same of which only the most is told",
                       f"int a = long_one(v); if (v <= 0) {{ int d = v + 20; {_MET % 'd = 21'}"
                       "return g_ahead[d] * 9 + a; } return v;", _AHEAD_PLUS),
}  # fmt: skip
_RIGHT_PLUS = {
    "right_plus_met": f"int a = long_one(v); if (v >= 0 && v < 10) {{ int d = v + 9; {_MET % 'd = 10'}"
                      "return g_my_pub[d - 7] * 9 + a; } return v;",
    "right_plus_one": f"int a = long_one(v); int d = v; {_MET % 'd = 2'}return g_my_pub[d - 1] * 9 + a;",
}  # fmt: skip
_PLUSSES = (
    "int long_one(int v);\nint back40(int* one);\nextern int g_ahead[16];\nint g_my_pub[16];\n"
    "int put(int v) { g_my_pub[0] = v; return v * 5; }\nint get(int v) { return g_my_pub[0] * 7 + v; }\n"
)

# --- one byte of an address that is written -----------------------------------------------------------

_ASM = "int u = back40(&%s); __asm { mov eax, u } __asm { xor al, al } "
_PART = {
    "asm_partial_wash": ("an address of which the last byte is cleared",
                         "if (v >= 16 && v < 32) { " + _ASM % "g_ahead[v]"
                         + "int r; __asm { mov r, eax } return *(int*)r * 9; } return v;",
                         ("&g_ahead[v]", "&g_my_pub[v - 16]")),
}  # fmt: skip
_RIGHT_PART = {
    "right_low_byte": f"{_ASM % 'g_my_pub[v & 7]'}char r; __asm {{ mov r, al }} return r + long_one(v);",
}

# --- a column that goes on past its row, or that is in none -------------------------------------------

_ROW = "int y = g_tab[2]; "
_LOOP = "int a = v; for (int c = %d; c < %s; ++c) { a += %s * long_one(c); if (a == 77) break; } return a;"
_WIDE = (
    f"{_ROW}int a = long_one(v); if (v >= 7 && v <= %d) {{ int k = v; {_MET % 'k = 10'}"
    "return *(int*)&g_cgrid[y][k - 7] * 3 + a; } return v;"
)
_COLUMNS = {
    "column_rounds_open": ("a column that a loop moves on to an end that nobody tells",
                           f"{_ROW}int n = g_tab[3]; {_LOOP % (7, 'n', 'g_cgrid[y][c - 7]')}"),
    "column_wide_straddle": ("four bytes of which the last ones are in the next row", _WIDE % 134),
}  # fmt: skip
_GRID = {
    "grid_rounds_open": ("a column of the table ahead that a loop moves on to an end that nobody tells",
                         f"{_ROW}int n = g_tab[3]; {_LOOP % (7, 'n', 'g_behind_grid[y - 8][c - 7]')}",
                         ("g_behind_grid[y - 8][c - 7]", "g_cgrid[y][c - 7]")),
}  # fmt: skip
_RIGHT_GRID = {
    "right_column_wide": _WIDE % 131,
    "right_column_rounds": f"{_ROW}{_LOOP % (7, 135, 'g_cgrid[y][c - 7]')}",
}
_TABLES = (
    "int long_one(int v);\nextern int g_tab[16];\nextern char g_behind_grid[8][128];\nchar g_cgrid[8][128];\n"
    "int put(int v) { g_cgrid[v & 7][1] = (char)v; return v * 5; }\nint get(int v) { return g_cgrid[v & 1][2]; }\n"
)
_NEXT = "char g_behind_grid[8][128];\nint of_grid(int v) { g_behind_grid[v & 7][0] = (char)v; return 0; }\n"
_TAB = f"{_LONG_ONE}int g_tab[16];\nint of_tab(int v) {{ g_tab[v & 15] = v; return g_tab[0]; }}\n"

# --- an array that is said to start later or to end sooner --------------------------------------------

# The `@` is where the shorter array needs one less.
_SHORT = {
    "chars_plus_met": ("a number added to an index of which one way leaves the most open",
                       f"int a = long_one(v); if (v >= -5) {{ int d = v + 12; {_MET % 'd = 10'}"
                       "return bytes_tab[d - 7] * 3 + a; } return v;"),
    "split_stride_over": ("a stride that is no part of its row and leaves the table",
                          _ROW + _LOOP % (1, 50, "big_grid[y][c * 80 - 80]")),
    "split_1d_over": ("a loop from an unknown place that is longer than its array",
                      _ROW + _LOOP % (1, 200, "bytes_tab[y + c - 1]")),
}  # fmt: skip
_MASKED = {
    "ahead_uge": ("the answer of a comparison of which one is subtracted",
                  "return whole8[((unsigned)v >= 5u)@] * 3 + long_one(v);"),
    "ahead_ule": ("the same the other way round", "return whole8[((unsigned)v <= 5u)@] * 3 + long_one(v);"),
    "ahead_uge_handed": ("the same that is handed on",
                         "return read_ptr(&whole8[((unsigned)v >= 5u)@]) + long_one(v);"),
    "ahead_sign": ("a sign of which one is subtracted", "return whole8[((v >> 31) + 1)@] * 3 + long_one(v);"),
    "mask_uge": ("the answer of a comparison that is behind its array",
                 "return table[((unsigned)v >= 5u) + 1] * 3 + long_one(v);"),
    "mask_sign": ("a sign that is behind its array", "return table[(v >> 31) + 2] * 3 + long_one(v);"),
}  # fmt: skip
_RIGHT_SHORT = {
    "right_plus_chars": f"int a = long_one(v); if (v >= -5 && v < 100) {{ int d = v + 12; {_MET % 'd = 10'}"
                        "return bytes_tab[d - 7] * 3 + a; } return v;",
    "right_stride": _ROW + _LOOP % (1, 12, "big_grid[y][c * 80 - 80]"),
    "right_rounds": _ROW + _LOOP % (1, 100, "bytes_tab[y + c - 1]"),
    "right_uge": "return table[(unsigned)v >= 5u] * 3 + long_one(v);",
    "right_uge_one": "return row[((unsigned)v >= 5u) + 6] * 3 + long_one(v);",
    "right_sign": "return table[(v >> 31) + 1] * 3 + long_one(v);",
}  # fmt: skip
_SPLIT = (
    f"{_LONG_ONE}int read_ptr(int* one) {{ return *one; }}\nint g_tab[16];\nstatic int row[8];\n"
    "static char big_grid[64][128];\nstatic char bytes_tab[256];\nstatic int table[3];\nstatic int whole8[8];\n"
    "int put(int v) { g_tab[v & 15] = v; big_grid[0][0] = (char)v; bytes_tab[0] = (char)v; row[v & 7] = v; "
    "table[0] = v; whole8[1] = v; whole8[7] = v * 3; return v * 5; }\n"
    "int get(int v) { return g_tab[0] + big_grid[0][0] * 3 + bytes_tab[0] * 7 + row[0] * 9 + table[0] * 5 "
    "+ whole8[1] * 7 + v; }\n"
    # Behind the loop `eax` holds the array's end, of which `mov al, 1` leaves all but one byte: nobody asks for more.
    "bool right_fill(int v) { for (int* p = row; p < row + 8; ++p) *p = v; return true; }\n"
    "int third(int v) { return big_grid[20][0] * 11 + bytes_tab[200] * 13 + table[2] * 11 + right_fill(v) + v; }\n"
    + _functions({name: body for name, (_, body) in (_SHORT | _MASKED).items()} | _RIGHT_SHORT)
)
_WHOLE = _SPLIT.replace("@", "")
_CUT = changed(
    _SPLIT.replace("@", " - 1"),
    ("static char big_grid[64][128];", "static char big_grid[8][128];\nstatic char z_grid[56][128];"),
    ("big_grid[20][0] * 11", "z_grid[12][0] * 11"),
    ("static char bytes_tab[256];", "static char bytes_tab[128];\nstatic char z_bytes[128];"),
    ("bytes_tab[200] * 13", "z_bytes[72] * 13"),
    ("static int table[3];", "static int table[2];\nstatic int z_third;"),
    ("table[2] * 11", "z_third * 11"),
    ("static int whole8[8];", "static int z_w0;\nstatic int whole8[4];\nstatic int z_w5[3];"),
    ("whole8[1] = v; whole8[7] = v * 3;", "whole8[0] = v; z_w5[2] = v * 3;"),
    ("whole8[1] * 7", "whole8[0] * 7"),
)

# --- the bytes of an instruction ----------------------------------------------------------------------

_LUT = (
    "static int lut[256];\nint g_my_pub[16];\n"
    "int f(int v) { lut[v & 255] = v; g_my_pub[v & 15] = v; return lut[0] + g_my_pub[0]; }\n"
)
_PUBLIC = "?g_my_pub@@3PAHA"
# if (ecx >= 16 && ecx < 32) { edi = g_my_pub + ecx - 16; eax = wash(edi); one byte of eax is written;
# return lut[eax] + *edi; }, or eax is cleared instead of what `wash` gives back.
_WRITTEN = "83f9107c1f83f9207d1a 8d3c8dc0ffffff {} {} 8b048500000000 0307 c3 c3"
_WASHED, _EMPTY = "89f9 e800000000", "31c0 9090909090"
_LOADS = {"mov al, bl": "8ac3", "mov al, 0": "b000", "xor al, al": "30c0", "and al, 0": "2400", "sete al": "0f94c0"}


def _written_cases(root: Path) -> tuple[Cases, Cases]:
    build_project(root, started({"unit": _LUT}, "f"))
    unit = MsvcUnitCompiler(read_layout(root)).compile("src/unit.cpp", _LUT.encode()).needed()
    bounds = VariableBounds(unit, lambda: {"_lut": 1024, _PUBLIC: 64})

    def is_taken(far: str, load: str) -> bool:
        code = bytes.fromhex(_WRITTEN.format(far, load))
        sites = [
            RelocSite(0x0D, ADDRESS, "data", _PUBLIC, -64),
            RelocSite(code.index(b"\x8b\x04\x85") + 3, ADDRESS, "data", "_lut", 0),
        ]
        if far == _WASHED:
            sites.append(RelocSite(0x14, "IMAGE_REL_I386_REL32", "code", "?wash@@YIHPAH@Z", 0))
        return not bounds.outside(code, sites)

    faults = {f"`{name}` into what a function made of an address": is_taken(_WASHED, load)
              for name, load in _LOADS.items()}  # fmt: skip
    return faults, {f"`{name}` into an empty register": is_taken(_EMPTY, load) for name, load in _LOADS.items()}


def _short_cases(root: Path) -> tuple[Cases, Cases]:
    sources = started({"unit": _WHOLE}, f"put get long_one third {' '.join([*_SHORT, *_MASKED, *_RIGHT_SHORT])}")
    build_project(root, sources)
    units = MsvcUnitCompiler(read_layout(root))
    fill = units.verify("src/unit.cpp", "?right_fill@@YI_NH@Z", _CUT.encode()).verified
    masked = {f"{what}, `{name}`": ("unit", name, _CUT) for name, (what, _) in _MASKED.items()}
    over = {f"{what}, `{name}`": verifies(units, "unit", name, _CUT) for name, (what, _) in _SHORT.items()}
    kept = {f"`{name}` of the split unit.cpp, open": verifies(units, "unit", name, _CUT) for name in _RIGHT_SHORT}
    kept["`right_fill` of the split unit.cpp, open"] = fill
    kept |= {f"`{name}` of unit.cpp, open": verifies(units, "unit", name, _WHOLE)
             for name in ("split_stride_over", "split_1d_over")}  # fmt: skip
    return joined([cases_of(root, sources, masked, ", open"), (over, kept)])


def _grid_cases(root: Path) -> tuple[Cases, Cases]:
    text = _TABLES + _functions({name: one[1] for name, one in (_COLUMNS | _GRID).items()} | _RIGHT_GRID)
    texts = {"helpers": _TAB, "unit": text, "next": _NEXT}
    sources = started(texts, f"of_tab of_grid put get {' '.join([*_COLUMNS, *_GRID, *_RIGHT_GRID])}")
    build_project(root, sources)
    units = MsvcUnitCompiler(read_layout(root))
    faults = {f"{what}, `{name}`": verifies(units, "unit", name, text) for name, (what, _) in _COLUMNS.items()}
    for name, (what, _, made) in _GRID.items():
        faults[f"{what}, `{name}`"] = verifies(units, "unit", name, swapped(text, name, *made))
    return faults, {f"`{name}` of unit.cpp, open": verifies(units, "unit", name, text) for name in _RIGHT_GRID}


def open_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    text = _LOCALS + _functions({name: one[1] for name, one in _LOCAL.items()} | _RIGHT_LOCAL)
    ahead = f"{_LONG_ONE}int back40(int* one) {{ return (int)one - 40; }}\n{_G_AHEAD}"
    plus = _PLUSSES + _functions({name: one[1] for name, one in (_PLUS | _PART).items()} | _RIGHT_PLUS | _RIGHT_PART)
    return joined([
        cases_in(root / "local", {"ahead": _HELPERS, "unit": text}, "leaf of_ahead", _LOCAL, _RIGHT_LOCAL, ", open"),
        cases_in(root / "plus", {"ahead": ahead, "unit": plus}, "of_ahead", _PLUS | _PART,
                 [*_RIGHT_PLUS, *_RIGHT_PART], ", open"),
        _short_cases(root / "short"), _grid_cases(root / "grid"), _written_cases(root / "written"),
    ])  # fmt: skip
