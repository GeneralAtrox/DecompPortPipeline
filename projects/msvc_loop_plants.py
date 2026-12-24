"""Wrong functions whose loops or indexes only look as if they stayed in their variable: ends that a loop
passes, asks for too late or with another pointer, and indexes that no comparison keeps in the array.
Beside them right functions that come as close as they may.

The programs are linked as those of `msvc_alias_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import (
    LONG,
    PUBLIC_BEHIND,
    Cases,
    Sources,
    cases_of,
    joined,
    started,
    swapped,
    verifies,
)
from projects.msvc_compile import MsvcUnitCompiler
from projects.msvc_fixture import build_project
from projects.msvc_layout import read_layout

_PAIR = "struct Pair { int a, b; };\n"
_LONG_ONE = f"int long_one(int v) {LONG % (3, 5)}"
_TARGET, _END = "&g_pub_target", "&z_local[{}]"
# {function: (what is wrong, its right body, old text, new text)}
_Faults = dict[str, tuple[str, str, str, str]]
_INDEXES: _Faults = {
    "idx_sub": (
        "an index less an unknown one", "int y = g_my_pub[2]; if (v >= 16) return g_ahead[v - y] * 9; return v;",
        "g_ahead[v - y]", "g_my_pub[v - y - 16]",
    ),
    "idx_add": (
        "an index and an unknown one", "int y = g_my_pub[2]; if (v >= 16) return g_ahead[v + y] * 9; return v;",
        "g_ahead[v + y]", "g_my_pub[v + y - 16]",
    ),
    "down_var": (
        "an index that a loop moves down past the array's start",
        "int n = 0; if (v >= 16) { for (int i = v; i >= 0; --i) n = n * 3 + g_ahead[i] + i; } return n;",
        "g_ahead[i]", "g_my_pub[i - 16]",
    ),
    "down_until": (
        "the same until the index is 0",
        "int n = 0; if (v >= 16) { int i = v; do { n = n * 3 + g_ahead[i]; } while (--i); } return n;",
        "g_ahead[i]", "g_my_pub[i - 16]",
    ),
    "up_until": (
        "an index less one that a loop moves up to an unknown one",
        "int n = 0, y = g_my_pub[2]; if (v >= 16) for (int i = 0; i < y; ++i) n = n * 3 + g_ahead[v - i]; return n;",
        "g_ahead[v - i]", "g_my_pub[v - i - 16]",
    ),
    "down_one": (
        "an index that a loop moves down to one ahead of the array",
        "int n = 0; for (int i = v; i >= 0; --i) n = n * 3 + g_ahead[i + 15] + i; return n;",
        "g_ahead[i + 15]", "g_my_pub[i - 1]",
    ),
}  # fmt: skip
_SCALAR: _Faults = {
    "scalar_neg": (
        "a number that is not an array, less an index",
        "int k = 14 - v; if (v & 1) k = 14 - v; int n = long_one(k); return n + g_ahead[k] * 9;",
        "g_ahead[k]", "(&mine)[k - 14]",
    ),
}  # fmt: skip
_ENDS: _Faults = {
    "sbb_loop": (
        "an end that a sum uses, in a loop that counts",
        "int s = 0; int* p = z_local; do { s += (p < &g_pub_target) ? 5 : 1; ++p; } while (--v > 0); return s;",
        _TARGET, _END.format(2),
    ),
    "inc_walk": (
        "a walk that takes the end in", "for (int* p = z_local; p <= &g_pub_target; ++p) v += *p * 3; return v;",
        _TARGET, _END.format(2),
    ),
    "inc_call": (
        "the same where nothing is read",
        "for (int* p = z_local; p <= &g_pub_target; ++p) v += long_one((int)p); return v;",
        _TARGET, _END.format(2),
    ),
    "ge_walk": (
        "a walk that goes on behind the end",
        "int* p = z_local; do { v += *p++; } while (p >= &g_pub_target); return v;", _TARGET, _END.format(2),
    ),
    "eq_walk": (
        "a walk that goes on at the end",
        "int* p = z_local; do { v += *p++; } while (p == &g_pub_target); return v;", _TARGET, _END.format(2),
    ),
    "pre_inc": (
        "a walk that reads behind its step",
        "int* p = z_local; do { ++p; v += *p * 3; } while (p < &g_pub_target); return v;", _TARGET, _END.format(2),
    ),
    "pre_inc_until": (
        "the same until the end is met",
        "int* p = z_local; do { ++p; v += *p * 3; } while (p != &g_pub_target); return v;", _TARGET, _END.format(2),
    ),
    "past_end": (
        "a walk whose pointer is read once more",
        "int* p; for (p = z_local; p < &g_pub_target; ++p) if (*p == v) break; return *p * 3;",
        _TARGET, _END.format(2),
    ),
    "two_steps": (
        "a walk that may take two steps and then reads",
        "for (int* p = z_local; p < &g_pub_target; ++p) { if (*p == v) ++p; v += *p; } return v;",
        _TARGET, _END.format(2),
    ),
    "next_too": (
        "a walk that may read the next element too",
        "for (int* p = z_local; p < &g_pub_target; ++p) { v += *p; if (v & 1) v += p[1] * 3; } return v;",
        _TARGET, _END.format(2),
    ),
    "before_first": (
        "a walk that reads the element before",
        "for (int* p = z_local; p < &g_pub_target; ++p) v += p[-1] * 3; return v;", _TARGET, _END.format(2),
    ),
    "count_over": (
        "a walk whose inner loop counts on behind the end",
        "for (int* p = z_local; p < &g_pub_target; ++p) for (int i = 0; i < 3; ++i) v = v * 3 + p[i]; return v;",
        _TARGET, _END.format(2),
    ),
    "copy_over": (
        "a walk that copies more than is left",
        "int b[12]; for (int* p = z_local; p < &g_pub_target; ++p) { memcpy(b, p, 48); v += b[v & 7]; } return v;",
        _TARGET, _END.format(2),
    ),
    "over_end": (
        "a walk until the end that may step over it",
        "for (int* p = z_local; p != &g_pub_target; ++p) { v += *p; if (v & 1) ++p; } return v;",
        _TARGET, _END.format(2),
    ),
}  # fmt: skip
_AFTER: _Faults = {
    "piggy_shift": (
        "another pointer that is asked for behind a right walk",
        "int* p; for (p = z_local; p < z_local + 4; ++p) { if (*p == v) break; } "
        "return (p + 25) == &g_pub_target ? 7 : v;",
        _TARGET, _END.format(4),
    ),
    "piggy_down": (
        "one that goes down within a right walk",
        "int* q = &z_local[3]; for (int* p = z_local; p < z_local + 4; ++p, --q) "
        "{ v += *p; if (q == &g_pub_target) return 99; } return v;",
        _TARGET, _END.format(4),
    ),
    "piggy_other": (
        "one that starts further on, within a right walk",
        "int* q = &z_local[1]; for (int* p = z_local; p < z_local + 4; ++p, q += v) "
        "{ v += *p; if (q == &g_pub_target) return 99; } return v;",
        _TARGET, _END.format(4),
    ),
}  # fmt: skip
_FIELDS: _Faults = {
    "field_oob": (
        "a walk over a field that reads the one behind it",
        "for (int* p = &z_local[1]; p < &g_back_pair.b; p += 2) v += p[1] * 3; return v;",
        "&g_back_pair.b", _END.format(5),
    ),
}  # fmt: skip
_USERS = "int put(int v) {{ {0} = v; return v * 5; }}\nint get(int v) {{ return {0} * 7 + v; }}\n"


def _program(faults: _Faults, before: str, use: str, others: Sources, more: str) -> Sources:
    text = before + _USERS.format(use) + "".join(
        f"int {name}(int v) {{ {body} }}\n" for name, (_, body, _, _) in faults.items()
    )
    sources = {**others, "unit": text} if "ahead" in others else {"unit": text, **others}  # as it is linked
    return started(sources, f"{more} put get {' '.join(faults)}")


def _ahead(count: int) -> Sources:
    return {
        "ahead": f"{_LONG_ONE}int g_ahead[{count}];\n"
        "int of_ahead(int v) { g_ahead[v & 7] = v; return g_ahead[1]; }\n"
    }


_BEHIND = {"back": PUBLIC_BEHIND, "long": _LONG_ONE}
_COPY = 'extern "C" void* __cdecl memcpy(void*, const void*, unsigned);\n#pragma intrinsic(memcpy)\n'
_BESIDE = "extern int g_pub_target;\nint long_one(int v);\n"
_PAIR_BEHIND = f"{_PAIR}Pair g_back_pair;\nint of_back(int v) {{ g_back_pair.a = v; return g_back_pair.b; }}\n"
_PROGRAMS: dict[str, tuple[_Faults, Sources]] = {
    "indexes": (_INDEXES, _program(
        _INDEXES, "extern int g_ahead[16];\nint g_my_pub[16];\n", "g_my_pub[0]", _ahead(16), "long_one of_ahead",
    )),
    "scalar": (_SCALAR, _program(
        _SCALAR, "extern int g_ahead[14];\nint long_one(int v);\nstatic int mine;\n", "mine", _ahead(14),
        "long_one of_ahead",
    )),
    "ends": (_ENDS, _program(
        _ENDS, f"{_COPY}{_BESIDE}static int z_local[2];\n", "z_local[0]", _BEHIND, "of_back long_one",
    )),
    "after": (_AFTER, _program(
        _AFTER, f"{_BESIDE}static int z_local[4];\n", "z_local[0]", _BEHIND, "of_back long_one",
    )),
    "fields": (_FIELDS, _program(
        _FIELDS, f"{_PAIR}extern Pair g_back_pair;\nstatic int z_local[4];\n", "z_local[0]",
        {"back": _PAIR_BEHIND}, "of_back",
    )),
}  # fmt: skip

_TABLES = f"""{_PAIR}int long_one(int v);
static int row[4];
static Pair rows[4];
int g_grid[8][14];
int g_tab[16];
int put(int v) {{ row[v & 3] = v; rows[v & 3].a = v; g_grid[v & 7][1] = v; g_tab[v & 15] = v; return v * 5; }}
int get(int v) {{ return row[v & 1] * 7 + rows[v & 1].b + g_grid[v & 1][2] + g_tab[v & 1]; }}
"""
# {function: its body}: each has a reference that is not within its variable, and stays in it.
_RIGHT = {
    "end_after_break": "int* p; for (p = row; p < row + 4; ++p) if (*p == v) break; return p == row + 4 ? 7 : v;",
    "read_unless_end": "int* p; for (p = row; p < row + 4; ++p) if (*p == v) break; "
    "return p == row + 4 ? 7 : *p * 3;",
    "is_end": "int* p; for (p = row; p < row + 4; ++p) if (*p == v) break; return p == row + 4;",
    "step_first": "int* p = row; do { v = v * 3 + *p++; } while (p < row + 4); return v;",
    "step_before_read": "int* p = row; do { ++p; v = v * 3 + p[-1]; } while (p < row + 4); return v;",
    "until_met": "int* p = row; do { v = v * 3 + *p++; } while (p != row + 4); return v;",
    "pairs": "for (Pair* p = &rows[0]; p < &rows[4]; ++p) v = v * 3 + p->b; return v;",
    "pair_fields": "for (int* p = &rows[0].b; p < &rows[4].b; p += 2) v = v * 3 + *p + p[-1]; return v;",
    "with_calls": "for (Pair* p = rows; p < rows + 4; ++p) v += long_one(p->a) + p->b; return v;",
    "skipping": "for (int* p = row; p < row + 4; ++p) { if (*p == v) continue; v += *p * 3; } return v;",
    "inner_count": "for (Pair* p = rows; p < rows + 4; ++p) for (int i = 0; i < 2; ++i) v = v * 3 + (&p->a)[i]; "
    "return v;",
    "column_of_two": "int y = g_tab[2]; if (v >= 7 && v < 9) return g_grid[y][v - 7] * 3; return v;",
    "less_index": "if (v >= 1 && v <= 14) return g_tab[14 - v] * 3; return v;",
    "down_to_one": "int n = 0; for (int i = v; i >= 1; --i) n = n * 3 + g_tab[i - 1] + i; return n;",
}
# The program has these very functions, but they leave the array, or their row in it, if they are given such a number.
_WRONG = {
    "column": "int y = g_tab[2]; if (v >= 7) return g_grid[y][v - 7] * 3; return v;",
    "next_if_told": "for (int* p = row; p < row + 4; ++p) { if (*p == v) v = p[1] * 3; } return v;",
}


def _right_cases(root: Path) -> tuple[Cases, Cases]:
    text = _TABLES + "".join(f"int {name}(int v) {{ {body} }}\n" for name, body in (_RIGHT | _WRONG).items())
    build_project(root, started({"near": text, **_BEHIND}, f"put get {' '.join(_RIGHT | _WRONG)} of_back long_one"))
    units = MsvcUnitCompiler(read_layout(root))
    faults = {f"`{name}` of near.cpp, as it was linked": verifies(units, "near", name, text) for name in _WRONG}
    return faults, {f"`{name}` of near.cpp": verifies(units, "near", name, text) for name in _RIGHT}


def loop_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    found = [_right_cases(root / "right")]
    for name, (faults, sources) in _PROGRAMS.items():
        build_project(root / name, sources)
        wrong = {
            f"{what}, `{one}`": ("unit", one, swapped(sources["unit"], one, old, new))
            for one, (what, _, old, new) in faults.items()
        }  # fmt: skip
        found.append(cases_of(root / name, sources, wrong, f", in program {name}"))
    return joined(found)
