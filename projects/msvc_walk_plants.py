"""Wrong functions whose reference leaves its variable in a way that right ones use: an index that seems to
count from further on, and the end of a walk that nothing walks to. Beside them right functions in all the
shapes that MSVC 6 gives such references, and a project below a folder with a space in its name.

The programs are linked as those of `msvc_alias_plants`. Nothing runs them.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

from projects.msvc_alias_plants import (
    LONG,
    PUBLIC_BEHIND,
    Cases,
    Sources,
    cases_of,
    changed,
    joined,
    started,
    swapped,
    verifies,
)
from projects.msvc_compile import MsvcUnitCompiler
from projects.msvc_fixture import build_project
from projects.msvc_layout import DATABASE, read_layout

_PAIR, _QUAD = "struct Pair { int a, b; };\n", "struct Quad { int a, b, c, d; };\n"
_SEEN = f"int long_one(int v) {LONG % (3, 5)}int seen(int* one) {{ return long_one((int)one); }}\n"


def _users(variable: str, names: str = "put get") -> str:
    """Two functions of these names that vouch for a variable."""
    put, get = names.split()
    return f"int {put}(int v) {{ {variable} = v; return v * 5; }}\nint {get}(int v) {{ return {variable} * 7 + v; }}\n"


def _ahead(kind: str, count: int) -> str:
    return f"{kind} g_ahead[{count}];\nint of_ahead(int v) {{ g_ahead[v & 7] = v; return g_ahead[1]; }}\n"


def _indexed(kind: str, count: int, mine: str, use: str, right: str = "g_ahead[v]") -> Sources:
    unit = f"extern {kind} g_ahead[{count}];\n{mine}\n{_users(use)}int index(int v) {{ return {right} * 9 + v; }}\n"
    return started({"other": _ahead(kind, count), "unit": unit}, "of_ahead put get index")


_SIBLINGS = f"""{_QUAD}static int a_arr[4];
static int b_arr[4];
static Quad c_one[1];
int seen(int* one);
{_users("a_arr[0]", "put1 get1")}{_users("b_arr[0]", "put2 get2")}{_users("c_one[0].a", "put3 get3")}\
int index(int v) {{ return a_arr[v] * 9 + v; }}
int place(int v) {{ return seen(&a_arr[v]) * 9 + v; }}
int field(int v) {{ return ((Quad*)b_arr)[v].b * 9 + v; }}
int fours(int v) {{ return a_arr[v * 4] * 9 + v; }}
int masked(int v) {{ return a_arr[v & 3] * 9 + v; }}
"""
_FRONT = f"extern int g_pub_target;\nint seen(int* one);\nstatic int z_local[1];\n{_users('z_local[0]')}"
_TESTED = f"""{_FRONT}int less(int v) {{ int n = seen(z_local); return (int*)v < &g_pub_target ? n * 9 : n; }}
int looped(int v) {{ int n = seen(z_local); do {{ v += n; }} while ((int*)v < &g_pub_target); return v; }}
"""
_SPLIT = f"""{_PAIR}extern Pair g_back_pair;
int seen(int* one);
static int z_local[2];
{_users("z_local[0]")}int split(int v) {{ int n = seen(z_local) + z_local[1]; \
do {{ v += n; }} while ((int*)v < &g_back_pair.b); return v; }}
"""
_PAIR_BEHIND = f"{_PAIR}Pair g_back_pair;\nint of_back(int v) {{ g_back_pair.a = v; return g_back_pair.b; }}\n"
# {name of the program: (its sources, its unit, [what is wrong, function, old text, new text])}
_WRONG: dict[str, tuple[Sources, str, tuple[tuple[str, str, str, str], ...]]] = {
    "static": (_indexed("int", 14, "static int mine;", "mine"), "unit", (
        ("a `static` number with an index for another object's array", "index", "g_ahead[v]", "(&mine)[v - 14]"),
    )),
    "public": (_indexed("int", 15, "int g_my_pub[16];", "g_my_pub[0]"), "unit", (
        ("a public array with an index far ahead of it", "index", "g_ahead[v]", "g_my_pub[v - 15]"),
    )),
    "bytes": (_indexed("char", 44, "int g_my_pub[16];", "g_my_pub[0]"), "unit", (
        ("the bytes of one, with an index far ahead of it", "index", "g_ahead[v]", "((char*)g_my_pub)[v - 44]"),
    )),
    "siblings": (
        started({"seen": _SEEN, "unit": _SIBLINGS},
                "put1 get1 put2 get2 put3 get3 index place field fours masked"),
        "unit", (
            ("an array with an index for the one ahead of it", "index", "a_arr[v]", "b_arr[v - 4]"),
            ("the same as an argument", "place", "a_arr[v]", "b_arr[v - 4]"),
            ("the same of an array with a single element", "field", "((Quad*)b_arr)[v]", "c_one[v - 1]"),
            ("the same of an array that is as long as the index steps", "fours", "a_arr[v * 4]", "b_arr[v * 4 - 4]"),
            ("the same with an index that is known", "masked", "a_arr[v & 3]", "b_arr[(v & 3) - 4]"),
        ),
    ),
    "tested": (
        started({"seen": _SEEN, "front": _TESTED, "back": PUBLIC_BEHIND}, "put get less looped of_back"), "front", (
            ("the end of an array that is asked for once", "less", "&g_pub_target", "&z_local[1]"),
            ("the end of an array that a loop asks for, which walks elsewhere", "looped",
             "&g_pub_target", "&z_local[1]"),
        ),
    ),
    "split": (started({"seen": _SEEN, "front": _SPLIT, "back": _PAIR_BEHIND}, "put get split of_back"), "front", (
        ("a field behind an array's end beside a value within it", "split", "&g_back_pair.b", "&z_local[3]"),
    )),
}  # fmt: skip

_TABLES = f"""{_PAIR}static int row[4];
static Pair cells[4];
struct Big {{ int a, b, c, d; int e[12]; }};
static Big bigs[4];
int g_tab[16];
int g_grid[8][8];
int seen(int* one);
int leaf(int v);
int put(int v) {{ row[v & 3] = v; cells[v & 3].a = v; bigs[v & 3].b = v; g_tab[v & 15] = v; return v * 5; }}
int get(int v) {{ return row[v & 1] * 7 + cells[v & 1].b + bigs[v & 1].d + g_tab[v & 1]; }}
"""
_FIVE = "int a = leaf(v), b = leaf(a), c = leaf(b), d = leaf(c), e = leaf(d); "
# {function: its body}: every one of them has a reference that is not within its variable.
_RIGHT = {
    "from_one": "return row[v - 1] * 9;",
    "field_from_one": "return cells[v - 1].b * 9 + cells[v - 1].a;",
    "big_from_one": "return bigs[v - 1].c * 9 + bigs[v - 1].a;",
    "place_from_one": "return seen(&bigs[v - 1].b);",
    "grid_from_one": "return g_grid[v - 1][(v >> 3) - 1];",
    "loop_from_one": "int n = 0; for (int i = v; i <= 16; ++i) n = n * 3 + g_tab[i - 1]; return n;",
    "loop_down": "int n = 0; for (int i = v; i > 0; --i) n = n * 3 + g_tab[i - 1]; return n;",
    "in_range": "if (v >= 1001 && v <= 1016) return g_tab[v - 1001] * 3; return v;",
    "in_cases": "switch (v) { case 20: case 21: case 22: return g_tab[v - 20] * 3; case 25: return 7; "
    "case 27: return 9 + v; case 28: return v * 3; case 29: return leaf(v); } return v;",
    "sum_index": "int n = 0; for (int i = v; i < 4; ++i) n += row[i] * 3; return n;",
    "sum_pointer": "int n = 0; for (int* p = &row[v]; p < row + 4; ++p) n += *p * 3; return n;",
    "asked_first": "int* p = row + v; while (p < row + 4) { v += *p; p++; } return v;",
    "asked_last": "int* p = row; do { v += *p; } while (++p < row + 4); return v;",
    "until": "for (int* p = row; p != row + 4; ++p) v += *p * 3; return v;",
    "fields": "for (int* p = &cells[0].b; p < &cells[4].b; p += 2) v = v * 3 + *p; return v;",
    "fields_from": "for (int i = v; i < 4; ++i) v += bigs[i].c * 3; return v;",
    "found": "int* p; for (p = row; p < row + 4; ++p) if (*p == v) break; return p == row + 4 ? 7 : *p;",
    "two_steps": "for (int* p = row; p < row + 4; ++p) { if (*p == v && p < row + 3) ++p; v += *p; } return v;",
    "nested": "int* p = row; while (p < row + 4) { while (p < row + 4 && *p) ++p; "
    "if (p < row + 4) v += *p++; } return v;",
    "kept_on_stack": f"{_FIVE}for (int* p = row; p < row + 4; ++p) {{ a += leaf(b + *p); b += leaf(c); "
    "c += leaf(d); d += leaf(e); e += leaf(a); } return a + b * 3 + c * 5 + d * 7 + e * 9;",
}

# A project whose path has a space in it: the listing and the map give an unnamed namespace that path.
_NAMELESS = f"""extern int g_pub_target;
namespace {{
int one_x[1];
}}
{_users("one_x[0]")}int path(int v) {{ return __FILE__[v]; }}
int alone(int v) {{ return g_pub_target * 13 + v; }}
"""
_LONGER = changed(  # with a variable behind it that nothing refers to, and which so has no name
    swapped(_NAMELESS, "alone", "g_pub_target", "one_x[1]"), ("one_x[1];\n}", "one_x[1];\nstatic int two_y[1];\n}")
)
_UNUSED = f"""namespace {{
int one_x[1];
int two_y[1];
}}
{_users("one_x[0]")}{_users("two_y[0]", "put2 get2")}int path(int v) {{ return __FILE__[v]; }}
int second(int v) {{ return two_y[0] * 13 + v; }}
"""
_SPACED = "My Game"


def _right_cases(root: Path) -> tuple[Cases, Cases]:
    text = _TABLES + "".join(f"int {name}(int v) {{ {body} }}\n" for name, body in _RIGHT.items())
    others = {"other": f"{_SEEN}int leaf(int v) {LONG % (4, 9)}", "back": PUBLIC_BEHIND}
    build_project(root, started({"walks": text, **others}, f"put get {' '.join(_RIGHT)} of_back"))
    units = MsvcUnitCompiler(read_layout(root))
    return {}, {f"`{name}` of walks.cpp": verifies(units, "walks", name, text) for name in _RIGHT}


def _moved(root: Path, to: Path) -> None:
    """The same project in another folder. Its program and map stay as they were linked."""
    shutil.copytree(root, to)
    path = to / "build" / DATABASE
    old, new = (json.dumps(str(one))[1:-1] for one in (root, to))
    path.write_text(path.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")


def _spaced_cases(root: Path) -> tuple[Cases, Cases]:
    public = started({"front": _NAMELESS, "back": PUBLIC_BEHIND}, "put get path alone of_back")
    beside = started({"front": _UNUSED}, "put get put2 get2 path second")
    build_project(root / "plain", public)
    _moved(root / "plain", root / "moved" / _SPACED)
    build_project(root / "public" / _SPACED, public)
    build_project(root / "beside" / _SPACED, beside)
    what = "the element behind an array of an unnamed namespace"
    longer = {f"{what} for a public variable": ("front", "alone", _LONGER)}
    second = {f"{what} for the one beside it": ("front", "second", swapped(_UNUSED, "second", "two_y[0]", "one_x[1]"))}
    return joined([
        cases_of(root / "moved" / _SPACED, public, longer, f", moved to `{_SPACED}`"),
        cases_of(root / "public" / _SPACED, public, longer, f", in `{_SPACED}`"),
        cases_of(root / "beside" / _SPACED, beside, second, f", in `{_SPACED}`"),
    ])  # fmt: skip


def walk_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    found = [_right_cases(root / "right"), _spaced_cases(root / "spaced")]
    for name, (sources, unit, faults) in _WRONG.items():
        build_project(root / name, sources)
        wrong = {what: (unit, one, swapped(sources[unit], one, old, new)) for what, one, old, new in faults}
        found.append(cases_of(root / name, sources, wrong, f", in program {name}"))
    return joined(found)
