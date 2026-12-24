"""Wrong functions that fit the program only because a reference leads out of the variable that it
names, because they call the function that would contradict them, or because nobody names the objects.

The programs are linked as those of `msvc_alias_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import (
    BESIDE,
    BESIDE_FAULTS,
    LONG,
    PUBLIC_BEHIND,
    REACH,
    SHARED,
    SHARED_FAULTS,
    WITNESSES,
    Cases,
    Sources,
    cases_of,
    changed,
    joined,
    started,
    swapped,
    use_symbols,
    verifies,
)
from projects.msvc_compile import MsvcUnitCompiler
from projects.msvc_fixture import build_project
from projects.msvc_layout import read_layout

_Plants = dict[str, tuple[str, str, str]]  # as `cases_of` takes them


def _users(names: str, variable: str) -> str:
    """Two functions of these names that vouch for an array."""
    put, get = names.split()
    return (
        f"int {put}(int v) {{ {variable}[0] = v; return v * 5; }}\n"
        f"int {get}(int v) {{ return {variable}[0] * 7 + v; }}\n"
    )


def _in_each(unit: str, source: str, *wrong: tuple[str, str, str, str]) -> _Plants:
    """Of (what is wrong, function, old text, new text), each with only that function wrong."""
    return {what: (unit, name, swapped(source, name, old, new)) for what, name, old, new in wrong}


_PAIR, _QUAD = "struct Pair { int a, b; };\n", "struct Quad { int a, b, c, d; };\n"
_SEEN = f"int long_one(int v) {LONG % (3, 5)}int seen(int* one) {{ return long_one((int)one); }}\n"
_LOCAL = f"""extern int g_pub_target;
int seen(int* one);
static int z_local[1];
{_users("put get", "z_local")}int alone(int v) {{ return g_pub_target * 11 + v; }}
int both(int v) {{ return z_local[0] * 3 + g_pub_target * 11 + v; }}
int through(int v) {{ int* one = &g_pub_target; return *one * 11 + v; }}
int element(int v) {{ return z_local[0] * 3 + (&g_pub_target)[v] * 11; }}
int given(int v) {{ z_local[0] = v; return seen(&g_pub_target) + v; }}
int tested(int v) {{ int n = seen(z_local); return (int*)v == &g_pub_target ? n * 9 : n; }}
"""
_FIELD = f"""{_PAIR}extern Pair g_back_pair;
static int z_local[1];
{_users("put get", "z_local")}int field(int v) {{ return g_back_pair.b * 11 + v; }}
"""
_FIELD_BEHIND = f"""{_PAIR}Pair g_back_pair;
int of_back(int v) {{ g_back_pair.a = v; return g_back_pair.b; }}
"""
_SIBLINGS = f"""static int one_x[1];
static int two_y[1];
{_users("put1 get1", "one_x")}{_users("put2 get2", "two_y")}int second(int v) {{ return two_y[0] * 13 + v; }}
"""
_UNUSED = """static int one_x[1];
static int two_y[1];
int put1(int v) { one_x[0] = v; return v * 5; }
int get1(int v) { return one_x[0] * 7 + v; }
int second(int v) { two_y[0] += v; return two_y[0] * 13 + v; }
"""
_PUBLIC = f"""extern int g_pub_target;
int g_my_arr[1];
{_users("put get", "g_my_arr")}int alone(int v) {{ return g_pub_target * 11 + v; }}
"""
# {name of the program: (its sources, the faults)}
_OUTSIDE: dict[str, tuple[Sources, _Plants]] = {
    "local": (
        started({"seen": _SEEN, "front": _LOCAL, "back": PUBLIC_BEHIND},
                "put get alone both through element given tested of_back"),
        _in_each(
            "front", _LOCAL,
            ("the element behind a vouched `static` array", "alone", "g_pub_target", "z_local[1]"),
            ("the same beside the array itself", "both", "g_pub_target", "z_local[1]"),
            ("the same through a pointer", "through", "&g_pub_target", "&z_local[1]"),
            ("the same with an index", "element", "(&g_pub_target)[v]", "z_local[v + 1]"),
            ("the end of a vouched `static` array as an argument", "given", "&g_pub_target", "&z_local[1]"),
            ("the end of one as the one address looked for", "tested", "&g_pub_target", "&z_local[1]"),
        ),
    ),
    "field": (
        started({"front": _FIELD, "back": _FIELD_BEHIND}, "put get field of_back"),
        _in_each("front", _FIELD, ("an element far behind one", "field", "g_back_pair.b", "z_local[3]")),
    ),
    "siblings": (
        started({"unit": _SIBLINGS}, "put1 get1 put2 get2 second"),
        _in_each(
            "unit", _SIBLINGS,
            ("the element behind one for a `static` beside it", "second", "two_y[0]", "one_x[1]"),
        ),
    ),
    "unused": (
        started({"unit": _UNUSED}, "put1 get1 second"),
        _in_each("unit", _UNUSED, ("the same where nothing refers to that one", "second", "two_y[0]", "one_x[1]")),
    ),
    "public": (
        started({"front": _PUBLIC, "back": PUBLIC_BEHIND}, "put get alone of_back"),
        _in_each("front", _PUBLIC, ("the element behind a public array", "alone", "g_pub_target", "g_my_arr[1]")),
    ),
}  # fmt: skip

# Callers of the function that knows better. MSVC puts `g_a`, which the map lists, ahead of the others.
_CALLS = """int g_a;
static int right_x;
static int wrong_y;
int base(int v) { g_a = v; return v * 3; }
int g1(int v) { return right_x * 7 + v; }
int f1(int v) { return right_x * 3 + g1(v); }
int f2(int v) { right_x = v; return g1(v) * 5; }
"""
_MOVED = f"""static int a_right;
static int b_other;
int h1(int v) {LONG % (3, 5)}int f1(int v) {{ return a_right * 3 + h1(v); }}
int f2(int v) {{ a_right = v; return v * 5; }}
""".replace("int n = 3;", "int n = b_other;")
_TORN = f"""{_QUAD}extern Quad g_quad;
static int mine;
{WITNESSES}int field1(int v) {{ return g_quad.c * 9 + one(v) + two(v); }}
int field2(int v) {{ g_quad.c = v; return one(v) * 13 + two(v); }}
"""


def _both(what: str, unit: str, names: str, source: str) -> _Plants:
    return {f"{what}, in `{name}`": (unit, name, source) for name in names.split()}


_SPLIT = "a section with another object's variable in it"
# Who a variable belongs to has to be told by the unit where a list of names does not.
_UNATTRIBUTED: dict[str, tuple[Sources, _Plants]] = {
    "shared": (SHARED, SHARED_FAULTS),
    "split": (REACH[_SPLIT][0], _both(_SPLIT, REACH[_SPLIT][1], REACH[_SPLIT][2], REACH[_SPLIT][3])),
}
_SILENCED: dict[str, tuple[Sources, _Plants]] = {
    "calls": (
        started({"cycle": _CALLS}, "base g1 f1 f2"),
        _both("two that call the one that has the right variable there", "cycle", "f1 f2",
              swapped(_CALLS, "f1 f2", "right_x", "wrong_y")),
    ),
    "moved": (
        started({"cycle": _MOVED}, "h1 f1 f2"),
        _both("one that calls the one that has its variable elsewhere", "cycle", "f1",
              swapped(_MOVED, "f1 f2", "a_right", "b_other")),
    ),
    "torn": (
        started({
            "other": f"{_QUAD}Quad g_quad;\nint of_quad(int v) {{ g_quad.a = v; return g_quad.d; }}\n",
            "unit": _TORN,
        }, "of_quad one two field1 field2"),
        _both("two that call those who show that their section is too long", "unit", "field1 field2",
              changed(_TORN, ("static int mine", "static int extra[2];\nstatic int mine"),
                      ("g_quad.c", "extra[1]"))),
    ),
}  # fmt: skip

# Right functions with a distance that is out of the array: walks over a field of each element, to the end
# or up to another one's address, and an index that starts at one.
_WALKS = f"""{_PAIR}static Pair cells[4];
int g_open[4];
int put(int v) {{ cells[v & 3].a = v; return cells[v & 1].b; }}
int fields(int v) {{ for (Pair* one = cells; one < cells + 4; ++one) v += one->b * 3; return v; }}
int until(int v) {{ for (int* one = g_open; one != g_open + 4; ++one) v += *one * 5; return v; }}
int from_one(int v) {{ return cells[v - 1].b * 7 + g_open[v - 1]; }}
"""
_WALKERS = "fields until from_one"


def _walk_cases(root: Path) -> tuple[Cases, Cases]:
    build_project(root, started({"walk": _WALKS, "back": PUBLIC_BEHIND}, f"put {_WALKERS} of_back"))
    units = MsvcUnitCompiler(read_layout(root))
    return {}, {f"`{name}` of walk.cpp": verifies(units, "walk", name, _WALKS) for name in _WALKERS.split()}


def bounds_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    found = [_walk_cases(root / "walk")]
    for name, (sources, wrong) in (_OUTSIDE | _SILENCED).items():
        build_project(root / name, sources)
        found.append(cases_of(root / name, sources, wrong, f", in program {name}"))
    build_project(root / "unattributed", BESIDE)
    use_symbols(root / "unattributed")
    how = ", by a symbols.txt without objects"
    found.append(cases_of(root / "unattributed", BESIDE, BESIDE_FAULTS, how))
    for name, (sources, wrong) in _UNATTRIBUTED.items():
        build_project(root / name, sources)
        use_symbols(root / name)
        found.append(cases_of(root / name, sources, wrong, f"{how}, in program {name}"))
    units = MsvcUnitCompiler(read_layout(root / "unattributed"))
    found.append(({}, {
        f"`{name}` of {unit}.cpp{how}": verifies(units, unit, name, BESIDE[unit])
        for unit, names in (("unit", "one two"), ("front", "three four")) for name in names.split()
    }))  # fmt: skip
    return joined(found)
