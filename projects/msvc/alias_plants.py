"""Wrong functions whose `static` variables or functions would only fit because they are taken for
something else: a field or the start of another object's variable, a variable that another one is
known to be, or the function of that name in another file.

Small programs are linked here with a map, and named by a `symbols.txt` as well. Nothing runs them.
"""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from formats import FormatError
from matching.multi_ver import CompileError
from projects.msvc.compile import MsvcUnitCompiler
from projects.msvc.fixture import START, build_project
from projects.msvc.layout import SYMBOLS, read_layout
from symbols.readers.map import parse_map

Cases = dict[str, bool]
Sources = Mapping[str, str]
_RUN_TIME, _ENTRY, _ = START.partition('extern "C" int __cdecl start()')
_LOOP = "while (v > n) { v -= n; n += v & %d; } " + "".join(
    f"if (v & {1 << bit}) n = n * {bit + 3} + (v >> {bit}); else n ^= v + {bit}; " for bit in range(12)
)
LONG = "{ int n = %d; " + _LOOP + "return n; }\n"  # too long to be put into a caller


def started(sources: Sources, functions: str) -> dict[str, str]:
    names = functions.split()
    declared = "\n".join(f"int {name}(int);" for name in names)
    calls = " + ".join(f"{name}(1)" for name in names)
    return {**sources, "start": f"{declared}\n{_RUN_TIME}{_ENTRY} {{ return {calls}; }}\n"}


# The program's units have fewer variables than the wrong sources, for which others stand beside them.
# MSVC lays out those without a value by their names: `extra` ahead of `mine`, `early` behind it.
WITNESSES = "int one(int v) { mine = v; return v * 5; }\nint two(int v) { return mine * 7 + v; }\n"
_AHEAD = """struct Pair { int a, b; };
Pair g_pair;
int of_pair(int v) { g_pair.a = v; return g_pair.b; }
"""
_BEHIND = """static int gap[2];
int g_pub_target;
int of_gap(int v) { gap[v & 1] = v; return gap[0] * 3 + g_pub_target; }
"""
BESIDE = started({
    "other": _AHEAD,
    "unit": f"struct Pair {{ int a, b; }};\nextern Pair g_pair;\nstatic int mine;\n{WITNESSES}"
    "int field(int v) { return g_pair.b * 9 + v; }\n",
    "front": "extern int g_pub_target;\nstatic int mine;\n"
    + WITNESSES.replace("one", "three").replace("two", "four")
    + "int target(int v) { return g_pub_target * 11 + v; }\n"
    "int aimed(int v) { g_pub_target = v; return v * 13; }\n",
    "back": _BEHIND,
}, "of_pair one two field three four target aimed of_gap")  # fmt: skip


def _with_array(size: int, is_vouched: bool) -> str:
    text = BESIDE["front"].replace("static int mine;", f"static int early[{size}];\nstatic int mine;")
    text = text.replace("return g_pub_target * 11", "return early[2] * 11")
    return text.replace("{ g_pub_target = v;", "{ early[2] = v;") if is_vouched else text


BESIDE_FAULTS = {
    "a `static` ahead of the known one for a field of another object's variable": (
        "unit", "field", BESIDE["unit"].replace("static int mine;", "static int extra;\nstatic int mine;")
        .replace("g_pair.b * 9", "extra * 9"),
    ),
    **{
        f"an element of a `static` array of {size} behind the known one for another object's variable{told}": (
            "front", "target", _with_array(size, bool(told)),
        ) for size in (2, 3) for told in ("", ", which another function does too")
    },
}  # fmt: skip

_CYCLE = """static int right_x;
static int wrong_y;
int f1(int v) { return right_x * 3 + v; }
int f2(int v) { right_x = v; return v * 5; }
int g1(int v) { return right_x * 7 + v; }
int g2(int v) { right_x = v * 9; return v; }
"""
_WIDE = """static int wide[4];
static int other;
int w1(int v) { return wide[1] * 3 + v; }
int w2(int v) { wide[1] = v; return v * 5; }
int x1(int v) { return wide[1] * 7 + wide[v & 3]; }
int x2(int v) { wide[v & 3] = v * 9; return v; }
"""
_TOLD = """int g_tab[4];
static int inside;
int t1(int v) { return g_tab[1] * 3 + v; }
int t2(int v) { g_tab[1] = v; return v * 5; }
int u1(int v) { return g_tab[1] * 7 + g_tab[v & 3]; }
"""
SHARED = started({"cycle": _CYCLE, "wide": _WIDE, "told": _TOLD}, "f1 f2 g1 g2 w1 w2 x1 x2 t1 t2 u1")


def swapped(source: str, names: str, old: str, new: str) -> str:
    """The source with another variable in some of its functions, each of which is one line."""
    heads = tuple(f"int {name}(" for name in names.split())
    lines = source.splitlines(keepends=True)
    return "".join(line.replace(old, new) if line.startswith(heads) else line for line in lines)


SHARED_FAULTS = {
    f"{what}, in `{name}`": (unit, name, swapped(source, names, old, new))
    for what, unit, source, names, old, new in (
        ("two functions that vouch for each other's wrong variable", "cycle", _CYCLE, "f1 f2",
         "right_x", "wrong_y"),
        ("two that do so for an element of an array", "wide", _WIDE, "w1 w2", "wide[1]", "other"),
        ("two that do so for an element of a public array", "told", _TOLD, "t1 t2", "g_tab[1]", "inside"),
    )
    for name in names.split()
}  # fmt: skip

# What a reference leads to behind its variable, and where a witness may put one.
_PAIR, _QUAD = "struct Pair { int a, b; };\n", "struct Quad { int a, b, c, d; };\n"
_LATER = WITNESSES.replace("one", "three").replace("two", "four")
_FIELD_BEHIND = f"""{_PAIR}extern Pair g_back_pair;
static int z_pad;
static int mine;
{_LATER}int target(int v) {{ return g_back_pair.b * 11 + v; }}
"""
_NAME_BEHIND = f"""extern int g_pub_target;
static int z_local[1];
static int mine;
{_LATER}int target(int v) {{ return z_local[0] * 5 + g_pub_target * 11 + v; }}
int again(int v) {{ return z_local[0] * 3 + g_pub_target * 17 + v; }}
"""
_FIELD_AHEAD = f"""{_QUAD}extern Quad g_quad;
static int mine;
{WITNESSES}int field1(int v) {{ return g_quad.c * 9 + v; }}
int field2(int v) {{ g_quad.c = v; return v * 13; }}
"""
_FAR_AHEAD = f"""{_PAIR}extern Pair g_pair;
int g_unit_pub;
static int mine;
int one(int v) {{ g_unit_pub = v; mine = v; return v * 5; }}
int two(int v) {{ return g_unit_pub + mine * 7 + v; }}
int field1(int v) {{ return g_pair.b * 9 + v; }}
int field2(int v) {{ g_pair.b = v; return v * 13; }}
"""
_CONTESTED = """static int right_x;
static int other_z;
int f1(int v) { return right_x * 3 + v; }
int f2(int v) { right_x = v; return v * 5; }
int g1(int v) { return right_x * 7 + v; }
int g2(int v) { right_x = v * 9; return v; }
int h1(int v) { return other_z * 11 + v; }
"""
PUBLIC_BEHIND = "int g_pub_target;\nint of_back(int v) { g_pub_target = v; return g_pub_target * 3; }\n"


def changed(source: str, *changes: tuple[str, str]) -> str:
    for old, new in changes:
        if old not in source:
            raise ValueError(f"not in the unit: {old}")
        source = source.replace(old, new)
    return source


# {what is wrong: (the program, its unit, the functions that are wrong, the unit's wrong source)}
REACH = {
    "an element behind a `static` array for a field of the next object's variable": (
        started({
            "front": _FIELD_BEHIND,
            "back": f"{_PAIR}Pair g_back_pair;\n"
            "int of_back(int v) { g_back_pair.a = v; return g_back_pair.b; }\n",
        }, "three four target of_back"), "front", "target",
        changed(_FIELD_BEHIND, ("int z_pad", "int early[1]"), ("g_back_pair.b *", "early[2] *")),
    ),
    "the same for a public variable, beside a reference to the array itself": (
        started({"front": _NAME_BEHIND, "back": PUBLIC_BEHIND}, "three four target again of_back"),
        "front", "target again",
        changed(_NAME_BEHIND, ("z_local", "early"), ("g_pub_target *", "early[1] *")),
    ),
    "a section that would be longer than the compiled one": (
        started({
            "other": f"{_QUAD}Quad g_quad;\nint of_quad(int v) {{ g_quad.a = v; return g_quad.d; }}\n",
            "unit": _FIELD_AHEAD,
        }, "of_quad one two field1 field2"), "unit", "field1 field2",
        changed(_FIELD_AHEAD, ("static int mine", "static int extra[2];\nstatic int mine"),
                 ("g_quad.c", "extra[1]")),
    ),
    "a section with another object's variable in it": (
        started({
            "other": _AHEAD, "between": "int g_o3;\nint of_o3(int v) { g_o3 = v; return g_o3 + 1; }\n",
            "unit": _FAR_AHEAD,
        }, "of_pair of_o3 one two field1 field2"), "unit", "field1 field2",
        changed(_FAR_AHEAD, ("static int mine", "static int extra;\nstatic int mine"), ("g_pair.b", "extra")),
    ),
    "two that vouch for each other where a third one contradicts the right variable": (
        started({"cycle": _CONTESTED}, "f1 f2 g1 g2 h1"), "cycle", "f1 f2",
        changed(swapped(_CONTESTED, "f1 f2", "right_x", "wrong_y"), ("int other_z", "int wrong_y"),
                 ("other_z", "right_x")),
    ),
}  # fmt: skip
# Right functions that the same rules must leave alone: variables of objects without a public one, which
# only the link order tells apart from those beside them, and a loop to the end of a known array.
_LOOPED = """static int row[4];
int put(int v) { row[v & 3] = v; return v * 5; }
int sum(int v) { for (int* one = row; one < row + 4; ++one) v += *one * 3; return v; }
"""
LOOPED = started({"loop": _LOOPED, "back": PUBLIC_BEHIND}, "put sum of_back")
KEPT = ((BESIDE, "unit", "one two"), (BESIDE, "front", "three four"), (LOOPED, "loop", "sum"))

_CALLEES = f"int helper(int v) {LONG % (3, 5)}int inner(int v) {LONG % (4, 9)}" + (
    f"int outer(int v) {{ int n = inner(v); {_LOOP % 7}return n; }}\n"
    'extern "C" int state = 0;\n'
    "int of_state(int v) { state += v; return state; }\n"
)
_CALLER = """int helper(int v);
int outer(int v);
extern "C" int state;
int calls(int k) { return helper(k) + 1; }
int leads(int k) { return outer(k) + 2; }
int reads(int k) { return state * 13 + k; }
"""
NAMED = started({"callees": _CALLEES, "caller": _CALLER}, "of_state calls leads reads")
NAMED_FAULTS = {
    "a `static` function with the name of another file's": (
        "caller", "calls", _CALLER.replace("int helper(int v);\n", f"static int helper(int v) {LONG % (8, 3)}"),
    ),
    "a `static` function that calls one with the name of another file's": (
        "caller", "leads", _CALLER.replace(
            "int outer(int v);\n", f"static int inner(int v) {LONG % (8, 3)}"
            f"static int outer(int v) {{ int n = inner(v); {_LOOP % 7}return n; }}\n"
        ),
    ),
    "a `static` variable with the name of another file's": (
        "caller", "reads", _CALLER.replace('extern "C" int state;', "static int state;"),
    ),
}  # fmt: skip


def use_symbols(root: Path) -> None:
    """Puts a `symbols.txt` in the place of the program's map. It names no objects."""
    path = root / "build/shapes.map"
    rows = [
        f"{one.name} = {one.section.partition('$')[0]}:0x{one.va:08X}; // "
        + (f"type:function size:0x{one.size:X}" if one.kind == "func" else "type:object size:0x4")
        for one in parse_map(path.read_bytes(), path.name).symbols if not one.name.startswith("__except")
    ]  # fmt: skip
    path.unlink()
    path.with_name(SYMBOLS).write_text("\n".join(rows) + "\n", encoding="ascii")


def _check_layout(units: MsvcUnitCompiler) -> None:
    """The first faults are none unless their variables lie where another object's do."""
    for unit, _, source in BESIDE_FAULTS.values():
        one, other = ("extra", "mine") if unit == "unit" else ("mine", "early")
        made = units.compile(f"src/{unit}.cpp", source.encode()).needed()
        at = {symbol.name: symbol.offset for symbol in made.symbols}
        if at[f"_{one}"] > at[f"_{other}"]:
            raise ValueError(f"the compiler puts `{other}` ahead of `{one}` in {unit}.cpp")


def verifies(units: MsvcUnitCompiler, unit: str, name: str, source: str) -> bool:
    try:
        return units.verify(f"src/{unit}.cpp", f"?{name}@@YIHH@Z", source.encode()).verified
    except FormatError:
        return False
    except CompileError as error:
        raise ValueError(f"a plant does not compile: {error}") from error


# Even their right bodies read outside the variable that they start in, or hand on an address there: whatever is
# linked behind it, nothing shows that they are right.
_LEAVING = frozenset("before_first copy_over idx_ge10_in_walk start_neg_in_walk give_far sub_behind wash_byte".split())


def cases_of(
    root: Path, sources: Sources, wrong: Mapping[str, tuple[str, str, str]], how: str = ""
) -> tuple[Cases, Cases]:
    """(faults that were taken, right functions that were taken)"""
    units = MsvcUnitCompiler(read_layout(root))
    if sources is BESIDE:
        _check_layout(units)
    faults, controls = {}, {}
    for what, (unit, name, source) in wrong.items():
        if source == sources[unit]:
            raise ValueError(f"{what}: nothing is wrong in it")
        faults[what + how] = verifies(units, unit, name, source)
        found, note = (faults, ", as it was linked") if name in _LEAVING else (controls, "")
        found[f"`{name}` of {unit}.cpp{how}{note}"] = verifies(units, unit, name, sources[unit])
    return faults, controls


def _reach_cases(root: Path) -> tuple[Cases, Cases]:
    found = []
    for number, (what, (sources, unit, names, source)) in enumerate(REACH.items()):
        build_project(root / f"r{number}", sources)
        wrong = {f"{what}, in `{name}`": (unit, name, source) for name in names.split()}
        found.append(cases_of(root / f"r{number}", sources, wrong, f", in program {number}"))
    build_project(root / "loop", LOOPED)
    kept = {}
    for sources, unit, names in KEPT:
        units = MsvcUnitCompiler(read_layout(root / ("beside" if sources is BESIDE else "loop")))
        for name in names.split():
            kept[f"`{name}` of {unit}.cpp"] = verifies(units, unit, name, sources[unit])
    return joined([*found, ({}, kept)])


def joined(found: list[tuple[Cases, Cases]]) -> tuple[Cases, Cases]:
    faults = {what: is_taken for some, _ in found for what, is_taken in some.items()}
    return faults, {what: is_taken for _, some in found for what, is_taken in some.items()}


def alias_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    found = []
    for name, sources, wrong in (
        ("beside", BESIDE, BESIDE_FAULTS), ("shared", SHARED, SHARED_FAULTS), ("named", NAMED, NAMED_FAULTS),
    ):  # fmt: skip
        build_project(root / name, sources)
        found.append(cases_of(root / name, sources, wrong))
    use_symbols(root / "named")
    found.append(cases_of(root / "named", NAMED, NAMED_FAULTS, ", by a symbols.txt"))
    found.append(_reach_cases(root))
    return joined(found)
