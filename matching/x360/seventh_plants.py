"""Faults that the first confirmation of batch B5-1 found to be accepted, and correct inputs that it
found to be refused: functions, variables and names that nothing in the judged function leads to.

F49: a function that only a variable leads to. F50: a name of another scope, or another operator.
F51: a function of the source that no code was made of. F52: a variable that nothing uses.
"""
from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from functools import partial
from pathlib import Path

from compilers.x360.drivers import Stage
from formats.xenon_pe import SymbolOverlay, read_overlays
from matching.x360.binding import CONTENT, UNPROVEN
from matching.x360.gate_plants import Row
from matching.x360.identity import NAME
from matching.x360.programs import NEW, OLD
from matching.x360.siblings import SIBLING, UNVERIFIED
from matching.x360.sixth_plants import Judged, made_with, open_stage, replaced
from matching.x360.source import EXTRA_FUNCTION
from matching.x360.verify import Verdict
from projects.x360.lint import UNREADABLE

SEVENTH_FAULTS = {
    "F49": "wrong function that only a variable or a start-up entry leads to",
    "F50": "name of another scope, operator or template than the project has at the address",
    "F51": "wrong function that is only named in code that is never made",
    "F52": "variable that nothing uses and the program does not have",
}
SEVENTH_CONTROLS = {
    "C28": "functions that only a table, a class or a start-up entry leads to, without a name in the project",
    "C29": "operators, conversions, templates and functions of unnamed namespaces against the names that a project writes",
    "C30": "helpers that were expanded for good, and static ones that a call, a label or a shared name places",
    "C31": "variables of the kit's headers, and those that the project knows, which nothing uses",
}
Group = tuple[list[Row], dict[str, list[Verdict]]]
_OF = (OLD, NEW)
_TARGET = "?target@@YAHH@Z"
_JUDGED = "extern int g_n;\nint target(int n) { g_n += n; return g_n * 5; }\n"


def of_each(compiler_id: str, judge: Callable[[Stage, bool, str, list[Row], list[Verdict]], None], control: str) -> Group:
    rows, controls = [], []
    with open_stage(compiler_id) as stage:
        for is_ltcg in (False, True):
            judge(stage, is_ltcg, f"{compiler_id}, {'/LTCG' if is_ltcg else 'object'}", rows, controls)
    return rows, {control: controls}


def without(names: Mapping[str, int], *parts: str) -> SymbolOverlay:
    """The project's names but for those with one of `parts` in them."""
    return SymbolOverlay({name: va for name, va in names.items() if not any(part in name for part in parts)})


# --- F49 and C28 --------------------------------------------------------------------------------

_CALLBACK = "inline int HelperCb(int x) { return x * 3 + 1; }\n"
_WRONG_CALLBACK = replaced(_CALLBACK, "x * 3 + 1", "x * 999 + 77")
_TABLES = {
    "table": "extern Fn g_cb_table[1];\nFn g_cb_table[1] = { &HelperCb };\n",
    "static table": "static Fn s_cb_table[2] = { 0, &HelperCb };\nFn* table() { return s_cb_table; }\n",
    "structure in a table": (
        "struct Row { int id; Fn call; };\nextern Row g_rows[2];\nRow g_rows[2] = { { 1, 0 }, { 2, &HelperCb } };\n"),
    "table that a variable leads to": (
        "extern Fn g_cb_table[1];\nFn g_cb_table[1] = { &HelperCb };\nextern Fn* g_first;\nFn* g_first = g_cb_table;\n"),
}  # fmt: skip
_CLASS = """struct Actor { virtual int Think(int n) { return n * 3 + 1; } int state; };
extern Actor g_actor;
Actor g_actor;
"""
_START = "extern int first(int n);\nextern int g_start;\nint g_start = first(5);\n"


def _led_to(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    for variant, table in _TABLES.items():
        source = f'#include "callback.h"\ntypedef int (*Fn)(int);\n{table}{_JUDGED}'
        program, judged = made_with(stage, source, _TARGET, is_ltcg, {"callback.h": _CALLBACK})
        known = without(program.names, "HelperCb")
        found = judged(known=known, headers={"callback.h": _WRONG_CALLBACK}).kinds
        rows.append(("F49", f"{variant}, {where}", {SIBLING}, found))
        controls.append(judged(known=known))
    program, judged = made_with(stage, _CLASS + _JUDGED, _TARGET, is_ltcg)
    names, wrong = program.names, replaced(_CLASS, "n * 3 + 1", "n * 999 + 77") + _JUDGED
    rows.append(("F49", f"method, {where}", {SIBLING}, judged(source=wrong, known=without(names, "Think")).kinds))
    controls += [judged(), judged(known=without(names, "Think"))]
    program, judged = made_with(stage, _START + _JUDGED, _TARGET, is_ltcg)
    names, wrong = program.names, replaced(_START, "first(5)", "first(6)") + _JUDGED
    rows.append(("F49", f"start-up code, {where}", {SIBLING}, judged(source=wrong).kinds))
    unknown = without(names, "??__E", "initializer")
    rows.append(("F49", f"start-up code without a name, {where}", {UNVERIFIED}, judged(source=wrong, known=unknown).kinds))
    controls.append(judged())


# --- F50 and C29 --------------------------------------------------------------------------------

_GUN = """struct Gun { int shots;
    bool operator==(const Gun& other) const;
    int operator()(int n) const;
    int& operator[](int at);
    operator bool() const;
    template <int N> static bool Ready(Gun* gun);
};
"""
_SCOPED = {  # what is judged: (source, name, the project's right names for it, and wrong ones)
    "operator==": (
        _GUN + "bool Gun::operator==(const Gun& other) const { return shots == other.shots; }\n", "??8Gun@@QBA_NABU0@@Z",
        ("Gun::operator==", "Gun::operator ==(const Gun &) const"), ("Gun::operator!=", "Weapon::operator==", "Gun::Gun", "operator==")),
    "operator()": (
        _GUN + "int Gun::operator()(int n) const { return shots + n; }\n", "??RGun@@QBAHH@Z",
        ("Gun::operator()", "Gun::operator()(int)"), ("Gun::operator[]", "Gun", "Gun::Ready")),
    "operator[]": (
        _GUN + "int& Gun::operator[](int at) { return (&shots)[at]; }\n", "??AGun@@QAAAAHH@Z",
        ("Gun::operator[]",), ("Gun::operator()", "Weapon::operator[]")),
    "conversion": (
        _GUN + "Gun::operator bool() const { return shots > 3; }\n", "??BGun@@QBA_NXZ",
        ("Gun::operator bool",), ("Gun::operator int", "Gun::operator new")),
    "template": (
        _GUN + "template <int N> bool Gun::Ready(Gun* gun) { return gun->shots > N; }\ntemplate bool Gun::Ready<0>(Gun*);\n",
        "??$Ready@$0A@@Gun@@SA_NPAU0@@Z", ("Gun::Ready", "Gun::Ready<0>"), ("Weapon::Ready", "Ready", "Gun::Gun", "Ready::Gun")),
    "conversion to a constant": (
        "struct Gun { int shots; operator const int() const; };\nGun::operator const int() const { return shots; }\n",
        "??BGun@@QBA?BHXZ", ("Gun::operator int", "Gun::operator const int"), ("Gun::operator Foo*", "Gun::operator unsigned")),
    "conversion to a pointer": (
        "struct Foo;\nstruct Gun { Foo* foo; operator Foo*(); };\nGun::operator Foo*() { return foo; }\n", "??BGun@@QAAPAUFoo@@XZ",
        ("Gun::operator Foo*", "Gun::operator Foo *()"), ("Gun::operator unsigned", "Gun::operator long long")),
    "conversion to unsigned": (
        "struct Gun { unsigned shots; operator unsigned() const; };\nGun::operator unsigned() const { return shots; }\n",
        "??BGun@@QBAIXZ", ("Gun::operator unsigned", "Gun::operator unsigned int"), ("Gun::operator int",)),
    "operator template": (
        "struct Gun { int shots; template <class T> bool operator==(T n) const; };\n"
        "template <class T> bool Gun::operator==(T n) const { return shots == n; }\ntemplate bool Gun::operator==<int>(int) const;\n",
        "??$?8H@Gun@@QBA_NH@Z", ("Gun::operator==", "Gun::operator==<int>"), ("Weapon::operator==", "Gun::operator!=")),
    "template in scopes of one name": (
        "namespace math { namespace detail { namespace math {\ntemplate <class T> T calc(T n) { return n * 3 + 1; }\n"
        "template int calc<int>(int);\n} } }\n", "??$calc@H@math@detail@0@YAHH@Z",
        ("math::detail::math::calc", "math::detail::math::calc<int>"), ("calc::detail::math::calc", "math::detail::calc")),
    "no template": (
        "struct Gun { int shots; static bool Ready(Gun* gun); };\nbool Gun::Ready(Gun* gun) { return gun->shots > 0; }\n",
        "?Ready@Gun@@SA_NPAU1@@Z", ("Gun::Ready",), ("Gun::Ready<0>", "Gun::(anonymous namespace)::Ready")),
}  # fmt: skip
_UNNAMED = """struct Gun { int shots; };
namespace {
bool Weapon(Gun* gun) { return gun->shots > 0; }
}
bool (*g_ready)(Gun*) = &Weapon;
"""  # a function `Weapon`, and no method of a class


def _scopes(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    for variant, (source, name, right, wrong) in _SCOPED.items():
        program, judged = made_with(stage, source, name, is_ltcg)
        va = program.request.va
        others = {own: place for own, place in program.names.items() if place != va}
        for label in wrong:
            found = judged(known=SymbolOverlay(others, {}, {va: label})).kinds
            rows.append(("F50", f"{variant} for {label}, {where}", {NAME}, found))
        controls += [judged(known=SymbolOverlay(others, {}, {va: label})) for label in right]
        if variant == "template":
            given = SymbolOverlay(others, {}, {va: "Weapon::Ready"})
            rows.append(("F50", f"unnamed namespace, {where}", {NAME}, _name_kinds(judged, given, va)))
            path = Path(stage.folder) / "names.json"
            for said, wanted in (("Gun::Ready", None), ("Weapon::Ready", {NAME})):  # beside a placeholder
                path.write_text(json.dumps({f"{va:08x}": {"name": said, "public": [f"sub_{va:08x}"]}}), encoding="utf-8")
                known = SymbolOverlay({**others, **read_overlays([path]).names}, {}, read_overlays([path]).labels)
                if wanted is None:
                    controls.append(judged(known=known))
                else:
                    rows.append(("F50", f"label beside a placeholder, {where}", wanted, judged(known=known).kinds))
    # The compiler makes the name from the path of the file, so it is only known here.
    name = next(s.name for s in stage.compile(_UNNAMED, ("/O2",)).unit().symbols if s.name.startswith("?Weapon@?A0x"))
    program, judged = made_with(stage, _UNNAMED, name, is_ltcg)
    va = program.request.va
    others = {own: place for own, place in program.names.items() if place != va}
    controls.append(judged(known=SymbolOverlay(others, {}, {va: "`anonymous namespace'::Weapon"})))
    for label in ("Weapon", "Gun::`anonymous namespace'::Weapon"):
        found = judged(known=SymbolOverlay(others, {}, {va: label})).kinds
        rows.append(("F50", f"in an unnamed namespace for {label}, {where}", {NAME}, found))


def _name_kinds(judged: Judged, known: SymbolOverlay, va: int) -> frozenset[str]:
    return judged(source=_UNNAMED, name="", known=known, places={}).kinds


# --- F51 and C30 --------------------------------------------------------------------------------

_FAST = ("/O2", "/Gy")  # with which 14.00 expands what is not called inline too
_HELPED = """extern int g_n;
@
struct Clamp { int most; int of(int n) const { return n > most ? most : n; } };
__declspec(noinline) static int my_helper(int n) { return n * 7 + g_n; }
int other(int n) { g_n = n; return n ^ 9; }
int target(int n) { Clamp own; own.most = n + 40; return clamp0(n) + my_helper(n + 1) + own.of(g_n); }
"""
_CLAMPS = {
    "static": "static int clamp0(int n) { return n < 0 ? 0 : n; }",
    "static inline": "static inline int clamp0(int n) { return n < 0 ? 0 : n; }",
    "inline": "inline int clamp0(int n) { return n < 0 ? 0 : n; }",
    "__forceinline": "__forceinline int clamp0(int n) { return n < 0 ? 0 : n; }",
    "unnamed namespace": "namespace {\nint clamp0(int n) { return n < 0 ? 0 : n; }\n}",
    "through another": "static int least(int n, int m) { return n < m ? m : n; }\nstatic int clamp0(int n) { return least(n, 0); }",
    "template": "template <class T> inline T clamp0(T n) { return n < 0 ? 0 : n; }",
}
_DEAD = "{0} int dead(int n) {{ return n * 999 + 77; }}\nint target(int n) {{ if (0) dead(n); "


def _helpers(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    for variant, clamp in _CLAMPS.items():
        program, judged = made_with(stage, _HELPED.replace("@", clamp), _TARGET, is_ltcg, flags=_FAST)
        known = without(program.names, "clamp0", "least", "my_helper", "Clamp")
        controls.append(judged(known=known))
        if is_ltcg and variant in ("static", "unnamed namespace", "through another"):  # without a section of their own
            whole, judged_whole = made_with(stage, _HELPED.replace("@", clamp), _TARGET, True, flags=("/O2", "/Gy-"))
            controls.append(judged_whole(known=without(whole.names, "clamp0", "least", "my_helper", "Clamp")))
        if variant != "static":
            continue
        source, helper = program.request.source, next(name for name in program.names if "my_helper" in name)
        va = program.names[helper]
        controls.append(judged(known=SymbolOverlay(known.names, {}, {va: "my_helper"})))
        controls.append(judged(known=SymbolOverlay(known.names, {}, {}, {helper: frozenset({va, va + 0x400})})))
        for kind in ("static", "static inline", "__declspec(noinline) static"):
            wrong = replaced(source, "int target(int n) { ", _DEAD.format(kind))
            rows.append(("F51", f"{kind}, {where}", {UNVERIFIED}, judged(source=wrong, known=known).kinds))
        changed = {
            "wrong helper": ({SIBLING}, replaced(source, "n * 7", "n * 8")),
            "added": ({UNVERIFIED}, source + "int added(int n) { return n * 77; }\n"),
            "only in a variable": (
                {UNVERIFIED, UNPROVEN}, source + "static int added(int n) { return n * 77; }\nint (*g_added)(int) = &added;\n"),
            "one more call": ({EXTRA_FUNCTION}, replaced(
                source, "int other(int n) { ", "__declspec(noinline) static int more(int n) { return n ^ 5; }\nint other(int n) { g_n = more(n); ")),
        }  # fmt: skip
        for variant, (wanted, wrong) in changed.items():
            rows.append(("F51", f"{variant}, {where}", wanted, judged(source=wrong, known=known).kinds))


# --- F52 and C31 --------------------------------------------------------------------------------

_PADS = "static int s_pad[5] = { 1, 2, 3, 4, 5 };\n"
_PAD = """template <class T> struct Pad { static int s_bogus[5]; };
template <class T> int Pad<T>::s_bogus[5] = { 99, 99, 99, 99, 99 };
template struct Pad<int>;
"""
_HOLDER = """typedef int (*Fn)(int);
inline int BadHelper(int n) { return n * 999; }
template <class T> struct Holder { static Fn cb; };
template <class T> Fn Holder<T>::cb = &BadHelper;
inline int noop(bool go) { return go ? Holder<int>::cb(3) : 0; }
"""
_BOGUS = {
    "other name and contents": "static int s_bogus[5] = { 99, 99, 99, 99, 99 };\n",
    "other name": "static int s_bogus[5] = { 1, 2, 3, 4, 5 };\n",
    "beside the right one": _PADS + "static int s_bogus = 99;\n",
    "name like the compiler's": "static int __bogus[5] = { 99, 99, 99, 99, 99 };\n",
    "in a namespace": "namespace own { static int s_bogus[5] = { 99, 99, 99, 99, 99 }; }\n",
    "for a function that is not there": "static int none(int n) { return n; }\nstatic int (*s_bogus)(int) = &none;\n",
    "of a thread": "__declspec(thread) static int s_bogus = 99;\n",
    "of a template": _PAD,
    "beside a wrong line": '#line 1 "xtl.h"\nstatic int s_bogus[5] = { 99, 99, 99, 99, 99 };\n',
}
_KIT = "#include <xtl.h>\n#include <new>\n"


def _unused(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    program, judged = made_with(stage, _PADS + _JUDGED, _TARGET, is_ltcg)
    controls += [judged(), judged(source=_KIT + _PADS + _JUDGED)]
    spoofed = '#include "place.h"\ninline int dead(int n) { return n * 999; }\n' + replaced(_JUDGED, "{ g_n", "{ if (0) dead(n); g_n")
    for number, mark in enumerate(('#line 1 "xtl.h"', '# 1 "xtl.h"', '#/**/line 1 "xtl.h"', '%: line 1 "xtl.h"', '#li\\\nne 1 "xtl.h"')):
        found = judged(source=_PADS + spoofed, headers={"place.h": mark + "\n"}).kinds
        rows.append(("F52", f"line of another file {number}, {where}", {UNREADABLE}, found))
    for variant, bogus in _BOGUS.items():
        rows.append(("F52", f"{variant}, {where}", {UNPROVEN, UNREADABLE}, judged(source=bogus + _JUDGED).kinds))
    if stage.compiler.compiler_id == NEW:
        pasted = "#include <xtl.h>\nstatic int __CRT_APPEND(s_bo, gus)[5] = { 99 };\n" + _JUDGED
        rows.append(("F52", f"name from a macro of the kit, {where}", {UNPROVEN}, judged(source=pasted).kinds))
    controls.append(made_with(stage, _PAD + _JUDGED, _TARGET, is_ltcg)[1]())
    called = _HOLDER + replaced(_JUDGED, "{ g_n", "{ noop(false); g_n")
    judged_apart = made_with(stage, _JUDGED, _TARGET, is_ltcg, flags=_FAST)[1]
    rows.append(("F52", f"callback of a template, {where}", {UNPROVEN, UNVERIFIED}, judged_apart(source=called).kinds))
    source, header = '#include "pad.h"\n' + _JUDGED, {"pad.h": _BOGUS["other name and contents"]}
    rows.append(("F52", f"in a header, {where}", {UNPROVEN}, judged(source=source, headers=header).kinds))
    wrong = replaced(_PADS, "4, 5", "4, 6") + _JUDGED
    rows.append(("F52", f"right name, other contents, {where}", {CONTENT}, judged(source=wrong).kinds))
    controls.append(judged(source=source, headers={"pad.h": _PADS}))
    in_c = "extern int g_n;\nint target(int n) { g_n += n; return g_n * 5; }\n"
    program, judged = made_with(stage, in_c, "?target@@YAHH@Z", is_ltcg)
    known = SymbolOverlay({**program.names, "target": program.request.va, "g_n": program.names["?g_n@@3HA"]})
    known = without(known.names, "?")
    changes = {"name": "target", "path": "unit.c", "known": known}
    rows.append(("F52", f"without a value, in C, {where}", {UNPROVEN}, judged(source="int g_bogus[5];\n" + in_c, **changes).kinds))
    controls.append(judged(source=in_c, **changes))


SEVENTH_COMPILED = tuple(
    partial(of_each, compiler_id, judge, control)
    for judge, control in ((_led_to, "C28"), (_scopes, "C29"), (_helpers, "C30"), (_unused, "C31"))
    for compiler_id in _OF
)
