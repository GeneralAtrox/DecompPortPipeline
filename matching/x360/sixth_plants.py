"""Faults that batch B5-1 found to be accepted by the Xbox 360 verifier, and correct inputs beside
them: names that are not the function's, and functions and variables beside the one that is judged.

F42: a decorated name that the project contradicts. F43: another function of the source that is not
the program's. F44: a variable at another distance from the one before it than the project says.
F45: a constant that is reached from another one, in the pool that the linker of 16.00 makes.
"""
from __future__ import annotations

import dataclasses
from collections.abc import Callable, Mapping
from functools import partial

from compilers.x360.drivers import Stage, find_compiler, staged
from formats.xenon_pe import SymbolOverlay
from matching.multi_ver import CompilerUnavailable
from matching.x360.binding import ADDRESS, ANCHOR, CONTENT, UNPROVEN
from matching.x360.gate_plants import Row
from matching.x360.identity import NAME
from matching.x360.programs import NEW, OLD, Program, Recipe, build
from matching.x360.siblings import SIBLING, UNVERIFIED
from matching.x360.source import check_source
from matching.x360.verify import Verdict

SIXTH_FAULTS = {
    "F42": "decorated name that the project has another one for, or another address",
    "F43": "wrong function beside the judged one, or one that nobody knows the address of",
    "F44": "variable reached from the one before it, where the project has another distance, name or contents",
    "F45": "wrong constant that is reached from another one",
}
SIXTH_CONTROLS = {
    "C22": "names that the project confirms, and addresses that it has only a placeholder or nothing for",
    "C23": "functions beside the judged one: by name, by a call to them, and expanded for good",
    "C24": "variables and constants at another distance than in the original, all of them known",
}
Judged = Callable[..., Verdict]
_OF = (OLD, NEW)
_BEFORE = "int before_main(int count) { return count * 3; }\n"
_FLAGS = {OLD: ("/O1", "/Ob1"), NEW: ("/O2", "/Gy")}


def replaced(source: str, old: str, new: str) -> str:
    assert old in source, old
    return source.replace(old, new)


def judge(stage: Stage, program: Program, **changes) -> Verdict:
    return check_source(stage, dataclasses.replace(program.request, **changes))


def outcome(stage: Stage, program: Program, **changes) -> frozenset[str]:
    """The kinds of problem of a request, or that it makes no sense."""
    try:
        return judge(stage, program, **changes).kinds
    except ValueError:
        return frozenset({"ValueError"})


def made_with(
    stage: Stage, source: str, name: str, is_ltcg: bool, headers: Mapping[str, str] = {},
    flags: tuple[str, ...] = (), **more,
) -> tuple[Program, Judged]:  # fmt: skip
    compiler_id = stage.compiler.compiler_id
    recipe = Recipe(compiler_id, source, name, flags or _FLAGS[compiler_id], headers, is_ltcg, _BEFORE, **more)
    program = build(stage, recipe)
    return program, partial(judge, stage, program)


def open_stage(compiler_id: str):
    compiler, reason = find_compiler(compiler_id)
    if compiler is None:
        raise CompilerUnavailable(f"{compiler_id}: {reason}")
    return staged(compiler)


# --- F42 and C22 --------------------------------------------------------------------------------

_WEAPON = """struct Weapon { int shots; float wait;
@:
    bool Ready();
};
"""
_READY = '#include "weapon.h"\nextern float g_time;\nbool Weapon::Ready() { return shots > 0 && g_time > wait; }\n'
_PROTECTED, _PUBLIC = "?Ready@Weapon@@IAA_NXZ", "?Ready@Weapon@@QAA_NXZ"


def _names(compiler_id: str) -> tuple[list[Row], dict[str, list[Verdict]]]:
    rows, controls = [], []
    protected, public = ({"weapon.h": _WEAPON.replace("@", word)} for word in ("protected", "public"))
    with open_stage(compiler_id) as stage:
        for is_ltcg in (False, True):
            where = f"{compiler_id}, {'/LTCG' if is_ltcg else 'object'}"
            program, judged = made_with(stage, _READY, _PROTECTED, is_ltcg, protected)
            va = program.request.va
            others = {name: place for name, place in program.names.items() if place != va}
            wrong = {
                "protected, not public": (SymbolOverlay(program.names), _PUBLIC, public),
                "other parameters": (SymbolOverlay({**others, "?Ready@Weapon@@IAA_NH@Z": va}), _PROTECTED, protected),
                "elsewhere": (SymbolOverlay({**others, _PROTECTED: va + 0x40}), _PROTECTED, protected),
                "other name in the source": (SymbolOverlay(others, {}, {va: "Weapon::Empty"}), _PROTECTED, protected),
                "at two other places": (
                    SymbolOverlay(others, {}, {}, {_PROTECTED: frozenset({va + 0x40, va + 0x80})}), _PROTECTED, protected),
            }  # fmt: skip
            for variant, (known, name, headers) in wrong.items():
                found = judged(known=known, name=name, headers=headers).kinds
                rows.append(("F42", f"{variant}, {where}", {NAME}, found))
            fooled = {"name": _PUBLIC, "headers": public, "places": {_PUBLIC: (va, 0)}}
            for variant, known in (("name", {va: ""}), ("label", {va: "Weapon::Empty"})):
                known = SymbolOverlay(program.names if variant == "name" else others, {}, known)
                found = outcome(stage, program, known=known, **fooled)
                rows.append(("F42", f"given by hand against a {variant} of the project, {where}", {"ValueError"}, found))
            known = SymbolOverlay({**others, "funcAdd": va})
            rows.append(("F42", f"real name that starts like a placeholder, {where}", {NAME}, judged(known=known).kinds))
            right = (
                SymbolOverlay(program.names),
                SymbolOverlay({**others, _PROTECTED: va, "?Ready@Other@@QAA_NXZ": va}),  # folded into one
                SymbolOverlay({**others, f"sub_{va:08x}": va}),
                SymbolOverlay({**others, f"fn_{va:08X}": va}),
                SymbolOverlay(others),
                SymbolOverlay(others, {}, {va: "Weapon::Ready"}),
                SymbolOverlay(others, {}, {va: f"sub_{va:08x}"}),
            )
            controls += [judged(known=known) for known in right]
    return rows, {"C22": controls}


# --- F43 and C23 --------------------------------------------------------------------------------

_GOAL = """struct Goal {
    unsigned worst, least;
    bool TestPass(unsigned place, unsigned downs) const;
    __declspec(noinline) unsigned Score(unsigned place) const { return place * least + 7; }
    unsigned Twice(unsigned place) const { return place * 2 + least; }
};
"""
_EVENT = """#include "goal.h"
extern int g_first, g_second;
__declspec(noinline) bool Goal::TestPass(unsigned place, unsigned downs) const { return place <= worst && downs >= least; }
int first(int n) { g_first += n; return g_first; }
int Status(const Goal* goals, unsigned place, unsigned downs)
{
    g_second = place;
    for (int at = 0; at < 3; ++at)
        if (goals[at].TestPass(place, downs)) return 3 - at + goals[at].Score(downs) + goals[at].Twice(place);
    return 0;
}
"""
_STATUS, _TEST = "?Status@@YAHPBUGoal@@II@Z", "?TestPass@Goal@@QBA_NII@Z"
_FIRST = "?first@@YAHH@Z"
_SCORE, _TWICE = "?Score@Goal@@QBAII@Z", "?Twice@Goal@@QBAII@Z"


def _siblings(compiler_id: str) -> tuple[list[Row], dict[str, list[Verdict]]]:
    rows, controls = [], []
    header = {"goal.h": _GOAL}
    with open_stage(compiler_id) as stage:
        for is_ltcg in (False, True):
            where = f"{compiler_id}, {'/LTCG' if is_ltcg else 'object'}"
            program, judged = made_with(stage, _EVENT, _STATUS, is_ltcg, header)
            unknown = SymbolOverlay({n: va for n, va in program.names.items() if n not in (_SCORE, _TWICE)})
            nameless = SymbolOverlay({n: va for n, va in program.names.items() if n != _TEST})
            no_globals = SymbolOverlay({n: va for n, va in program.names.items() if "@@3HA" not in n})
            unnamed = SymbolOverlay({n: va for n, va in program.names.items() if n not in (_TEST, _FIRST)})
            changed = {
                "place < worst": ({SIBLING}, {"source": replaced(_EVENT, "place <= worst", "place < worst")}),
                "not called": ({SIBLING}, {"source": replaced(_EVENT, "g_first += n;", "g_first -= n;")}),
                "in a header": ({SIBLING}, {"headers": {"goal.h": replaced(_GOAL, "least + 7", "least + 8")}}),
                "in a header, only called": (
                    {SIBLING}, {"headers": {"goal.h": replaced(_GOAL, "least + 7", "least + 8")}, "known": unknown}),
                "nobody knows it": ({UNVERIFIED}, {
                    "source": _EVENT + "int added(int n) { return n * 77 + g_first; }\n"}),
                "at another address": ({SIBLING}, {"known": unnamed, "places": {_TEST: (program.names[_FIRST], 0)}}),
                "one name for two variables": ({ADDRESS}, {
                    "source": replaced(_EVENT, "g_second = place", "g_first = place"), "known": no_globals}),
            }  # fmt: skip
            for variant, (wanted, changes) in changed.items():
                rows.append(("F43", f"{variant}, {where}", wanted, judged(**changes).kinds))
            place = {_TEST: (program.names[_TEST], 0)}
            controls += [judged(), judged(known=unknown), judged(known=no_globals), judged(known=nameless, places=place)]
    return rows, {"C23": controls}


# --- F44, F45 and C24 ---------------------------------------------------------------------------

_STEP = """extern "C" unsigned tick(); extern "C" void go(int, int); extern bool g_ext; extern float g_slow;
static float s_rem = 2.5f; static unsigned s_last = 7;
@static bool s_flag = true; static int s_count = 3; static int s_most = 5;
int step(float scale, int n)
{
    unsigned now = tick(); int gone = now - s_last;
    s_last = now; s_rem += (float)gone * scale;
    if (g_ext) { s_count += n; g_slow = s_rem * 0.25f; }
    go(s_count, n); s_rem -= 1.0f; s_count++; go(n, n); s_last += n;
    if (s_flag) go(3, 4);
    while (n--) { s_rem -= 1.0f; go(1, 2); }
    return s_count;
}
void set(int n) { s_flag = n != 0; }
int most(int n) { s_most = s_most * 3 + n; return s_most; }
"""
_PAD = "static int s_pad[5] = { 1, 2, 3 }; int* keep(int n) { return s_pad + n; }\n"
_STEP_NAME = "?step@@YAHMH@Z"
_OTHER = "float other(float x) { return x * 7.5f + (x - 11.0f) * 0.125f + x * x * 123.0f; }\n"
_WAVE = "float wave(float x, float y) { return x * 55.5f + 44.25f * y + (x - 7.5f) * 123.0f + y * 1.5f; }\n"
_WAVE_NAME = "?wave@@YAMMM@Z"


def _anchors(compiler_id: str) -> tuple[list[Row], dict[str, list[Verdict]]]:
    rows, controls = [], []
    original, own = _STEP.replace("@", _PAD), _STEP.replace("@", "")
    with open_stage(compiler_id) as stage:
        for is_ltcg in (False, True):
            where = f"{compiler_id}, {'/LTCG' if is_ltcg else 'object'}"
            program, judged = made_with(stage, original, _STEP_NAME, is_ltcg)
            names, at = program.names, program.names["s_count"]
            overlays = {
                "4 bytes further": ({ANCHOR}, {**names, "s_count": at + 4}),
                "at the distance of the source": ({ANCHOR}, {**names, "s_count": at - 20}),
                "no name": ({ANCHOR, UNPROVEN}, {name: va for name, va in names.items() if name != "s_count"}),
                "two names exchanged": ({ANCHOR}, {**names, "s_count": names["s_most"], "s_most": at}),
            }
            for variant, (wanted, known) in overlays.items():
                rows.append(("F44", f"{variant}, {where}", wanted, judged(source=own, known=SymbolOverlay(known)).kinds))
            for variant, there in (("variable", at), ("variable in the code", program.request.va)):
                known = SymbolOverlay({name: va for name, va in names.items() if name not in ("s_count", _STEP_NAME)})
                found = outcome(stage, program, source=own, known=known, places={"s_count": (there, 0)})
                wanted = {"ValueError"} if there == at else {ANCHOR, ADDRESS}
                rows.append(("F44", f"{variant} given by hand as a function, {where}", wanted, found))
            sources = {
                "another variable": ({ANCHOR}, replaced(own, "return s_count;", "return s_most;")),
                "contents": ({CONTENT}, replaced(own, "s_count = 3", "s_count = 4")),
                "contents of the first": ({CONTENT}, replaced(own, "s_rem = 2.5f", "s_rem = 2.75f")),
            }
            for variant, (wanted, source) in sources.items():
                rows.append(("F44", f"{variant}, {where}", wanted, judged(source=source).kinds))
            controls += [judged(), judged(source=own)]

            program, judged = made_with(stage, _OTHER + _WAVE, _WAVE_NAME, is_ltcg)
            wrong = replaced(_WAVE, "123.0f", "124.0f")
            for variant, source in (("same distance", _OTHER + wrong), ("another distance", wrong)):
                rows.append(("F45", f"{variant}, {where}", {CONTENT}, judged(source=source).kinds))
            controls += [judged(), judged(source=_WAVE)]
    return rows, {"C24": controls}


SIXTH_COMPILED = tuple(partial(own, compiler_id) for own in (_names, _siblings, _anchors) for compiler_id in _OF)
