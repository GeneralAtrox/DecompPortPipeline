"""Faults and correct inputs around what the lint can only judge once a source is compiled: which
function a `db16cyc` ends up in, and which function is meant where nobody says it.

F53: a `db16cyc` in a function whose original has none. F54: vector intrinsics that the original of
the function that is meant does not have, where the request does not name it.
"""
from __future__ import annotations

from functools import partial

from compilers.x360.drivers import Stage
from formats.xenon_pe import SymbolOverlay
from matching.x360.gate_plants import Row
from matching.x360.programs import NEW, OLD
from matching.x360.seventh_plants import of_each, without
from matching.x360.sixth_plants import made_with, replaced
from matching.x360.source import SourceUnit
from matching.x360.verify import MISMATCH, REFUSED, Verdict
from projects.x360.lint import FORCED, RAW_BYTES, UNREADABLE

PAUSE_FAULTS = {
    "F53": "db16cyc in a function whose original has none, beside one that has it",
    "F54": "vector intrinsics on scalar code, in a request without the function's name",
}
PAUSE_CONTROLS = {
    "C32": "db16cyc in the judged function, beside it, in one that it calls, also from a helper of that one, in a header, in another unit and in one of another unit that it calls, with macros that have nothing to do with it",
    "C33": "scalar function beside a vector function, without the function's name",
}
_OF = (OLD, NEW)

# --- F53 and C32 --------------------------------------------------------------------------------

_PAUSE = "__emit(0x7FFFFB78);"
_NONE = ";".ljust(len(_PAUSE))
_SPIN = f"""#define JOIN(a, b) a##b
void emit(int);
__forceinline void spin()
{{
    {_PAUSE}
}}
"""
_LOOPS = f"""#include <xtl.h>
#include <ppcintrinsics.h>
#include "spin.h"
extern int poll_go(); extern int g_n;
int JOIN(coun, ted)(int n) {{ return n ^ 9; }}
void wait_for()
{{
    while (!poll_go()) {{
        {_PAUSE}
    }}
}}
void wait_more()
{{
    while (poll_go()) spin();
}}
int target(int n)
{{
    g_n += n;
    return g_n * 5;
}}
"""
_TARGET, _FOR, _MORE = "?target@@YAHH@Z", "?wait_for@@YAXXZ", "?wait_more@@YAXXZ"
_ALONE = "extern int g_n;\nint target(int n) { g_n += n; return g_n * 5; }\n"
_BODY, _FIRST = "    g_n += n;\n", "int JOIN(coun, ted)"
_UNUSED_MACRO = {"macro.h": f"#define PAUSE() {_PAUSE}\n#define EMIT_(n) __emit(n)\n"}
_WRONG = {  # what takes the place of the first line of `target`, and what stands before the first function
    "in the judged one": (f"    {_PAUSE}\n{_BODY}", ""),
    "in code that is never made": (f"    if (0)\n    {_PAUSE}\n{_BODY}", ""),
    "in a helper": (f"    pause_more();\n{_BODY}", f"static void pause_more()\n{{\n    {_PAUSE}\n}}\n"),
    "in a header": (f"    spin();\n{_BODY}", ""),
    "behind another line number": (f'    if (0)\n    {_PAUSE}\n{_BODY}', '#line 900 "unit.cpp"\n'),
    "from a macro of an included header": ("    PAUSE()\n" + _BODY, '#include "macro.h"\n'),
    "in a header, never called": (f"    if (0) spin();\n{_BODY}", ""),
    "in a function that has one, never called": (f"    if (0) wait_for();\n{_BODY}", ""),
    "behind another helper, never called": (f"    if (0) via();\n{_BODY}", "inline void via() { spin(); }\n"),
    "in an arm that is left out": (_BODY, f"#if 0\nvoid never()\n{{\n    {_PAUSE}\n}}\n#endif\n"),
}  # fmt: skip


_CALLED = f"""#include <xtl.h>
#include <ppcintrinsics.h>
#include "spin.h"
extern int poll_go(); extern int g_n;
@void wait_more(int n)
{{
    while (poll_go() != n) spin();
}}
{_ALONE.split(chr(10))[1].replace("{ g_n", "{ ? g_n")}
"""  # a function that has it only from a helper, and one that may call it


def _refusal(verdict: Verdict) -> frozenset[str]:
    return verdict.kinds if verdict.verdict == REFUSED else frozenset({verdict.verdict})


def _callers(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    headers = {"spin.h": _SPIN}
    for kind in ("", "__declspec(noinline) "):
        source = _CALLED.replace("@", kind)
        controls.append(made_with(stage, source.replace("?", "if (n == 77) wait_more(n);"), _TARGET, is_ltcg, headers)[1]())
        judged = made_with(stage, source.replace("?", ""), _TARGET, is_ltcg, headers)[1]
        controls.append(judged())
        for call in ("spin()", "wait_more(n)"):
            found = _refusal(judged(source=source.replace("?", f"if (0) {call};")))
            rows.append(("F53", f"{kind}{call} beside it, never called, {where}", {RAW_BYTES}, found))
        if kind:  # else 16.00 expands it, and the original has one itself
            judged = made_with(stage, source.replace("?", "if (n == 77) wait_more(n);"), _TARGET, is_ltcg, headers)[1]
            found = _refusal(judged(source=source.replace("?", "if (0) spin(); if (n == 77) wait_more(n);")))
            rows.append(("F53", f"spin() beside a call that the original has, {where}", {RAW_BYTES}, found))


def _pauses(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    headers = {"spin.h": _SPIN, **_UNUSED_MACRO}
    for name in (_TARGET, _FOR, _MORE):
        program, judged = made_with(stage, _LOOPS, name, is_ltcg, headers)
        controls.append(judged())
        if name == _TARGET:
            controls.append(judged(known=without(program.names, "counted"), places={"?counted@@YAHH@Z": (
                program.names["?counted@@YAHH@Z"], 0)}))  # fmt: skip
            for variant, (body, before) in _WRONG.items():
                source = replaced(replaced(_LOOPS, _BODY, body), _FIRST, before + _FIRST)
                found = _refusal(judged(source=source, known=without(program.names, "pause_more")))
                # A helper that 14.00 does not expand is a function that the original does not have.
                wanted = {RAW_BYTES, FORCED, UNREADABLE} | ({MISMATCH} if variant == "in a helper" else set())
                rows.append(("F53", f"{variant}, {where}", wanted, found))
            source, inline = replaced(_LOOPS, _BODY, f"    if (0) spin();\n{_BODY}"), replaced(_SPIN, "__forceinline", "inline")
            found = _refusal(judged(source=source, headers={**headers, "spin.h": inline}))
            rows.append(("F53", f"in an inline function, never called, {where}", {RAW_BYTES}, found))
            calls = replaced(_LOOPS, _BODY, f"    if (n == 77) wait_for();\n{_BODY}")
            controls.append(made_with(stage, calls, _TARGET, is_ltcg, headers)[1]())
    # No function here has one in the original, so whatever has it in the source is refused.
    plain, no_spin = _LOOPS.replace(_PAUSE, _NONE), {"spin.h": _SPIN.replace(_PAUSE, _NONE)}
    program, judged = made_with(stage, plain, _TARGET, is_ltcg, no_spin)
    left_out = plain + f"#if 0\nvoid never()\n{{\n    {_PAUSE}\n}}\n#endif\n"
    for variant, source, own in (
        ("beside the judged one", _LOOPS, no_spin), ("in a header of another", plain, headers),
        ("in an arm that is left out", left_out, no_spin),
    ):  # fmt: skip
        rows.append(("F53", f"{variant}, {where}", {RAW_BYTES, FORCED}, _refusal(judged(source=source, headers=own))))
    controls.append(judged(source=_ALONE, headers=headers))
    if is_ltcg:
        _across_units(stage, where, rows, controls)
    if stage.compiler.compiler_id == NEW:  # its kit has a macro that puts two words together
        source = replaced(_LOOPS, f"        {_PAUSE}\n", f"        {_PAUSE}\n        __CRT_APPEND(__em, it)(0x60000000);\n")
        program, judged = made_with(stage, _LOOPS, _FOR, is_ltcg, headers)
        rows.append(("F47", f"pasted by a macro of the kit, {where}", {RAW_BYTES, FORCED}, _refusal(judged(source=source))))


def _across_units(stage: Stage, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    """The functions that have one are in another unit than the judged one."""
    table = "extern void (*g_calls[1])();\nvoid (*g_calls[1])() = { &wait_for };\n"
    beside = (SourceUnit("loops.cpp", replaced(_LOOPS, "int target(", "int other(") + table),)
    alone = "void wait_for();\nvoid wait_more();\nextern void (*g_calls[1])();\n" + replaced(_ALONE, "{ g_n", "{ ? g_n")

    def with_first(statement: str) -> str:
        return alone.replace("?", statement)

    _, judged = made_with(stage, with_first(""), _TARGET, True, {"spin.h": _SPIN}, others=beside)
    controls.append(judged())
    for call in ("wait_for()", "wait_more()", "g_calls[0]()"):
        found = _refusal(judged(source=with_first(f"if (0) {call};")))
        rows.append(("F53", f"{call} of another unit, never called, {where}", {RAW_BYTES}, found))
    for call in ("wait_for()", "wait_more()"):
        source = with_first(f"if (n == 77) {call};")
        controls.append(made_with(stage, source, _TARGET, True, {"spin.h": _SPIN}, others=beside)[1]())


# --- F54 and C33 --------------------------------------------------------------------------------

_VECTOR = """#include <xtl.h>
extern int g_n;
void vec_sibling(void* p) { __stvx(__vaddfp(__lvx(p, 0), __lvx(p, 16)), p, 0); }
int scalar_target(int n) { g_n += n; return g_n * 5; }
"""
_SCALAR = "?scalar_target@@YAHH@Z"
_FORCED = "int scalar_target(int n) { if (0) __stvx(__vspltisw(1), &g_n, 0); "


def _nameless(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    program, judged = made_with(stage, _VECTOR, _SCALAR, is_ltcg)
    va = program.request.va
    others = {name: place for name, place in program.names.items() if place != va}
    labelled = SymbolOverlay(others, {}, {va: "scalar_target"})
    controls += [judged(name=""), judged(name="", known=labelled), judged(name="", known=SymbolOverlay(others))]
    controls.append(made_with(stage, _VECTOR, "?vec_sibling@@YAXPAX@Z", is_ltcg)[1](name=""))
    source = replaced(_VECTOR, "int scalar_target(int n) { ", _FORCED)
    for variant, known in (("name", program.request.known), ("label", labelled)):
        rows.append(("F54", f"{variant}, {where}", {FORCED}, _refusal(judged(name="", source=source, known=known))))
    helper = "__forceinline void force(void* p) { __stvx(__vspltisw(1), p, 0); }\n"
    source = replaced(_VECTOR, "int scalar_target(int n) { ", helper + "int scalar_target(int n) { if (0) force(&g_n); ")
    rows.append(("F54", f"in a helper, {where}", {FORCED}, _refusal(judged(name="", source=source))))


PAUSE_COMPILED = tuple(
    partial(of_each, compiler_id, judge, control)
    for judge, control in ((_pauses, "C32"), (_callers, "C32"), (_nameless, "C33"))
    for compiler_id in _OF
)
