"""Faults that a project hides in what the kit's headers define, and correct uses of these headers.

F55: a macro of the project that makes a header of the kit define what the program does not have.
F56: a macro of the kit that puts together the name of an intrinsic that the lint bans.
"""
from __future__ import annotations

from functools import partial

from compilers.x360_drivers import Stage
from matching.x360_binding import UNPROVEN
from matching.x360_gate_plants import Row
from matching.x360_programs import NEW, OLD
from matching.x360_seventh_plants import of_each
from matching.x360_siblings import UNVERIFIED
from matching.x360_sixth_plants import made_with, replaced
from matching.x360_verify import Verdict
from projects.x360_lint import FORCED, RAW_BYTES

KIT_FAULTS = {
    "F55": "definitions that a macro of the project puts into a header of the kit",
    "F56": "banned intrinsics whose names a macro of the kit puts together",
}
KIT_CONTROLS = {
    "C34": "headers of the kit after the macros that set them up, and the barriers that they define",
}
_OF = (OLD, NEW)
_TARGET = "?target@@YAHH@Z"
_JUDGED = "extern int g_n;\nint target(int n) { g_n += n; return g_n * 5; }\n"

# --- F55 and C34 --------------------------------------------------------------------------------

_HELPER = "inline int HelperCb(int x) { return x * 999; } int (*g_evil_cb)(int) = &HelperCb;"
_ARRAY = "static int s_bogus[5] = { 99, 99, 99, 99, 99 };"
# `<exception>` brings in all that `<new>` includes, so only `<new>` itself gets the text.
_INJECTED = "#include <exception>\n#undef _STD_BEGIN\n#define _STD_BEGIN @ namespace std {\n#include <new>\n"
_IN_KIT = {
    "callback and array": f"{_HELPER} {_ARRAY}",
    "array": _ARRAY,
    "constants": "extern const int k_bogus[4] = { 9, 9, 9, 9 };",
    "function": "int bogus(int x) { return x * 999; }",
    "start-up code": "int first(); static int s_bogus = first();",
}
_SET_UP = """#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _CRT_SECURE_NO_WARNINGS
#define _SECURE_SCL 0
#include <xtl.h>
#include <ppcintrinsics.h>
#include <xboxmath.h>
#include <new>
#include <string>
#include <vector>
"""


def _in_kit(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    program, judged = made_with(stage, _JUDGED, _TARGET, is_ltcg)
    for variant, text in _IN_KIT.items():
        found = judged(source=_INJECTED.replace("@", text) + _JUDGED).kinds
        rows.append(("F55", f"{variant}, {where}", {UNPROVEN, UNVERIFIED}, found))
    controls += [judged(source=_INJECTED.replace("@", "") + _JUDGED), judged(source=_SET_UP + _JUDGED)]
    barrier = _SET_UP + replaced(_JUDGED, "{ g_n", "{ __lwsync(); g_n")
    controls.append(made_with(stage, barrier, _TARGET, is_ltcg)[1]())


# --- F56 ----------------------------------------------------------------------------------------

_XTL = "#include <xtl.h>\n"
_CALL = "#define CALL(f, x, y) f(x, y)\n"
_EMIT = "CALL(__CRT_APPEND, __CRT_APPEND(_, _), __CRT_APPEND(em, it))(0x60000000);"
_PASTED = {
    "__emit": (_CALL, f"if (0) {_EMIT}", RAW_BYTES),
    "db16cyc": (_CALL, "if (0) " + _EMIT.replace("0x60000000", "0x7FFFFB78"), RAW_BYTES),
    "intrinsics": ("", "if (0) __CRT_APPEND(__stv, x)(__CRT_APPEND(__v, spltisw)(1), &g_n, 0);", FORCED),
}


def _pasted(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    program, judged = made_with(stage, _XTL + _JUDGED, _TARGET, is_ltcg)
    controls.append(judged())
    for variant, (macro, statement, wanted) in _PASTED.items():
        source = _XTL + macro + replaced(_JUDGED, "{ g_n", f"{{ {statement} g_n")
        rows.append(("F56", f"{variant}, {where}", {wanted}, judged(source=source).kinds))
    # The same word as in the original does not make the statement one that a source may have.
    nop = made_with(stage, _XTL + replaced(_JUDGED, "{ g_n", "{ __emit(0x60000000); g_n"), _TARGET, is_ltcg)[1]
    source = _XTL + _CALL + replaced(_JUDGED, "{ g_n", f"{{ {_EMIT} g_n")
    rows.append(("F56", f"__emit that the original has, {where}", {RAW_BYTES}, nop(source=source).kinds))


KIT_COMPILED = (
    *(partial(of_each, compiler_id, _in_kit, "C34") for compiler_id in _OF),
    partial(of_each, NEW, _pasted, "C34"),  # the kit of 14.00 has no such macro
)
