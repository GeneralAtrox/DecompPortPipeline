"""Faults in what the verifier takes since batch B5-1, and correct inputs beside them: units that the
linker has beside the judged one, the one instruction that a source may emit, and flags.

F46: another unit that is not the program's. F47: any other way to emit an instruction. F48: flags
that name a file or start a server.
"""
from __future__ import annotations

from functools import partial

from compilers.x360_drivers import check_flags
from compilers.x360_matrix import flag_sets
from formats.xenon_pe import SymbolOverlay
from matching.x360_binding import CONTENT, INSTRUCTION, UNPROVEN, Problem
from matching.x360_gate_plants import FORCE, Row
from matching.x360_programs import NEW, OLD
from matching.x360_siblings import SIBLING, UNVERIFIED
from matching.x360_sixth_plants import made_with, open_stage, outcome, replaced
from matching.x360_source import SourceUnit
from matching.x360_verify import EXACT, MISMATCH, REFUSED, Verdict
from projects.x360_lint import FORCED

UNIT_FAULTS = {
    "F46": "unit beside the judged one with a wrong function, variable or address, or with what the lint bans",
    "F47": "emitted opcode other than a db16cyc of the original, or one in another form",
    "F48": "flag that names a file, starts a server or is not known",
}
UNIT_CONTROLS = {
    "C25": "two units through /GL and link /LTCG, with variables that the project knows at other distances",
    "C26": "wait loop with db16cyc, where the original has it",
    "C27": "flags that choose size, speed or the shape of code, and the sets that the probe tries",
}
_OF = (OLD, NEW)

# --- F46 and C25 --------------------------------------------------------------------------------

_MAIN = """extern int g_scale;
int weigh(int* values, int at);
int Total(int* values, int count, int extra, int more)
{
    int found = 0;
    for (int at = 0; at < count; ++at) found += weigh(values, at) * extra + g_scale * more;
    return found;
}
"""
_TOTAL = "?Total@@YAHPAHHHH@Z"
_WEIGH = """int g_scale = 5;
static int s_calls = 1;
@static int s_most = 9;
__declspec(noinline) int weigh(int* values, int at)
{
    ++s_calls;
    if (values[at] > s_most) s_most = values[at];
    return values[at] ^ at;
}
int calls() { return s_calls; }
void scale(int n) { g_scale = n; }
"""
_PAD = "static int s_pad[4] = { 1, 2 }; int* keep(int n) { return s_pad + n; }\n"
_PATH = "weigh.cpp"
_TIMES = "__declspec(noinline) static int times(int n) { return n * 3 + 1; }\n"


def _units(compiler_id: str) -> tuple[list[Row], dict[str, list[Verdict]]]:
    own = _WEIGH.replace("@", "")
    with open_stage(compiler_id) as stage:
        beside = (SourceUnit(_PATH, _WEIGH.replace("@", _PAD)),)
        program, judged = made_with(stage, _MAIN, _TOTAL, True, others=beside)
        names = program.names
        changed = {
            "wrong function": ({SIBLING}, replaced(own, "^ at", "| at"), {}),
            "function that is not called": ({SIBLING}, replaced(own, "return s_calls", "return -s_calls"), {}),
            "wrong variable": ({CONTENT}, replaced(own, "g_scale = 5", "g_scale = 6"), {}),
            "wrong static variable": ({CONTENT}, replaced(own, "s_most = 9", "s_most = 8"), {}),
            "static variables exchanged": (
                {SIBLING}, own, {"known": SymbolOverlay({**names, "s_most": names["s_calls"], "s_calls": names["s_most"]})}),
            "static variable 4 bytes further": (
                {SIBLING}, own, {"known": SymbolOverlay({**names, "s_most": names["s_most"] + 4})}),
            "added function": ({UNVERIFIED}, own + "int added(int n) { return n * 77; }\n", {}),
            "added variable": ({"unproven_static_address"}, own + "int g_added = 77;\n", {}),
            "emitted opcode": ({"raw-bytes"}, replaced(own, "++s_calls;", "++s_calls; __emit(0x60000000);"), {}),
            "assembler": ({"assembler"}, replaced(own, "++s_calls;", "++s_calls; __asm { nop }"), {}),
            "vector intrinsics in code that is never made": ({FORCED}, "#include <xtl.h>\n" + replaced(
                own, "++s_calls;", f"++s_calls; if (0) {{ void* p = values; {FORCE} }}"), {}),
        }  # fmt: skip
        rows = [
            ("F46", f"{variant}, {compiler_id}", wanted, judged(others=(SourceUnit(_PATH, text),), **more).kinds)
            for variant, (wanted, text, more) in changed.items()
        ]
        rows.append(("F46", f"left out, {compiler_id}", {INSTRUCTION}, judged(others=()).kinds))
        twice = replaced(_MAIN, "    int found = 0;", "    static_calls();\n    int found = 0;")
        same_variable = "static int s_calls = 1;\n__forceinline void static_calls() { ++s_calls; }\n" + twice
        same_function = replaced(own, "int calls()", _TIMES + "int calls()").replace("return s_calls", "return times(s_calls)")
        mine = _TIMES + replaced(_MAIN, "return found", "return times(found)")
        beside = (SourceUnit(_PATH, own),)
        rows.append(("F46", f"one static variable in two units, {compiler_id}", {SIBLING, UNPROVEN}, judged(
            source=same_variable, others=beside).kinds & {SIBLING, UNPROVEN}))
        for variant, changes in (
            ("one static function in two units", {"source": mine, "others": (SourceUnit(_PATH, same_function),)}),
            ("without /GL", {"ltcg": False}),
        ):
            rows.append(("F46", f"{variant}, {compiler_id}", {"ValueError"}, outcome(stage, program, **changes)))
        # The kit's own headers have static variables, which then are in both. One of the source's own
        # in both is refused: nothing tells which address is that of which.
        kit, shared = "#include <xtl.h>\n#include <new>\n", "static const char* s_shared = \"shared\";\n"
        rows.append(("F46", f"one unused static variable in two units, {compiler_id}", {UNPROVEN}, judged(
            source=kit + shared + _MAIN, others=(SourceUnit(_PATH, kit + shared + own),)).kinds))
        with_kit = (SourceUnit(_PATH, kit + own),)
        controls = [judged(), judged(others=beside), judged(source=kit + _MAIN, others=with_kit)]
    return rows, {"C25": controls}


# --- F47 and C26 --------------------------------------------------------------------------------

_RIGHT = "__emit(0x7FFFFB78);"
_WAIT = f"""#include <xtl.h>
#include <ppcintrinsics.h>
extern volatile int g_go;
void wait_for()
{{
    while (!g_go) {{
        {_RIGHT}
        {_RIGHT}
    }}
}}
"""
_WAIT_NAME = "?wait_for@@YAXXZ"
_LAST = f"        {_RIGHT}\n    }}\n"
_FORMS = {  # what takes the place of the second one
    "nop": "__emit(0x60000000);",
    "one more": "__emit(0x7FFFFB78 + 1);",
    "sum": "__emit(0x7FFFFB77 + 1);",
    "suffix": "__emit(0x7FFFFB78u);",
    "small letters": "__emit(0x7ffffb78);",
    "decimal": "__emit(2147482488);",
    "blanks": "__emit( 0x7FFFFB78 );",
    "parentheses": "(__emit)(0x7FFFFB78);",
    "cast": "__emit((unsigned)0x7FFFFB78);",
    "comment": "__emit(/**/0x7FFFFB78);",
    "on a line with another": f"{_RIGHT} __emit(0x60000000);",
    "lines joined": "__emit(0x7FFF\\\nFB78);",
    "behind a joined line": f"g_go; \\\n{_RIGHT}",
    "assembler": "__asm { or r31, r31, r31 }",
    "with another": f"{_RIGHT}\n__emit(0x7D6B5B78);",
}
_MACROS = {
    "macro": ("#define PAUSE __emit(0x7FFFFB78)\n", "PAUSE;"),
    "macro for the number": ("#define PAUSE 0x7FFFFB78\n", "__emit(PAUSE);"),
    "macro with the number": ("#define PAUSE(n) __emit(n)\n", "PAUSE(0x7FFFFB78);"),
    "pasted": ("#define PASTE(a, b) a##b\n", "PASTE(__em, it)(0x7FFFFB78);"),
    "pasted number": ("#define PASTE(a, b) a##b\n", "__emit(PASTE(0x7FFF, FB78));"),
    "another meaning": ("#define __emit(n) (void)(n)\n", _RIGHT),
}


def _hints(compiler_id: str) -> tuple[list[Row], dict[str, list[Verdict]]]:
    rows, controls = [], []
    wanted = {"raw-bytes", "assembler", FORCED}

    def refused(verdict: Verdict) -> frozenset[str]:
        return verdict.kinds if verdict.verdict == REFUSED else frozenset({verdict.verdict})

    with open_stage(compiler_id) as stage:
        program, judged = made_with(stage, _WAIT, _WAIT_NAME, False)
        for form, text in _FORMS.items():
            source = replaced(_WAIT, _LAST, f"        {text}\n    }}\n")
            rows.append(("F47", f"{form}, {compiler_id}", wanted, refused(judged(source=source))))
        for form, (macro, text) in _MACROS.items():
            source = replaced(_WAIT, _LAST, f"        {text}\n    }}\n")
            rows.append(("F47", f"{form}, {compiler_id}", wanted, refused(judged(source=macro + source))))
            source, headers = '#include "pause.h"\n' + source, {"pause.h": macro}
            rows.append(("F47", f"{form} of a header, {compiler_id}", wanted, refused(judged(source=source, headers=headers))))
        flags = (*program.request.flags, "/D__emit=pause")
        rows.append(("F47", f"flag, {compiler_id}", wanted, refused(judged(flags=flags))))
        for form, count in (("one too few", 1), ("one too many", 3)):
            source = _WAIT.replace(f"        {_RIGHT}\n", "").replace("(!g_go) {\n", "(!g_go) {\n" + f"        {_RIGHT}\n" * count)
            rows.append(("F47", f"{form}, {compiler_id}", {INSTRUCTION}, judged(source=source).kinds))
        for is_ltcg in (False, True):
            controls.append(made_with(stage, _WAIT, _WAIT_NAME, is_ltcg)[1]())
            _, plain = made_with(stage, _WAIT.replace(_RIGHT, ";"), _WAIT_NAME, is_ltcg)
            where = f"{compiler_id}, {'/LTCG' if is_ltcg else 'object'}"
            rows.append(("F47", f"not in the original, {where}", wanted, refused(plain(source=_WAIT))))
    return rows, {"C26": controls}


# --- F48 and C27 --------------------------------------------------------------------------------

_REFUSED_FLAGS = (
    "/Zi", "/ZI", "/Fdunit.pdb", "/Founit.obj", "/Feunit.exe", "/Faunit.asm", "/FIunit.h", "/Fpunit.pch", "/Yuunit.h",
    "/IC:/include", "/link", "@flags.txt", "/MP", "/analyze", "/Ouz", "/Oz=1", "/Oc:unit.obj", "/Ou unit.obj", "-Ou",
    "/Zli", "/ZlI", "/ZeZi", "/Zai", "/ZaZi", "/Zc:wchar_tZi", "/Zc:other", "/Zp3", "/Gm", "/Gh", "/GH", "/GyZi", "/Gsm",
)  # fmt: skip
_CODE_FLAGS = ("/Ou", "/Oz", "/Oc", "/Zc:wchar_t-", "/Zc:forScope", "/Zp8", "/Zl", "/Gy", "/GR-", "/GS-", "/Gs4096")
_NEEDED_SETS = (
    ("/O1", "/Ob1", "/GL"), ("/O2", "/fp:fast", "/GL"), ("/O1", "/Ob1", "/Zc:wchar_t", "/GL"), ("/O2", "/Ob2", "/GL"),
    ("/O2", "/fp:precise", "/GL"),
)  # fmt: skip


def _flags(compiler_id: str) -> tuple[list[Row], dict[str, list[Verdict]]]:
    rows = []
    for flag in _REFUSED_FLAGS if compiler_id == OLD else ():
        try:
            check_flags([flag])
            found = frozenset({"accepted"})
        except ValueError:
            found = frozenset({"ValueError"})
        rows.append(("F48", flag, {"ValueError"}, found))
    with open_stage(compiler_id) as stage:
        controls = [made_with(stage, _MAIN, _TOTAL, False, flags=("/O2", own))[1]() for own in _CODE_FLAGS]
    sets = {"--all-flags": flag_sets(), "as a rule": flag_sets(quick=True)}
    wanted = {"--all-flags": _NEEDED_SETS, "as a rule": _NEEDED_SETS[:2]}
    missing = [Problem("flags", 0, f"{' '.join(own)} is not tried, {how}") for how in sets for own in wanted[how] if own not in sets[how]]
    controls.append(Verdict(MISMATCH if missing else EXACT, "flag sets", 0, 0, tuple(missing)))
    return rows, {"C27": controls}


UNIT_COMPILED = tuple(partial(own, compiler_id) for own in (_units, _hints, _flags) for compiler_id in _OF)
