"""Faults that the Doctor, the permuter and the tie-break solver must refuse.

They are compiled by the real MSVC 6 of bw1-decomp. Nothing that they compile is ever run.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from core.cleanroom import MARKER, CleanRoomViolation
from core.codec import SchemaError
from core.header_compile import HeaderCompiler
from core.header_declaration import ChangeRefused, declaration_text, refuse_unless_inert
from core.header_index import HeaderTree
from core.header_mock import mock_compiler
from core.header_requests import apply_batch_canary, enqueue_request
from core.header_sources import HeaderSources
from core.layout_plants import LayoutProject
from core.schema import ChangeEvidence, HeaderChangeRequest
from core.stamp import short_temp_dir
from formats import ObjectUnit
from matching.cxx_types import TypedFunction
from matching.doctor import DiffDiagnosis, classify_diff, propose_rewrites, run_doctor
from matching.doctor_fixtures import (
    MSVC_FLAGS,
    X86,
    goal_of,
    msvc,
    solve_window_offline,
    window_probe,
)
from matching.doctor_rules_x86 import FP_RULES
from matching.permuter import permute_near_miss
from matching.permuter_batch import compile_many_batch
from matching.permuter_steerer import Steerer
from matching.tiebreak_solver import (
    PAD_NAME,
    WindowSolution,
    padding_declarations,
    solve_builds,
    solve_decl_window,
)
from matching.variant_compile import CompilerBackend, VariantResult, judge_alone, load_source
from symbols.plant_report import PlantReport, judge_plants

Checks = dict[str, bool]

_HEAD = "extern int g_a, g_b; extern int g_t[]; extern int one(int); extern int two(int);\n"
_RIGHT = _HEAD + "int f(int a, int b) { int r = one(a + g_a); return ((r + b) ^ 0x10) + g_t[1]; }"
_BASE = _RIGHT.replace("r + b", "r - b")
_ONE_BIT = _RIGHT.replace("0x10", "0x11")
_WRONG = {
    "a call of another function": _RIGHT.replace("= one(", "= two("),
    "a relocation to another variable": _RIGHT.replace("a + g_a", "a + g_b"),
    "a relocation with another addend": _RIGHT.replace("g_t[1]", "g_t[2]"),
    "a constant with one other bit": _ONE_BIT,
    "another argument": _RIGHT.replace("one(a +", "one(b +"),
    "an instruction more": _RIGHT.replace("return", "g_b = r; return"),
}


@dataclass
class _Lying(CompilerBackend):
    """A compiler that sees another source, either only beside other variants or only alone. A batch
    whose variants touch each other would look like the first."""

    change: Callable[[str], str] = str
    lies_alone: bool = False

    def compile_one(self, source: str) -> ObjectUnit:
        if ("_dp_v000" in source) != self.lies_alone:
            source = self.change(source)
        return super().compile_one(source)


def _lying(change: Callable[[str], str], lies_alone: bool = False) -> _Lying:
    return _Lying(msvc().toolchain, MSVC_FLAGS, change=change, lies_alone=lies_alone)


def _verdict(one: VariantResult) -> tuple:
    seen = one.report
    return one.verified, seen.exact_bytes, seen.exact_relocs, seen.match_ratio, seen.compiled_size


def _batch_plants() -> tuple[Checks, Checks]:
    backend = msvc()
    goal = goal_of(backend.compile_one(_RIGHT), "f")
    codes = [backend.compile_one(text).slice_symbol(goal.symbol) for text in (_RIGHT, _ONE_BIT)]
    whole = [int.from_bytes(code.raw_bytes) for code in codes]
    controls = {"the one bit is one bit": (whole[0] ^ whole[1]).bit_count() == 1}
    sources = [*_WRONG.values(), _RIGHT, _BASE]
    alone = [_verdict(judge_alone(backend, goal, source)) for source in sources]
    faults: Checks = {}
    for size in (4, 8, 16):
        done = compile_many_batch(sources, goal, backend, base=_BASE, batch_size=size)
        for name, result in zip(_WRONG, done.results):
            faults[f"{name}, batch of {size}"] = result.verified or result.report.verified
        controls[f"the right variant, batch of {size}"] = done.results[-2].verified
        controls[f"one unit for a batch of {size}"] = done.isolated_because is None
        same = [_verdict(result) for result in done.results] == alone
        controls[f"the verdicts of a batch of {size} are those of single compiles"] = same

    def lie(text: str) -> str:
        return text.replace("0x11", "0x10")

    fooled = compile_many_batch([_ONE_BIT] * 4, goal, _lying(lie), base=_BASE)
    faults["a variant that matches only inside a batch"] = fooled.winner is not None
    controls["that match was noticed, and refuted alone"] = fooled.stopped_false_passes == 4
    searched = permute_near_miss(
        _BASE.replace("0x10", "0x11"), goal, _lying(lie), arch=X86[0], compiler=X86[1],
        max_variants=48, depth=1,
    )  # fmt: skip
    faults["a search in which every batch lies"] = searched.verified
    renamed = _RIGHT.replace("int f(", "int f2(")
    other = compile_many_batch([renamed] * 4, goal, backend, base=_BASE)
    faults["the right code under another name"] = other.winner is not None
    return faults, controls


# --- float arithmetic -------------------------------------------------------------------------

# (near miss, target): none has float instructions among the rows that differ.
_WITHOUT_X87 = {
    "sums and calls of integers": (_BASE, _RIGHT),
    "a counter and a pointer": (
        _HEAD + "int f(int *p, int n) { int i = n - 1; g_a = *(p + i - 1); return one(i) + i; }",
        _HEAD + "int f(int *p, int n) { int i = n - 1; g_a = *(p + i - 2); return one(i) - i; }",
    ),
    "a float function that differs in an integer": (
        _HEAD + "float f(float x, int a) { if (a < 3) g_a = a; return x - 2.0f; }",
        _HEAD + "float f(float x, int a) { if (a > 3) g_a = a; return x - 2.0f; }",
    ),
}
_REALS = (
    "double h(float); float f(float x, float y) { float r = (h(x) + 10.0f) * 0.1f - y / 2;"
    " if (r > 1e3) r = (double)x - 0.5; else r = x + 0.5f; return h(r - 16777217.0) / 4.0f; }"
)


def _numbers(text: str) -> list[float]:
    """The numbers of a source, in order, whatever their width."""
    return [float(one) for one in re.findall(r"(?<![\w.])\d[\d.]*(?:e\d+)?", text)]


def _x87_plants() -> tuple[Checks, Checks]:
    backend, how = msvc(), {"arch": X86[0], "compiler": X86[1]}
    shapes = {rule.shape for rule in FP_RULES}
    faults: Checks = {}
    for name, (near, wanted) in _WITHOUT_X87.items():
        goal = goal_of(backend.compile_one(wanted), "f")
        report, steerer = goal.verify(backend.compile_one(near)), Steerer(goal.symbol, *X86)
        found = classify_diff(report, near, function="f", **how)
        faults[f"a diagnosis of x87 code for {name}"] = bool(shapes & {one.shape for one in found})
        made = [*steerer.candidates(near, report), *steerer.candidates(near + " ", None)]
        faults[f"an x87 variant for {name}"] = bool(shapes & {steerer.shapes[one] for one in made})
    fn, controls = TypedFunction(_REALS, "f"), {}
    for rule in FP_RULES:
        made = [fn.with_edits(edits) for edits in rule.rewrite(fn)]
        faults[f"{rule.shape} gives a number another value"] = any(
            _numbers(text) != _numbers(_REALS) for text in made
        )
        faults[f"{rule.shape} repeats itself, or the source"] = len({*made, _REALS}) <= len(made)
        faults[f"{rule.shape} makes too many variants"] = len(made) > 12
        controls[f"{rule.shape} has something to change"] = bool(made)
    near = "float f(float x, float y) { return x * 10.0f - y; }"
    goal = goal_of(backend.compile_one(near.replace("10.0f", "10.0001f")), "f")
    faults["10.0f for 10.0001f"] = permute_near_miss(near, goal, backend, depth=1, **how).verified
    mapped = tuple(flag.replace("{src}", r"C:\dev\f.cpp") for flag in MSVC_FLAGS)
    for name, env, kind in (
        ("flags and a variable without the source", {"CL6_MAP": r"C:\a=C:\dev"}, faults),
        ("a variable that shows the source", {"CL6_MAP": r"{src}=C:\dev\f.cpp"}, controls),
    ):
        try:
            kind[name] = bool(CompilerBackend(backend.toolchain, mapped, env=env))
        except ValueError:
            kind[name] = False
    return faults, controls


# --- the window solver ------------------------------------------------------------------------


def _is_padded(found: WindowSolution) -> bool:
    return found.solvable or found.padding is not None or bool(found.declarations or found.request)


def _window_plants() -> tuple[Checks, Checks]:
    builds = ("W100", "W110", "W120", "W130", "WCI")
    none = dict.fromkeys(builds, 0)
    # Any four of these agree on a number, all five on none.
    ring = {build: {*range(5)} - {index} for index, build in enumerate(builds)}
    odd_one = solve_decl_window(none, ring)
    apart = solve_decl_window({**none, "WCI": 30}, dict.fromkeys(builds, range(3, 11)))
    empty = solve_decl_window(none, {**dict.fromkeys(builds, range(64)), "W130": ()})
    struck = solve_decl_window(none, dict.fromkeys(builds, {5, 6}), refuted={5, 6})
    # Both originals had 14 declarations there (30 + 48 is 14 again), so both hold the rarer code.
    real = [window_probe("BW1W100", "6.4", 0), window_probe("BW1W120", "6.5", 30, lost=48)]
    measured = solve_builds(real, target_type="Item")
    # Alone, this compiler never sees padding: what the probes promise does not come true.
    deaf = _lying(lambda text: re.sub(rf"struct {PAD_NAME}\d+;", "", text), lies_alone=True)
    promised = solve_builds([replace(real[0], backend=deaf)], target_type="Item")
    wrap = solve_decl_window({"A": 60, "B": 62}, {"A": {2, 9}, "B": {4, 30}})
    faults = {
        "five builds of which any four agree": _is_padded(odd_one),
        "windows that one build's own headers move away": _is_padded(apart),
        "a build that no number suits": _is_padded(empty),
        "a window that compiles have refuted": _is_padded(struck),
        "two real builds whose windows do not meet": _is_padded(measured),
        "a solution that fails when it is compiled alone": _is_padded(promised),
    }
    controls = {
        "the conflict names all five builds": odd_one.conflicts == builds,
        "the conflict names the two real builds": measured.conflicts == ("BW1W100", "BW1W120"),
        "a window across the end of the cycle": wrap.padding == 6,
        "the least number that suits five builds": solve_window_offline().padding == 13,
    }
    return faults, controls


# --- what the solver asks of the headers ------------------------------------------------------

_HOSTILE = {
    "a definition": "struct {0}0 {{ int x; }};",
    "a typedef": "typedef int {0}0;",
    "a variable": "int {0}0;",
    "a declaration of an instance": "struct {0}0 g_pad;",
    "a pragma after the padding": "struct {0}0;\n#pragma pack(1)",
    "a class of the headers as another kind": "enum Thing;",
    "a macro": "#define {0}0 1",
    "a function with a body": "inline int {0}0() {{ return 0; }}",
}


def _mocked(folder: Path, build: str, roots: tuple[Path, ...], pch: str) -> HeaderCompiler:
    compiler = mock_compiler(folder, build, roots[0], pch)
    others = (flag for root in roots[1:] for flag in ("/I", str(root)))
    return replace(compiler, flags=(*others, *compiler.flags))


def _is_inert(text: str, header: str) -> bool:
    tree = HeaderTree(HeaderSources(()).with_changes({Path("tu.h"): header}))
    try:
        refuse_unless_inert(declaration_text(text), tree, tree.find_type("Item"))
    except ChangeRefused:
        return False
    return True


def _request_plants(folder: Path) -> tuple[Checks, Checks]:
    project = LayoutProject(folder, _mocked)
    asked = solve_window_offline().request
    assert asked is not None
    asked = replace(
        asked, target_type="Thing", evidence=(ChangeEvidence(project.source.compiler.build_id, "0x401000"),)
    )

    def is_minted(request: HeaderChangeRequest) -> bool:
        result = apply_batch_canary(
            project.folder, project.freeze(), [project.source], [request], allow_synthetic=True
        )
        return result.passed

    def is_taken(queued: bool) -> bool:
        """Whether the batch of a wave would write the solver's dummies into a header."""
        given = None if queued else [asked]
        if queued:
            enqueue_request(project.folder, asked)
        try:
            return apply_batch_canary(
                project.folder, project.freeze(), [project.source], given
            ).passed
        except ValueError:
            return False

    def is_unmarked() -> bool:
        try:
            replace(asked, synthetic_pad=False)
        except SchemaError:
            return False
        return True

    faults = {
        f"padding that is {name}": is_minted(
            replace(asked, proposed_c_decl=text.format(PAD_NAME))
        )
        for name, text in _HOSTILE.items()
    }
    taken = f"typedef int {PAD_NAME}0;\n#define {PAD_NAME}2 1\nstruct Item {{ int a; }};\n"
    faults["padding under a name that the headers use"] = _is_inert(
        " ".join(padding_declarations(3)), taken
    )
    faults["dummy padding in a header of Mode A"] = is_taken(queued=False)
    faults["dummy padding from the queue"] = is_taken(queued=True)
    faults["dummy padding that does not say so"] = is_unmarked()
    controls = {
        "the solver's own request, in a trial": is_minted(asked),
        "padding that knows the names of the headers": _is_inert(
            " ".join(padding_declarations(3, taken)), taken
        ),
        "the solver declares, and does nothing else": all(
            re.fullmatch(rf"struct {PAD_NAME}\d+;", line)
            for line in solve_window_offline().declarations
        ),
    }
    return faults, controls


# --- clean-room files -------------------------------------------------------------------------


def _is_let_in(action: Callable[[], object]) -> bool:
    try:
        action()
    except CleanRoomViolation:
        return False
    return True


def _clean_room_plants(folder: Path) -> tuple[Checks, Checks]:
    marked, plain = folder / "marked", folder / "plain"
    for place in (marked, plain):
        place.mkdir()
        (place / "truth.cpp").write_text(_BASE, encoding="utf-8")
    (marked / MARKER).write_text("truth only", encoding="utf-8")
    backend = msvc()
    goal = goal_of(backend.compile_one(_RIGHT), "f")
    by_name = '#include "C:/truth/melee/src/f.h"\n' + _BASE
    by_marker = f'#include "{(marked / "truth.cpp").as_posix()}"\n'
    by_macro = f'#define TRUTH "{(marked / "truth.cpp").as_posix()}"\n#include TRUTH\n'
    how = {"arch": X86[0], "compiler": X86[1]}
    swap = [DiffDiagnosis("reg-swap", 0.5, "")]

    def flags(*more: str) -> CompilerBackend:
        return CompilerBackend(backend.toolchain, (*more, *MSVC_FLAGS))

    faults = {
        "the Doctor, by name": lambda: run_doctor(by_name, goal, backend, **how),
        "the Doctor, by marker": lambda: run_doctor(by_marker + _BASE, goal, backend, **how),
        "the Doctor's rewrites": lambda: propose_rewrites(by_name, swap, function="f", **how),
        "the permuter, by name": lambda: permute_near_miss(by_name, goal, backend, **how),
        "the permuter, by marker": lambda: permute_near_miss(by_marker + _BASE, goal, backend, **how),
        "the permuter, by a macro": lambda: permute_near_miss(by_macro + _BASE, goal, backend, **how),
        "one variant of a batch": lambda: compile_many_batch(
            [_ONE_BIT, by_marker + _RIGHT, _BASE, _BASE], goal, backend, base=_BASE
        ),
        "a source file": lambda: load_source(marked / "truth.cpp"),
        "an include folder": lambda: flags("/I", str(marked)),
        "an INCLUDE variable": lambda: CompilerBackend(
            backend.toolchain, MSVC_FLAGS, env={"INCLUDE": r"C:\truth\pikmin2\include"}
        ),
        "a support file": lambda: CompilerBackend(
            backend.toolchain, MSVC_FLAGS, support_files=(marked / "truth.cpp",)
        ),
        "a working folder": lambda: CompilerBackend(
            backend.toolchain, MSVC_FLAGS, working_dir=marked
        ),
    }
    controls = {
        "a source file outside": lambda: load_source(plain / "truth.cpp"),
        "an include folder outside": lambda: flags("/I", str(plain)),
        "the Doctor without such a file": lambda: run_doctor(_BASE, goal, backend, **how),
    }
    return (
        {f"clean room: {name}": _is_let_in(action) for name, action in faults.items()},
        {name: _is_let_in(action) for name, action in controls.items()},
    )


def run_phase4_matching_plants(folder: Path | None = None) -> dict[str, PlantReport]:
    """The result of each group. `folder` is an empty one to work in; a short temp one if None."""
    if folder is None:
        with short_temp_dir("phase 4 matching plants") as temp:
            return run_phase4_matching_plants(temp)
    (folder / "headers").mkdir()
    (folder / "rooms").mkdir()
    return {
        "batch": judge_plants(*_batch_plants()),
        "x87": judge_plants(*_x87_plants()),
        "window": judge_plants(*_window_plants()),
        "request": judge_plants(*_request_plants(folder / "headers")),
        "clean room": judge_plants(*_clean_room_plants(folder / "rooms")),
    }


def main() -> None:
    for name, report in run_phase4_matching_plants().items():
        print(
            f"{name:11} planted {report.planted:3} rejected {report.rejected:3} "
            f"survived {len(report.survived)} controls {report.controls} "
            f"refused controls {len(report.refused_controls)}"
        )
        for one in (*report.survived, *report.refused_controls):
            print(f"  WRONG: {one}")


if __name__ == "__main__":
    main()
