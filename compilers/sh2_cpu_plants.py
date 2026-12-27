"""Faults in how the CPU of a Saturn game is chosen, which `dp.py sh2-probe --plant` must refuse.

A game may be compiled for the SH-1 (`-m1`), whose code runs on the SH-2 as well. GNU C then calls
`___mulsi3` where the SH-2 has `mul.l`. A probe that adds `-m2` to `-m1` still gets code for the SH-2,
and would never find such a game. The last plants compile a small one, so they need a GNU C for SuperH.
"""
from __future__ import annotations

import functools
import itertools
import re
from typing import Callable, Sequence
from unittest.mock import Mock

from compilers.catalogue import CATALOGUE
from compilers.sh2_drivers import (
    TARGETS,
    Sh2Compiler,
    Stage,
    compile_once,
    find_compiler,
    full_flags,
    sh2_compiler_ids,
    sh2_registry,
)
from compilers.sh2_matrix import AXES, Anchor, Axis, MatrixResult, Trial, Vector, _accepted_axes, run_matrix
from compilers.sh2_probe import probe_image
from compilers.sh2_report import probe_document, report_text
from formats import BinaryImage, FlatSpec
from formats.flat_image import parse_flat_image
from matching.multi_ver import CompileError
from matching.sh_fixtures import TEXT_VA
from matching.sh_function import FunctionMatch
from matching.sh_link import link
from matching.sh_outcomes import Outcome
from matching.sh_plants import ShPlantResult, run_plants

FUNCTION, SOURCE = "scale", "int scale(int a, int b)\n{\n  return a * b + 5;\n}\n"
SYMBOLS = {"__mulsi3": 0x06050000}
SH1, SH2 = "-m1", "-m2"
_NOT_SATURN, _TWO_WAYS = "is not for the Saturn", "contradict each other"
_WRONG = {
    "gnu_sh": (
        "-ml", "-m3", "-m3e", "-m4", "-m4-single", "-m4-single-only", "-m4-nofpu", "-m2e", "-m2a",
        "-cpu=sh1", "-cpu=sh4", "-endian=little", "-m", "-m=", "-m=1", "-msh1", "-m1=",
    ),
    "shc": (
        "-cpu=sh2e", "-cpu=sh2a", "-cpu=sh3", "-cpu=sh4", "-endian=little", "-cp=sh4", "-CPU=SH4",
        "-en=little", "-endian=l", "-m1", "-m4", "-ml", "-cpu=", "-cpu", "-cpu-sh1",
    ),
}  # fmt: skip


def flag_outcome(variant: str, reason: str, use: Callable[[], object]) -> Outcome:
    """`use` must refuse its flags, and for this `reason`."""
    try:
        accepted = use()
    except ValueError as error:
        return Outcome(variant, (reason,) if reason in str(error) else (), () if reason in str(error)
                       else (f"{reason}, not: {error}",))  # fmt: skip
    return Outcome(variant, (), (f"an error; accepted as {accepted}",))


def _wrong_target() -> list[Outcome]:
    return [
        flag_outcome(f"{family} {flag}", _NOT_SATURN, functools.partial(full_flags, family, [flag, *more]))
        for family, flags in _WRONG.items()
        for flag in flags
        for more in ((), (TARGETS[family][0][1],))
    ]


def _two_cpus() -> list[Outcome]:
    found = []
    for family, (cpus, _) in TARGETS.items():
        for pair in (cpus, cpus[::-1]):
            use = functools.partial(full_flags, family, pair)
            found.append(flag_outcome(" ".join(pair), _TWO_WAYS, use))
        use = functools.partial(full_flags, family, cpus[1:], cpus[:1])
        found.append(flag_outcome(f"{cpus[1]} behind `fixed` {cpus[0]}", _TWO_WAYS, use))
    return found


def _target_errors(family: str, flags: Sequence[str]) -> list[str]:
    """What is wrong with a profile, which has one CPU and one byte order, and no flag twice."""
    found = [f"{flag} is there twice" for flag in sorted(set(flags)) if flags.count(flag) > 1]
    for group in TARGETS[family]:
        if len(given := [flag for flag in flags if flag in group]) != 1:
            found.append(f"{' '.join(given) or 'none'} of {', '.join(group)}")
    return found


def _default_in_front() -> list[Outcome]:
    """The default flags put before every choice, as the profiles once had them."""
    found = []
    for family, (cpus, (endian,)) in TARGETS.items():
        for cpu in cpus:
            errors = _target_errors(family, [cpus[0], endian, cpu])
            found.append(Outcome(f"{cpus[0]} {endian} {cpu}", tuple(errors)))
    return found


def _profile_errors() -> list[str]:
    """Every combination that the matrix tries, as its report shows it."""
    found = []
    for family, axes in AXES.items():
        for choice in itertools.product(*(range(len(axis.options)) for axis in axes)):
            flags = tuple(flag for axis, at in zip(axes, choice) for flag in axis.options[at])
            trial = Trial(Vector("shc_5.0_r26" if family == "shc" else "gnu_sh_2.6.3", choice), flags)
            shown = MatrixResult("narrowed", "", (), (trial,), {}).as_json()["winning_profile"]
            found += [f"{' '.join(flags)}: {text}" for text in _target_errors(family, shown["base_flags"])]
    return found


def _default_errors() -> list[str]:
    wanted = {
        ("gnu_sh", ("-O2",)): "-m2 -mb -O2", ("gnu_sh", ("-O2", SH1)): "-m1 -mb -O2",
        ("gnu_sh", (SH1, "-mb", "-O2")): "-m1 -mb -O2", ("gnu_sh", (SH2, "-O2")): "-m2 -mb -O2",
        ("shc", ("-optimize=1",)): "-cpu=sh2 -endian=big -optimize=1",
        ("shc", ("-cpu=sh1", "-size")): "-cpu=sh1 -endian=big -size",
    }  # fmt: skip
    made = {key: " ".join(full_flags(*key)) for key in wanted}
    return [f"{key}: {made[key]}, not {text}" for key, text in wanted.items() if made[key] != text]


def _cpu_errors(family: str, axes: Sequence[Axis]) -> tuple[str, ...]:
    options = [axis.options for axis in axes if axis.name == "cpu"]
    if options == [tuple((cpu,) for cpu in TARGETS[family][0])]:
        return ()
    return (f"{family}: expected both CPUs, SH-2 first",)


def _missing_cpu() -> list[Outcome]:
    return [
        Outcome(f"{family} without CPU choices", _cpu_errors(family, [a for a in axes if a.name != "cpu"]))
        for family, axes in AXES.items()
    ]


def _tie_errors() -> list[str]:
    """Where both CPUs give the same code, the SH-2 is named."""
    errors = []
    for family, axes in AXES.items():
        if wrong := _cpu_errors(family, axes):
            errors.extend(wrong)
            continue
        cpus = next(axis.options for axis in axes if axis.name == "cpu")
        trials = [Trial(Vector(family, (i,)), flags) for i, flags in enumerate(cpus)]
        if min(reversed(trials), key=Trial.rank).flags != cpus[0]:
            errors.append(f"{family}: SH-1 is preferred")
    return errors


def _refused_cpu() -> list[Outcome]:
    """A compiler refuses the only requested CPU but accepts the optimization level."""
    found = []
    for family, (cpus, _) in TARGETS.items():
        stage = Mock(spec=Stage)
        stage.compile.side_effect = [None, CompileError("unsupported CPU")]
        optimize = Axis("optimize", AXES[family][0].options[:1])
        kept, refused = _accepted_axes(stage, (optimize, Axis("cpu", ((cpus[1],),))))
        choices = itertools.product(*(axis.options for axis in kept))
        missing = ("no fallback to the driver default",) if list(choices) or refused != (cpus[1],) else ()
        found.append(Outcome(f"{family} refuses {cpus[1]}", refused, missing))
    return found


# With a compiler


@functools.cache
def gnu_compiler() -> Sh2Compiler | None:
    """The oldest GNU C for SuperH on this machine."""
    registry = sh2_registry()
    names = [name for name in sh2_compiler_ids() if CATALOGUE[name].family == "gnu_sh"]
    return next((found for name in names if (found := find_compiler(name, registry)[0])), None)


@functools.cache
def small_game(cpu: str) -> BinaryImage:
    """A game of one function that multiplies, compiled for `cpu` and linked here."""
    unit = compile_once(gnu_compiler(), SOURCE, [cpu, "-O2"]).unit()
    code = next(section.name for section in unit.sections if section.executable)
    linked = link(unit, {code: TEXT_VA}, SYMBOLS)
    if linked.errors:
        raise ValueError(f"the small game cannot be linked: {linked.errors}")
    return parse_flat_image(linked.sections[code].data, FlatSpec(TEXT_VA))


@functools.cache
def _probed(cpu: str) -> MatrixResult:
    axes = tuple(axis for axis in AXES["gnu_sh"] if axis.name in ("optimize", "cpu"))
    anchor = Anchor(FUNCTION, TEXT_VA, "multiply", SOURCE)
    return run_matrix(
        small_game(cpu), [anchor], [gnu_compiler()], SYMBOLS, axes={"gnu_sh": axes}, workers=1
    )


def _found_errors(cpu: str) -> list[str]:
    result, look = _probed(cpu), probe_image(small_game(cpu), [TEXT_VA])
    document = probe_document("0" * 64, look, result)
    best, wanted = document["winning_profile"], [cpu, "-mb", "-O2"]
    found = [] if best["exact_anchors"] == 1 else ["no flags give the function"]
    if best["base_flags"] != wanted:
        found.append(f"{best['base_flags']} is named, not {wanted}")
    if f"with `{' '.join(wanted)}`: 1 of 1 exact" not in report_text(document):
        found.append("the text for people does not name the flags")
    if ("mul.l" in look.bands[0].isa) != (cpu == SH2):
        found.append(f"instructions of the SH-2 alone: {dict(look.bands[0].isa)}")
    return found


def _instruction_difference(match: FunctionMatch) -> bool:
    # compare_function describes the first differing instruction as "+offset: compiled | game".
    return bool(not match.exact and match.instructions > 0 and match.differences
                and re.fullmatch(r"\+0x[0-9a-f]+: .+ \| .+", match.differences[0]))


def _failed_comparison() -> list[Outcome]:
    failure = "compiler failed before comparison"
    found = []
    for count, text in ((0, failure), (1, failure), (0, "+0x0: mov | mul.l")):
        match = FunctionMatch(False, 0.0, count, (text,))
        codes = () if _instruction_difference(match) else ("no comparison",)
        found.append(Outcome(f"{count} instructions: {text}", codes))
    return found


def _other_cpu() -> list[Outcome]:
    """Every wrong-CPU trial must actually compare instructions and find a difference."""
    found = []
    for cpu, other in ((SH1, SH2), (SH2, SH1)):
        trials = [trial for trial in _probed(cpu).trials if other in trial.flags]
        differences, missing = [], [] if trials else ["any trial"]
        for trial in trials:
            match = trial.matches[FUNCTION]
            if _instruction_difference(match):
                differences.append(match.differences[0])
            else:
                missing.append(f"instruction mismatch with {' '.join(trial.flags)}: {match.differences}")
        found.append(Outcome(f"{cpu} game with {other}", tuple(differences[:1]), tuple(missing)))
    return found


FAULTS = {
    "flag_for_another_cpu_or_byte_order": _wrong_target,
    "missing_cpu_axis": _missing_cpu,
    "only_requested_cpu_refused": _refused_cpu,
    "probe_failure_as_instruction_difference": _failed_comparison,
    "two_cpus_at_once": _two_cpus,
    "default_cpu_before_the_chosen_one": _default_in_front,
}
CONTROLS = {
    "default_and_chosen_flags": _default_errors,
    "each_profile_names_one_cpu": _profile_errors,
    "sh2_is_named_if_both_do": _tie_errors,
}
COMPILED_FAULTS = {"game_probed_for_the_other_cpu": _other_cpu}
COMPILED_CONTROLS = {
    "sh1_game_is_found": lambda: _found_errors(SH1),
    "sh2_game_is_found": lambda: _found_errors(SH2),
}


def run_probe_plants() -> ShPlantResult:
    """Those that compile are left out where no GNU C is, which `gnu_compiler` tells."""
    if gnu_compiler() is None:
        return run_plants(FAULTS, CONTROLS)
    return run_plants({**FAULTS, **COMPILED_FAULTS}, {**CONTROLS, **COMPILED_CONTROLS})
