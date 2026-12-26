"""Faults of what a wave says of a function that stays open: a failure without its reason, one that is
told as another, and a reason that takes the place of what an outcome already says. All but the last
group need no compiler: the check here is a table that answers as the real one does."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from core.attempt_fixture import OTHER, REQUEST, STARTER, Checks, Seen, wave
from core.failure_reason import LAST_CHECK, MAX_REASON, blocker_of
from core.orch import Orchestrator
from core.orch_types import FunctionTask, Hooks, OrchSettings, Prepared
from core.ram_brake import RamBrake
from core.sandbox import CheckResult
from core.wave_fixture import run_wave, small_spec, writes
from formats import FormatError

_MSVC = "work.cpp\nC:\\tmp\\dp-1a2b\\work.cpp(3) : error C2065: 'param_2' : undeclared identifier"
_DIFF = "V1: 41.50% match\nreloc 0x4: `_a` in place of `_b`\n\n  mov eax, 1 | mov eax, 2"
# the answer of the check, its ratio, and what the reason has to say
_ANSWERS = {
    "a compile error of MSVC": (
        f"V1 (same error in V2, V3): exit code 2: {_MSVC}", 0.0,
        "V1: compile error: work.cpp(3) : error C2065: 'param_2' : undeclared identifier",
    ),
    "one behind many warnings": (
        "V1: exit code 2: " + "work.cpp(1) : warning C4700: x\n" * 40 + "work.cpp(9) : error C2511: 'f'", 0.0,
        "V1: compile error: work.cpp(9) : error C2511: 'f'",
    ),
    "a compile error of CodeWarrior": (
        "V1: exit code 1: ### mwcceppc.exe Compiler:\n#    File: work.cpp\n#   Error:       ^\n"
        "#   undefined identifier 'param_2'", 0.0, "V1: compile error: undefined identifier 'param_2'",
    ),
    "a compile error of GCC": (
        "V1: exit code 1: work.c: In function 'f':\nwork.c:3:5: error: 'x' undeclared", 0.0,
        "V1: compile error: work.c:3:5: error: 'x' undeclared",
    ),
    "a source without the function": (
        "V1: no symbol '?f@@YAHXZ' in work.obj", 0.0, "V1: FormatError: no symbol '?f@@YAHXZ' in work.obj",
    ),
    "a refusal by the policy": (
        "not compiled: inline assembler: __asm", 0.0, "not compiled: inline assembler: __asm",
    ),
    "a source that differs": (_DIFF, 0.415, "V1: mismatch, 41.50% match; reloc 0x4: `_a` in place of `_b`"),
}  # fmt: skip


def _wave(folder: Path, name: str, detail: str, ratio: float = 0.0, *script: str, **options: object) -> Seen:
    home = folder / name
    home.mkdir()
    return wave(home, script, {STARTER: ratio, OTHER: ratio}, detail=detail, **options)


def kind_plants(folder: Path) -> tuple[Checks, Checks]:
    faults, controls = {}, {}
    said = {}
    for number, (name, (detail, ratio, wanted)) in enumerate(_ANSWERS.items()):
        seen = _wave(folder, f"k{number}", detail, ratio)
        reason = said[name] = seen.entry.reason
        faults[f"{name}: the reason is empty"] = not reason
        faults[f"{name}: it is not in the ledger's file"] = seen.kept is None or seen.kept.reason != reason
        controls[f"{name} is told"] = reason == LAST_CHECK + wanted and seen.entry.outcome == "UNMATCHED"
    faults["two kinds of failure read the same"] = len(set(said.values())) != len(_ANSWERS)
    faults["a source that did compile is told as a compile error"] = (
        "compile error" in said["a source that differs"] + said["a source without the function"]
    )
    faults["the folder of a compile is told"] = "dp-1a2b" in said["a compile error of MSVC"]

    odd = {
        "a very long line": "V1: exit code 2: work.cpp(1) : error C2065: " + "x" * 5000,
        "control bytes and other scripts": "V1: exit code 2: work.cpp(1) : error C2065: \x1b[31m\u202e\x07 b\xe4d\r\n\tz",
    }
    for number, (name, detail) in enumerate(odd.items()):
        reason = _wave(folder, f"o{number}", detail).entry.reason
        is_line = len(reason) <= MAX_REASON and reason.isascii() and reason.isprintable()
        faults[f"{name} is told as it came"] = not is_line
        controls[f"{name}: the error is told"] = "error C2065" in reason
        faults[f"{name} is told another way the next time"] = (
            _wave(folder, f"again{number}", detail).entry.reason != reason
        )
    faults["a check that says nothing leaves no reason"] = not _wave(folder, "mute", "").entry.reason
    return faults, controls


def kept_plants(folder: Path) -> tuple[Checks, Checks]:
    """What an outcome says already is not written over."""
    detail = f"V1: exit code 2: {_MSVC}"
    asked = _wave(folder, "asked", detail, 0.0, OTHER, asks=True)
    tampered = _wave(folder, "tampered", detail, 0.0, OTHER, tampers=True)
    absent = "no compiler here for V9"
    near, broken = (
        _wave(folder, f"absent{ratio}", text, ratio, missing_builds=("V9",)).entry
        for text, ratio in ((_DIFF, 0.415), (detail, 0.0))
    )
    capped = _wave(folder, "capped", detail, mode_cap="mode_b").entry
    matched = _wave(folder, "matched", detail, 1.0).entry
    faults = {
        "a header request loses its ID": asked.entry.reason != REQUEST.request_id,
        "the tampering is written over": not tampered.entry.reason or LAST_CHECK in tampered.entry.reason,
        "the missing compiler is written over": not all(e.reason.startswith(absent) for e in (near, broken)),
        "a failure stands as what blocks the function": bool(blocker_of(capped.reason)),
        "the failure becomes part of the blocker": blocker_of(near.reason) != absent
        or blocker_of(broken.reason) != absent,
        "a match has a reason": bool(matched.reason),
    }
    controls = {
        "the request is one": asked.entry.outcome == "HEADER_REQUEST",
        "the tampering is found": tampered.entry.outcome == "TAMPER",
        "the match is one": matched.is_match,
        "a capped function says what its last source did": capped.outcome == "MODE_B_CAPPED"
        and "error C2065" in capped.reason,
    }
    return faults, controls


def raised_plants(folder: Path) -> tuple[Checks, Checks]:
    """The check of a real wave raises where an object has no such function."""

    def check(task: FunctionTask, data: bytes) -> CheckResult:
        raise FormatError("no symbol 'f' in work.obj")

    hooks = Hooks(lambda task: Prepared(STARTER, "# f\n", "", "pass\n"), check)
    waves = Orchestrator(hooks, folder, OrchSettings(), ram_brake=RamBrake(sampler=lambda: 10.0))
    entry = waves.run_wave([FunctionTask("f")]).entries["f"]
    return {"the error is swallowed": "no symbol 'f'" not in entry.reason}, {
        "the function is open": not entry.is_match
    }


def compiled_reason_plants(folder: Path) -> tuple[Checks, Checks]:
    """MSVC 6 and the hooks of a real wave."""
    wanted = "int f(int a) { return a * 3 + 7; }\n"
    sources = {
        "a type that is not declared": ("int f(Town *a) { return 0; }\n", "compile error: work.cpp(1) : error C"),
        "another overload": ("int f(float a) { return 0; }\n", "no symbol"),
        "another constant": (wanted.replace("7", "9"), "mismatch, "),
        "assembler": ("int f(int a) { __asm nop\n return 0; }\n", "not compiled: inline assembler"),
    }
    faults, controls = {}, {}
    for number, (name, (source, said)) in enumerate(sources.items()):
        for by, starter, worker in (("starter", source, None), ("worker", "int g;\n", writes(source))):
            home = folder / f"{by}{number}"
            seen = run_wave(home, small_spec(home, wanted, starter), worker)
            shown = f"{name}, from the {by}"
            faults[f"{shown}: there is no reason"] = not seen.entry.reason or seen.kept != seen.entry
            if by == "starter":
                controls[f"{shown}: it is told"] = said in seen.entry.reason
    return faults, controls


REASON_GROUPS: dict[str, Callable[[Path], tuple[Checks, Checks]]] = {
    "reason kinds": kind_plants, "reason kept": kept_plants, "reason raised": raised_plants,
    "reason msvc": compiled_reason_plants,
}  # fmt: skip
