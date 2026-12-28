"""Faults of what a wave says of a function that stays open: a failure without its reason, one that is
told as another, one that is too long for the ledger, one that takes the place of what an outcome already
says, and a tool of Subtier 6D whose error costs all of that. All but the last two groups need no compiler:
the check here is a table that answers as the real one does."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from arch import ArchError
from core.wave import attempt_fixture
from core.wave.attempt_fixture import OTHER, REQUEST, STARTER, Checks, Seen, wave
from core.audit_checks import check_ledger
from core.wave.failure_reason import LAST_CHECK, MAX_REASON, blocker_of, open_reason
from core.headers.requests import list_requests
from core.wave.orch import Orchestrator
from core.wave.orch_attempts import AttemptLedger
from core.wave.orch_support import read_ledger
from core.wave.orch_types import Candidate, FunctionTask, Hooks, LedgerEntry, OrchSettings, Prepared
from core.ram_brake import RamBrake
from core.worker.sandbox import CheckResult
from core.wave.wave_fixture import run_wave, small_spec, writes
from formats import FormatError
from matching.doctor import subtier_6d
from matching.cxx_source import SourceError
from matching.multi_ver import CompileError
from matching.variant_compile import FunctionBackend, MatchGoal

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


def _is_reason(text: str) -> bool:
    """Whether the ledger can hold it as one line."""
    return 0 < len(text) <= MAX_REASON and text.isascii() and text.isprintable()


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
        faults[f"{name} is told as it came"] = not _is_reason(reason)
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


def absent_plants(folder: Path) -> tuple[Checks, Checks]:
    """Absent compilers together with what the last source did: neither may cost the other its place."""
    faults, controls = {}, {}
    error = f"V1: exit code 2: work.cpp(1) : error C2065: {'x' * 500}"
    for count in (1, 12, 30, 200):
        absent = f"no compiler here for {', '.join(f'V{number}' for number in range(count))}"
        for name, check in (
            ("a long error", CheckResult(0.0, builds=("W1",), detail=error)),
            ("a refusal", CheckResult(0.0, detail="compile failed: not compiled: inline assembler: __asm")),
            ("a near miss", CheckResult(0.4, builds=("W1",), detail=_DIFF)),
        ):
            reason, shown = open_reason(absent, check), f"{count} absent compilers and {name}"
            faults[f"{shown}: too long a reason"] = not _is_reason(reason)
            is_told = f"; {LAST_CHECK}" in reason
            faults[f"{shown}: the last check is lost or made up"] = is_told != (name != "a near miss")
            controls[f"{shown}: the compilers come first"] = absent.startswith(blocker_of(reason).rstrip("."))
    refusal = "not compiled: inline assembler: __asm"
    names = tuple(f"V{number}" for number in range(9, 60))
    for name, missing in (("one", names[:1]), ("many", names)):
        entry = _wave(folder, f"refused {name}", f"compile failed: {refusal}", missing_builds=missing).entry
        faults[f"{name} absent: the refusal is not told"] = not entry.reason.endswith(LAST_CHECK + refusal)
        entry = _wave(folder, f"exact {name}", "", 1.0, missing_builds=missing).entry
        faults[f"{name} absent: too long a reason of an exact source"] = not _is_reason(entry.reason)
        controls[f"{name} absent: it is capped"] = entry.outcome == "MODE_B_CAPPED"
    nothing = "no build of it has a compiler on this machine"
    entry = _wave(folder, "no build", nothing, missing_builds=("V9",)).entry
    controls["that nothing was compiled is said once"] = entry.reason == "no compiler here for V9"
    return faults, controls


def raised_plants(folder: Path) -> tuple[Checks, Checks]:
    """The check of a real wave raises where an object has no such function."""
    faults, controls = {}, {}
    for number, (name, text) in enumerate({
        "a short error": "no symbol 'f' in work.obj",
        "a long error": "no symbol 'f' in work.obj" + ", nor in another" * 90,
        "an error of many lines": "no symbol 'f' in work.obj\r\n\tb\xe4d \u202e\x1b[31m\nmore",
    }.items()):  # fmt: skip

        def check(task: FunctionTask, data: bytes, text: str = text) -> CheckResult:
            raise FormatError(text)

        hooks = Hooks(lambda task: Prepared(STARTER, "# f\n", "", "pass\n"), check)
        home = folder / str(number)
        home.mkdir()
        waves = Orchestrator(hooks, home, OrchSettings(), ram_brake=RamBrake(sampler=lambda: 10.0))
        entry = waves.run_wave([FunctionTask("f")]).entries["f"]
        faults[f"{name} is swallowed"] = "FormatError: no symbol 'f' in work.obj" not in entry.reason
        faults[f"{name} is no line of the ledger"] = not _is_reason(entry.reason)
        controls[f"{name}: the function is open"] = not entry.is_match
    return faults, controls


def tool_plants(folder: Path) -> tuple[Checks, Checks]:
    """What a source makes the tools of 6B and 6D raise is no failure of these tools."""
    faults, controls = {}, {}

    def raised(call: Callable[[], object]) -> object:
        try:
            return call()
        except Exception as error:
            return error

    known = {"arch": "x86_32", "compiler": "msvc6.5_sp5"}
    tied = SimpleNamespace(source=STARTER, closed_by=None, stage="none", start=None)
    for error in (CompileError("C2065"), SourceError("f"), FormatError("no symbol 'f'"), ArchError("bad code")):

        def fails(*_: object, error: Exception = error, **__: object) -> None:
            raise error

        name, first = type(error).__name__, subtier_6d.BuildInput("V1", FunctionBackend(fails), MatchGoal(None, "f"))
        offered = raised(lambda: list(subtier_6d.proposals(STARTER, [first], **known)))
        faults[f"{name} of the first compile ends the wave of the function"] = offered != []
        faults[f"{name} of the doctor's compile does"] = (
            raised(lambda: subtier_6d.doctor_round(STARTER, first, **known)) is not None
        )
        tied.result = SimpleNamespace(source=STARTER)
        with (
            patch.object(subtier_6d, "permute_near_miss", lambda *_, **__: tied),
            patch.object(subtier_6d, "_is_tied", lambda _: True),
            patch.object(subtier_6d, "_site", lambda *_: None),
            patch.object(subtier_6d, "solve_builds", fails),
        ):
            offered = raised(lambda: list(subtier_6d.proposals(STARTER, [first], **known)))
        faults[f"{name} of the tie-break solver costs what the permuter found"] = (
            not isinstance(offered, list) or [one.source for one in offered] != [STARTER]
        )
    with patch.object(subtier_6d, "permute_near_miss", side_effect=KeyError("a bug")):
        controls["a fault of the tools' own is not hidden"] = isinstance(
            raised(lambda: list(subtier_6d.proposals(STARTER, [first], **known))), KeyError
        )
    return faults, controls


def lost_plants(folder: Path) -> tuple[Checks, Checks]:
    """MSVC 6 and Subtier 6D over sources that compile to an object without the function."""
    wanted, starter = "int f(int a) { return a * 3 + 7; }\n", "int g;\n"
    faults, controls = {}, {}
    for number, (name, facts) in enumerate({
        "an open function": {}, "a capped one": {"mode_cap": "mode_b"}, "one that lacks a compiler": {"missing_builds": ("V9",)},
    }.items()):  # fmt: skip
        home = folder / str(number)
        worker = writes("int f(float a) { return 0; }\n") if not facts else None
        seen = run_wave(home, small_spec(home, wanted, starter, **facts), worker, tools=True)
        entry, said = seen.entry, f"{LAST_CHECK}V1: FormatError: no symbol '?f@@YAHH@Z' in work.obj"
        absent = "no compiler here for V9; " if "missing_builds" in facts else ""
        faults[f"{name}: the error takes the place of the last check"] = entry.reason != absent + said
        faults[f"{name}: it changes the outcome"] = entry.outcome != ("MODE_B_CAPPED" if facts else "UNMATCHED")
        faults[f"{name}: its best source is not kept"] = not AttemptLedger(home).history(_only_id(home))
        controls[f"{name}: the ledger has the same"] = seen.kept == entry
        if worker:
            faults["what the worker spent is forgotten"] = not (entry.attempts and entry.output_tokens)
    return faults, controls


def _only_id(home: Path) -> str:
    return next(iter(read_ledger(home).functions))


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


def request_plants(folder: Path) -> tuple[Checks, Checks]:
    """The text of a worker or of a tool as the reason: an `#include` that tampers, a request's ID."""
    faults, controls = {}, {}
    includes = {
        "another script": '#include\t"../b\u00e4d.h"',
        "control bytes": '#include "../a\x1b[31m\u202e.h"',
    }  # fmt: skip
    for number, (name, line) in enumerate(includes.items()):
        entry = _wave(folder, f"i{number}", "", 0.0, f"{line}\n{OTHER}", tampers=False).entry
        faults[f"6C, an include of {name}: no line of the ledger"] = not _is_reason(entry.reason)
        controls[f"6C, an include of {name}: it is told as tampering"] = (
            entry.outcome == "TAMPER" and ".." in entry.reason and LAST_CHECK not in entry.reason
        )
    path = "../" * 90 + "secret_header.h"
    entry = _hooked(folder / "reads", worker=lambda _, request: request.sandbox.read_text(path))
    faults["6C, a file far outside is read: no line of the ledger"] = not _is_reason(entry.reason)
    controls["6C, a file far outside is read: it is told as tampering"] = entry.outcome == "TAMPER" and "../" in entry.reason
    names = {
        "that is long, of two lines, in another script": "hcr_" + "A" * 260 + "\ninjected_\u00e9",
        "that is long": "hcr_window_" + "Unit_" * 60 + "14_0badf00d", "that says nothing odd": REQUEST.request_id,
    }  # fmt: skip
    for number, (name, request_id) in enumerate(names.items()):
        request = replace(REQUEST, request_id=request_id)
        with patch.object(attempt_fixture, "REQUEST", request):
            asked = {"6C": (folder / f"n{number}", _wave(folder, f"n{number}", "", 0.0, OTHER, asks=True).entry)}
        near = CheckResult(0.4, detail=_DIFF)
        found = Candidate(STARTER.encode(), near, padding=14, request=request)
        home = folder / f"d{number}"
        asked["6D"] = (home, _hooked(home, near, subtier_6d=lambda *_, found=found: found))
        for tier, (home, entry) in asked.items():
            shown = f"{tier}, an ID {name}"
            if request_id != REQUEST.request_id:
                faults[f"{shown}: no line of the ledger"] = not _is_reason(entry.reason)
            else:
                controls[f"{shown}: the reason is the ID"] = entry.reason == request_id
            controls[f"{shown}: the outcome stays"] = entry.outcome == "HEADER_REQUEST"
            controls[f"{shown}: the ledger's file has the same"] = read_ledger(home).functions["f"] == entry
            controls[f"{shown}: the audit finds it in the queue"] = not _lost(home, list_requests(home))
            controls[f"{shown}: and misses it where it is gone"] = _lost(home, []) == ["lost-request"]
    return faults, controls


def _hooked(home: Path, check: CheckResult = CheckResult(0.4, detail=_DIFF), **tools: Callable) -> LedgerEntry:
    """What a wave with these tools says of its one function."""
    home.mkdir()
    hooks = Hooks(lambda _: Prepared(STARTER, "# f\n", "", "pass\n"), lambda *_: check, **tools)
    waves = Orchestrator(hooks, home, OrchSettings(), ram_brake=RamBrake(sampler=lambda: 10.0))
    return waves.run_wave([FunctionTask("f")]).entries["f"]


def _lost(home: Path, requests: list) -> list[str]:
    """What the audit warns of in this ledger."""
    warned: list[str] = []
    facts = SimpleNamespace(root=home, requests=requests, ledger=read_ledger(home))
    check_ledger(SimpleNamespace(facts=facts, warn=lambda code, *_: warned.append(code)))
    return warned


REASON_GROUPS: dict[str, Callable[[Path], tuple[Checks, Checks]]] = {
    "reason kinds": kind_plants, "reason kept": kept_plants, "reason absent": absent_plants, "reason asked": request_plants,
    "reason raised": raised_plants, "reason tools": tool_plants, "reason lost msvc": lost_plants,
    "reason msvc": compiled_reason_plants,
}  # fmt: skip
