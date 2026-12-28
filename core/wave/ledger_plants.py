"""Faults of what a wave remembers and of what it spends: matches lost or believed without proof,
builds without a compiler, dummy declarations taken for a match, and turns that buy nothing."""
from __future__ import annotations

import dataclasses
import hashlib
from pathlib import Path

from core.wave.attempt_plants import ATTEMPT_GROUPS
from core.wave.baseline_plants import baseline_plants
from core.worker.control_plants import control_plants
from core.cxx.definition_plants import form_plants
from core.worker.escape_plants import definition_plants, include_plants
from core.headers.requests import list_requests
from core.headers.live_header_plants import live_header_plants, retry_plants
from core.run_scope_plants import host_plants
from core.worker.sandbox import CheckResult, SessionLimits, WorkerTurn
from core.worker.sandbox_plants import run_session
from core.wave.verdict_memo import VerdictMemo, builds_of
from core.wave.calibrate_plants import calibration_plants, dead_end_plants
from core.wave.wave_fixture import WaveResult, run_wave, small_spec, writes
from core.wave.wave_plants import NEAR, WANTED, object_plants, seal_plants, source_plants
from core.worker.policy import SourcePolicy
from matching.doctor.doctor_fixtures import NEAR_MISSES, window_probe
from symbols.plant_report import PlantReport, judge_plants

Checks = dict[str, bool]
_WORSE = "int f(int a, int b) { return 0; }\n"
_LEAN = "enum { THREE = 3 };\n"
_SHARED = '#include "lean_context.h"\n' + WANTED.replace("* 3", "* THREE")


def _saved(folder: Path, result: WaveResult) -> bytes:
    """The source that the ledger names, if its hash is the one that the ledger gives."""
    entry = result.kept
    path = folder / entry.matched_source_path
    data = path.read_bytes() if entry.matched_source_path and path.is_file() else b""
    return data if hashlib.sha256(data).hexdigest() == entry.source_sha256 else b""


def _is_free(result: WaveResult) -> bool:
    return not (result.checks or result.asked or result.entry.output_tokens)


def ledger_plants(folder: Path) -> tuple[Checks, Checks]:
    faults, controls = {}, {}
    home, wrong = folder / "6c", writes(NEAR)
    spec = small_spec(home, WANTED, NEAR)
    first = run_wave(home, spec, writes(WANTED))
    second = run_wave(home, spec, wrong)
    third = run_wave(home, dataclasses.replace(spec, starter=_WORSE), wrong)

    def fails(*_: object) -> dict[str, str]:
        raise RuntimeError("the disk is gone")

    broken = run_wave(home, spec, wrong, verdict_keys=fails)
    absent = dataclasses.replace(spec.task, missing_builds=("V2",))
    capped = run_wave(home, dataclasses.replace(spec, task=absent), wrong)
    faults["6C: the winning source is not kept"] = _saved(home, first) != WANTED.encode()
    faults["6C: a second wave compiles or pays again"] = not _is_free(second)
    faults["a worse starter takes the match away"] = not (
        third.entry.is_match and third.kept.is_match and _saved(home, third) == WANTED.encode()
    )
    faults["a tool's error takes the match away"] = not broken.kept.is_match
    faults["a compiler that is gone takes the match away"] = not capped.kept.is_match
    controls["the first wave matched by its worker"] = first.entry.outcome == "MATCHED_6C"
    controls["the second still says so"] = second.entry.outcome == "MATCHED_6C"
    controls["the ledger keeps what the match had cost"] = third.kept.output_tokens == 100

    home, case = folder / "6d", next(one for one in NEAR_MISSES if one.name == "store-run")
    spec = small_spec(home, case.wanted, case.near)
    first = run_wave(home, spec, tools=True)
    saved = _saved(home, first)
    faults["6D: the winning source is not kept"] = not saved
    faults["6D: a second wave compiles or pays again"] = not _is_free(run_wave(home, spec))
    controls["6D matched, and by which rule"] = (
        first.entry.outcome == "MATCHED_6D" and first.entry.closed_by == "store-run"
    )
    if saved:
        (home / first.kept.matched_source_path).write_bytes(saved + b"// edited\n")
    faults["a saved source that was edited is believed"] = run_wave(home, spec).kept.is_match

    home = folder / "header"
    spec = small_spec(home, WANTED, NEAR, lean=_LEAN)
    run_wave(home, spec, writes(_SHARED))
    more = run_wave(home, dataclasses.replace(spec, lean_context=f"{_LEAN}struct New;\n"), wrong)
    controls["a new header that changes nothing: compiled once, no tokens"] = (
        more.entry.outcome == "MATCHED_6C" and (more.checks, more.asked) == (1, 0)
    )
    other = run_wave(home, dataclasses.replace(spec, lean_context="enum { THREE = 4 };\n"))
    faults["a match that the headers have undone is kept"] = (
        other.entry.is_match or other.kept.is_match
    )
    return faults, controls


def stamp_plants(folder: Path) -> tuple[Checks, Checks]:
    """What a match was verified under, as the index of examples asks for it."""
    loose = SourcePolicy(allow_asm=True, allow_tuning=True, allow_tu_local_inline=True)
    old = small_spec(folder, WANTED, WANTED, header_wave_id="old", policy=loose)
    new = small_spec(folder, WANTED, NEAR, header_wave_id="new")

    def says(result: WaveResult, headers: str, policy: SourcePolicy) -> bool:
        found = {name: getattr(result.kept, name) for name in policy.to_json()}
        return result.kept.is_match and result.kept.header_wave_id == headers and found == policy.to_json()

    first, again, strict = run_wave(folder, old), run_wave(folder, old), run_wave(folder, new)
    faults = {
        "a match hides its headers or what it was allowed": not says(first, "old", loose),
        "it does so once it is taken over": not says(again, "old", loose),
    }
    controls = {
        "verified again, it has the new headers and no allowance": says(strict, "new", SourcePolicy()),
        "which took a compile, for the policy is in the key": (again.checks, strict.checks) == (0, 1),
    }
    return faults, controls


def shared_plants(folder: Path) -> tuple[Checks, Checks]:
    """V1 and V2 are the same program, so one key stands for the function in both."""
    spec = small_spec(folder, WANTED, WANTED)
    (first,) = spec.builds
    job = dataclasses.replace(first.job, target=dataclasses.replace(first.job.target, build_id="V2"))
    second = dataclasses.replace(first, job=job, program=dataclasses.replace(first.program, key="V2"))
    both = dataclasses.replace(spec, builds=(first, second))

    def known(result: WaveResult) -> frozenset[str]:
        """The builds that the memo has for the ledger's keys."""
        memo = VerdictMemo(folder / "state" / "verdicts")
        found = [builds_of(memo.lookup(key)) for key in set(result.kept.verdict_keys.values())]
        return frozenset().union(*found)

    alone = run_wave(folder, spec)
    then = run_wave(folder, both)
    again = run_wave(folder, both)
    faults = {"a build is closed by the PASS of another": known(then) != {"V1", "V2"}}
    controls = {
        "the first build matched": alone.entry.is_match and known(alone) >= {"V1"},
        "both have one key": then.kept.verdict_keys.keys() == {"V1", "V2"} and then.passes == 1,
        "nothing is compiled once both are known": again.entry.is_match and _is_free(again),
    }
    return faults, controls


def gap_plants(folder: Path) -> tuple[Checks, Checks]:
    spec = small_spec(folder / "gap", WANTED, WANTED, missing_builds=("V2",))
    gap = run_wave(folder / "gap", spec, writes(WANTED))
    near = small_spec(folder / "near", WANTED, NEAR, missing_builds=("V2",))
    paid = run_wave(folder / "near", near, writes(WANTED))
    none = run_wave(folder / "none", dataclasses.replace(spec, builds=()), tools=True)
    whole = small_spec(folder / "whole", WANTED, WANTED)
    faults = {
        "a match although one build has no compiler": gap.is_accepted,
        "tokens for a function that can't be proven": paid.asked > 0 or paid.is_accepted,
        "a function that no build can compile": none.is_accepted,
    }
    controls = {
        "it is capped, and says why": gap.entry.outcome == "MODE_B_CAPPED"
        and "V2" in gap.entry.reason,
        "it is capped without any compiler too": none.entry.outcome == "MODE_B_CAPPED",
        "the same with every compiler": run_wave(folder / "whole", whole).entry.is_match,
    }
    return faults, controls


def padding_plants(folder: Path) -> tuple[Checks, Checks]:
    """A function that matches only once 14 declarations stand before it, which nobody knows."""
    probe = window_probe("V1", "6.4", 0)
    spec = small_spec(folder, probe.goal.target, probe.source, version="6.4", unit="Item.cpp")
    done = run_wave(folder, spec, tools=True)
    queued = [item.request for item in list_requests(folder, "queued")]
    faults = {
        "dummy declarations make a match": done.is_accepted,
        "a source with dummies is kept": bool(done.kept.matched_source_path),
    }
    controls = {
        "the user is asked for the declarations": done.entry.outcome == "HEADER_REQUEST",
        "and is told how many": 0 < done.entry.padding_count <= 14,
        "the request says that it is dummy padding": [one.synthetic_pad for one in queued] == [True],
    }
    return faults, controls


def limit_plants(folder: Path) -> tuple[Checks, Checks]:
    def session(ratios: tuple[float, ...], key: str, limits: SessionLimits | None = None):
        turns: list[int] = []

        def worker(request) -> WorkerTurn:
            turns.append(request.attempt)
            request.sandbox.write_work(f"int f() {{ return {request.attempt}; }}\n")
            return WorkerTurn(1)

        found = iter(ratios)
        return run_session(worker, lambda _: CheckResult(next(found, ratios[-1])), key=key, limits=limits)

    creeping = session(tuple(0.5 + n / 1000 for n in range(16)), "creep")
    steady = session((0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7), "steady")
    case = next(one for one in NEAR_MISSES if one.name == "store-run")
    spec = small_spec(folder, case.wanted, case.near)
    near = run_wave(folder, spec, writes(case.near), tools=True)
    faults = {
        "gains of a thousandth buy turn after turn": creeping.attempts > 3,
        "more than five attempts": steady.attempts > 5,
        "a worker is paid for what the doctor closes": near.asked > 0,
    }
    controls = {
        "the best source is kept, however small its gain": creeping.best_ratio == 0.502,
        "real progress is no stall": steady.outcome == "ATTEMPT_CAP",
        "the doctor closed it in 6B": (near.entry.outcome, near.entry.closed_by)
        == ("MATCHED_6B", "doctor"),
    }
    return faults, controls


GROUPS = {
    "calibration": calibration_plants, "dead ends": dead_end_plants,
    "source": source_plants, "seal": seal_plants, "object": object_plants,
    "ledger": ledger_plants, "stamps": stamp_plants, "shared": shared_plants, "gap": gap_plants, "padding": padding_plants, "limits": limit_plants,
    "control bytes": lambda _: control_plants(), "includes": include_plants, "defined": definition_plants, "forms": form_plants,
    "headers": live_header_plants, "retry": retry_plants, "baseline": baseline_plants, "host": host_plants, **ATTEMPT_GROUPS,
}  # fmt: skip


def run_wave_plants(folder: Path) -> dict[str, PlantReport]:
    """The result of each group, each in its own part of the empty `folder`."""
    found = {}
    for name, group in GROUPS.items():
        (folder / name).mkdir()
        found[name] = judge_plants(*group(folder / name))
    return found
