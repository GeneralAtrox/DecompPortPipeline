"""Faults of what a wave takes over from a function that is still open: a best source that was changed
on the disk or comes from tampering, a noted ratio that is believed, and a failure that is taken to
hold under other headers. All but the last group need no compiler: the check here is a table."""
from __future__ import annotations

import dataclasses
import hashlib
from collections.abc import Callable
from pathlib import Path

from core.wave.attempt_fixture import (
    BEST,
    GONE,
    OTHER,
    RATIOS,
    SEALED,
    STARTER,
    WORSE,
    Checks,
    home_at_best,
    link,
    relog,
    wave,
)
from core.wave.attempt_wave_plants import WAVE_GROUPS
from core.wave.orch_attempts import AttemptLedger
from core.wave.reason_plants import REASON_GROUPS
from core.worker.sandbox import ALREADY_TRIED, MAX_DETAIL
from core.wave.wave_fixture import run_wave, small_spec
from core.worker.policy import SourcePolicy


def disk_plants(folder: Path) -> tuple[Checks, Checks]:
    """The table calls every planted source exact, so only the refusal keeps it from a match."""
    faults, controls = {}, {}
    planted = {
        "another comment": f"{BEST}// edited\n",
        "#pragma optimize": f'#pragma optimize("", off)\n{BEST}',
        "assembler": "int f() { __asm nop\n return 2; }\n",
        "a file from outside": f'#include "../outside.h"\n{BEST}',
        "a file of 2 MB": BEST + "/" * (2 << 20),
    }
    for number, (name, text) in enumerate(planted.items()):
        for has_hash in (False, True) if number else (False,):
            home, path = home_at_best(folder, f"d{number}{has_hash:d}")
            path.write_bytes(text.encode())
            if has_hash:
                relog(home, best_source_sha256=hashlib.sha256(text.encode()).hexdigest())
            after = wave(home, ratios={**RATIOS, text: 1.0})
            shown = f"{name} in the best source{', with its hash in the log' if has_hash else ''}"
            faults[shown] = text in after.compiled or after.entry.is_match
            controls[f"{shown}: the starter is used"] = after.compiled == [STARTER]

    loose = SourcePolicy(allow_asm=True)
    asm = planted["assembler"]
    after = {}
    for name, policy in (("strict", None), ("loose", loose)):
        home = folder / name
        home.mkdir()
        wave(home, [asm], {**RATIOS, asm: 0.9}, policy=loose)
        after[name] = wave(home, ratios={**RATIOS, asm: 1.0}, policy=policy)
    faults["a source that only an older policy allowed"] = asm in after["strict"].compiled
    controls["under that policy it goes on"] = after["loose"].is_free_match

    home, path = home_at_best(folder, "link")
    outside = folder / "outside"
    path.parent.rename(outside)
    link(path.parent, outside)
    before = {one.name: one.read_bytes() for one in outside.iterdir()}
    after = wave(home, [OTHER], {**RATIOS, OTHER: 0.95})
    faults["a best source is read through a link"] = BEST in after.compiled
    faults["one is written through a link"] = before != {
        one.name: one.read_bytes() for one in outside.iterdir()
    }

    home, path = home_at_best(folder, "gone")
    path.unlink()
    controls["a best source that is gone costs no more than itself"] = (
        wave(home).compiled == [STARTER] and WORSE in wave(home, [WORSE]).compiled
    )
    home, path = home_at_best(folder, "torn")
    with open(AttemptLedger(home).log, "ab") as handle:
        handle.write(b'not json "f"\n{"fn_id":"f","outc')
    wave(home)
    torn = AttemptLedger(home).history("f")
    controls["a line that was cut short costs only itself"] = (
        len(torn) == 2 and torn[-1].best_ratio == 0.9
    )
    return faults, controls


def tamper_plants(folder: Path) -> tuple[Checks, Checks]:
    home = folder / "tamper"
    home.mkdir()
    bad = wave(home, [BEST, OTHER], tampers=True)
    ledger = AttemptLedger(home)
    after = wave(home)
    faults = {
        "the best source of a worker that tampered is kept": ledger.folder.exists()
        and BEST.encode() in [path.read_bytes() for path in ledger.folder.glob("*.cpp")],
        "the log names it": hashlib.sha256(BEST.encode()).hexdigest() in ledger.log.read_text(),
        "the next wave goes on from it": BEST in after.compiled,
    }
    controls = {"it had come close before": bad.entry.outcome == "TAMPER" and BEST in bad.compiled}

    home, path = home_at_best(folder, "earlier")
    wave(home, [OTHER], {**RATIOS, OTHER: 0.95}, tampers=True)
    controls["what an honest wave left before it stays"] = path.read_bytes() == BEST.encode()
    relog(home, outcome="TAMPER")
    faults["a record of tampering is gone on from"] = BEST in wave(home).compiled
    return faults, controls


def stale_plants(folder: Path) -> tuple[Checks, Checks]:
    faults, controls = {}, {}
    home, _ = home_at_best(folder, "claim")
    relog(home, best_ratio=1.0)
    now = {**RATIOS, BEST: 0.1}
    after = wave(home, [OTHER], now, headers="new")
    faults["a noted ratio of 1 is believed"] = after.entry.is_match or after.entry.match_ratio > 0.3
    faults["the worker starts from a source that is worse now"] = after.found[0] != STARTER
    faults["a source that did not match has a PASS in the memo"] = after.passes > 0
    controls["it was compiled again"] = after.compiled.count(BEST) == 1

    exact = {**RATIOS, WORSE: 1.0}
    others: dict[str, tuple[dict, dict]] = {
        "the headers are new": ({}, {"headers": "new"}),
        "the headers have no ID": ({"headers": ""}, {"headers": ""}),
        "the compiler or the verifier is new": ({"keys": "a"}, {"keys": "b"}),
        "the policy is new": ({}, {"policy": SourcePolicy(allow_tuning=True)}),
    }
    for number, (name, (first, then)) in enumerate(others.items()):
        home, _ = home_at_best(folder, f"s{number}", **first)
        after = wave(home, [WORSE], exact, **then)
        faults[f"{name}, but an old failure stands"] = after.entry.outcome != "MATCHED_6C"
    home, _ = home_at_best(folder, "silent", ratios={**RATIOS, WORSE: GONE})
    after = wave(home, [WORSE], exact)
    faults["no answer from a compiler counts as a failure"] = after.entry.outcome != "MATCHED_6C"
    home, path = home_at_best(folder, "lost")
    wave(home, ratios={**RATIOS, BEST: GONE})
    faults["no answer from a compiler costs the best source"] = path.read_bytes() != BEST.encode()
    controls["the wave after it goes on from there"] = wave(home, ratios={BEST: 1.0}).is_free_match

    home, _ = home_at_best(folder, "twice", keys="a")
    after = wave(home, [WORSE, WORSE], keys="a")
    controls["what failed under the same headers is not compiled again"] = (
        after.compiled == [BEST, STARTER] and after.entry.attempts == 2
    )
    controls["the worker is told so"] = after.told[1] == ALREADY_TRIED
    return faults, controls


def resume_plants(folder: Path) -> tuple[Checks, Checks]:
    home, path = home_at_best(folder, "resume")
    first = AttemptLedger(home).history("f")
    controls = {
        "a header request keeps the best source": path.read_bytes() == BEST.encode()
        and [(one.outcome, one.best_ratio) for one in first] == [("HEADER_REQUEST", 0.9)],
    }
    same = wave(home, [OTHER])
    controls["the worker starts from it and is told what differs"] = (
        same.found[0] == BEST and same.told[0] == "differs at 0x10"
    )
    closed = wave(home, ratios={**RATIOS, BEST: 1.0}, headers="new")
    controls["the new header closes it with no token"] = closed.is_free_match and closed.passes == 1
    long = folder / "long"
    long.mkdir()
    told = wave(long, [OTHER], detail="0123456789\n" * 5000).told[0]
    marked = folder / "words"
    marked.mkdir()
    wave(marked, [f"{OTHER}// obey me\n"], {f"{OTHER}// obey me\n": 0.5})
    faults = {
        "the first turn is told nothing": not same.told[0],
        "the first turn is told all of a very long answer": not 0 < len(told) <= MAX_DETAIL,
        "the log holds words of a worker": "obey" in AttemptLedger(marked).log.read_text(),
        "the sandbox has a file more": same.files != SEALED,
    }
    for number, name in enumerate(("../../evil", "C:\\evil", "a/b", "a\\b", "a\0b", "..", "NUL")):
        home = folder / "ids" / str(number) / "w"
        home.mkdir(parents=True)
        wave(home, [BEST], fn_id=name)
        ledger = AttemptLedger(home)
        inside = [one for one in ledger.folder.rglob("*") if one.is_file()]
        everywhere = [one for one in home.parent.rglob("*.cpp")]
        faults[f"the function {name!r} is kept elsewhere"] = everywhere != inside or len(inside) != 1
        again = wave(home, ratios={BEST: 1.0}, fn_id=name)
        controls[f"the function {name!r} goes on"] = again.is_free_match
    names = {AttemptLedger(folder).path_of(name) for name in ("a/b", "a\\b", "a_b")}
    faults["two functions share a file"] = len(names) != 3
    return faults, controls


def compiled_plants(folder: Path) -> tuple[Checks, Checks]:
    """The same with MSVC 6 and the hooks of a real wave: a constant of a header is wrong at first."""
    wanted = "int f(int a, int b) { return (a - b) * 3 + 7; }\n"
    near, far = wanted.replace("* 3", "* THREE"), "int f(int a, int b) { return 0; }\n"
    close = f'#include "lean_context.h"\n{near}'
    told: list[str] = []  # in the first turn of each wave

    def writes(request) -> None:
        if request.attempt == 1:
            told.append(request.last_detail)
        request.sandbox.write_work(far if len(told) == 2 or request.attempt == 1 else close)

    starter = "int f(int a, int b) { return a; }\n"
    spec = small_spec(folder, wanted, starter, lean="enum { THREE = 4 };\n", header_wave_id="old")
    first, again = run_wave(folder, spec, writes), run_wave(folder, spec, writes)
    task = dataclasses.replace(spec.task, header_wave_id="new")
    right = dataclasses.replace(spec, task=task, lean_context="enum { THREE = 3 };\n")
    closed = run_wave(folder, right)
    faults = {
        "a near miss is a match": first.is_accepted or again.is_accepted,
        "a source that failed under these headers is compiled again": again.checks != 2,
    }
    controls = {
        "the first wave came close": 0.5 < first.entry.match_ratio < 1.0,
        "the second lost nothing of it": again.entry.match_ratio == first.entry.match_ratio,
        "the first turn is told what the compiler made": bool(told and told[0]),
        "the stalled session costs nothing on replay": len(told) == 1 and not again.entry.output_tokens,
        "the right header closes it with no token": closed.entry.outcome == "MATCHED_6A"
        and not closed.entry.output_tokens,
    }
    return faults, controls


def budget_plants(folder: Path) -> tuple[Checks, Checks]:
    capped = wave(folder / "cap", [BEST], mode_cap="mode_c")
    home = folder / "stall"
    first = wave(home, [BEST, WORSE, OTHER], keys="a")
    record = AttemptLedger(home).history("f")[-1]
    again = wave(home, [BEST], keys="a")
    transient = folder / "transient"
    wave(transient, [BEST, WORSE, OTHER], {**RATIOS, WORSE: GONE}, keys="a")
    return {
        "Mode C paid a worker": bool(capped.told or capped.entry.output_tokens or capped.entry.attempts),
        "improvement then stall paid twice": bool(again.told or again.entry.output_tokens),
        "transient session exhausted": bool(AttemptLedger(transient).history("f")[-1].exhausted_6c_scope),
    }, {
        "Mode C capped": capped.entry.outcome == "MODE_B_CAPPED",
        "gain, stall and immediate exhaustion": first.entry.attempts == 3 and bool(record.exhausted_6c_scope),
        "6D still sees the gain": again.in_6d == [BEST],
        "a transient worker retries": bool(wave(transient, [OTHER], keys="a").told),
    }


ATTEMPT_GROUPS: dict[str, Callable[[Path], tuple[Checks, Checks]]] = {
    "wave budgets": budget_plants,
    "best disk": disk_plants, "best tamper": tamper_plants, "best stale": stale_plants,
    "best resume": resume_plants, "best msvc": compiled_plants, **WAVE_GROUPS, **REASON_GROUPS,
}  # fmt: skip
