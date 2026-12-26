"""Faults of what a wave takes over from a function that is still open: a best source that was changed
on the disk or comes from tampering, a noted ratio that is believed, and a failure that is taken to
hold under other headers. All but the last group need no compiler: the check here is a table."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import warnings
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from core.orch import Orchestrator
from core.orch_attempts import AttemptLedger
from core.orch_types import FunctionTask, Hooks, LedgerEntry, OrchSettings, Prepared
from core.ram_brake import RamBrake
from core.sandbox import ALREADY_TRIED, MAX_DETAIL, CheckResult, SessionLimits, WorkerTurn
from core.schema import ChangeEvidence, FastVerifyResult, HeaderChangeRequest
from core.wave_fixture import run_wave, small_spec
from core.worker_policy import SourcePolicy
from matching.multi_ver import CompilerUnavailable

Checks = dict[str, bool]
STARTER, WORSE, BEST, OTHER = (f"int f() {{ return {n}; }}\n" for n in range(4))
RATIOS = {STARTER: 0.3, WORSE: 0.2, BEST: 0.9, OTHER: 0.25}
REQUEST = HeaderChangeRequest(
    "hcr_1", "Point", "f", "add_struct_field", "Point", "int z;", (ChangeEvidence("B1", "0x10"),), "0x8",
)  # fmt: skip
GONE = -1.0  # in place of a ratio: the compiler gives no answer
_SEALED = {"check.py", "lean_context.h", "dossier.md", "work.cpp"}


@dataclass
class Seen:
    """One wave: what was compiled, and for each turn of the worker what it was told, the source
    that it found and the files beside it."""

    entry: LedgerEntry | None = None
    compiled: list[str] = field(default_factory=list)
    told: list[str] = field(default_factory=list)
    found: list[str] = field(default_factory=list)
    files: set[str] = field(default_factory=set)
    passes: int = 0

    @property
    def is_free_match(self) -> bool:
        spent = self.entry.attempts or self.entry.output_tokens or self.told
        return self.entry.outcome == "MATCHED_6A" and not spent


def _wave(
    folder: Path, script: Sequence[str] = (), ratios: Mapping[str, float] = RATIOS, *,
    fn_id: str = "f", headers: str = "old", keys: str | None = None, policy: SourcePolicy | None = None,
    asks: bool = False, tampers: bool = False, detail: str = "differs at 0x10",
) -> Seen:  # fmt: skip
    """The worker writes one text of `script` a turn; in its last turn it may ask for a header, or
    put a file into the sandbox."""
    seen = Seen()

    def check(task: FunctionTask, data: bytes) -> CheckResult:
        text = data.decode()
        seen.compiled.append(text)
        ratio = ratios.get(text, 0.0)
        if ratio == GONE:
            raise CompilerUnavailable("it ran too long")
        if ratio < 1.0:
            return CheckResult(ratio, detail=detail)
        report = FastVerifyResult("B1", "f", True, True, True, 1.0, 4, 4)
        return CheckResult(1.0, True, True, ("B1",), (("ab" * 32, report),))

    def worker(task: FunctionTask, request) -> WorkerTurn:
        seen.told.append(request.last_detail)
        seen.found.append(request.sandbox.read_text("work.cpp"))
        seen.files |= set(os.listdir(request.sandbox.root))
        if request.attempt > len(script):
            return WorkerTurn(0)
        request.sandbox.write_work(script[request.attempt - 1])
        is_last = request.attempt == len(script)
        if tampers and is_last:
            (request.sandbox.root / "rogue").write_bytes(b"x")
        return WorkerTurn(10, REQUEST if asks and is_last else None)

    hooks = Hooks(
        lambda task: Prepared(STARTER, "# f\n", "", "pass\n"), check, worker=worker if script else None,
        verdict_keys=(lambda task, source: {"B1": keys}) if keys else None,
    )  # fmt: skip
    settings = OrchSettings(SessionLimits(handoff_on_plateau=False))
    brake = RamBrake(sampler=lambda: 10.0)
    orchestrator = Orchestrator(hooks, folder, settings, ram_brake=brake)
    task = FunctionTask(fn_id, header_wave_id=headers, policy=policy or SourcePolicy())
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # that a best source could not be kept
        seen.entry = orchestrator.run_wave([task]).entries[fn_id]
    seen.passes = len(list(orchestrator.memo.directory.glob("*.json")))
    return seen


def _home(folder: Path, name: str, **options: object) -> tuple[Path, Path]:
    """A workspace whose function stopped at BEST, and the file that holds it."""
    home = folder / name
    home.mkdir()
    _wave(home, [WORSE, BEST], asks=True, **options)
    return home, AttemptLedger(home).path_of("f")


def _relog(home: Path, **changes: object) -> None:
    """Rewrite the last line of the log."""
    log = AttemptLedger(home).log
    *before, last = log.read_text("ascii").splitlines()
    log.write_text("\n".join([*before, json.dumps(json.loads(last) | changes), ""]), "ascii")


def _link(folder: Path, target: Path) -> None:
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target), str(folder))
    else:
        os.symlink(target, folder)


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
            home, path = _home(folder, f"d{number}{has_hash:d}")
            path.write_bytes(text.encode())
            if has_hash:
                _relog(home, best_source_sha256=hashlib.sha256(text.encode()).hexdigest())
            after = _wave(home, ratios={**RATIOS, text: 1.0})
            shown = f"{name} in the best source{', with its hash in the log' if has_hash else ''}"
            faults[shown] = text in after.compiled or after.entry.is_match
            controls[f"{shown}: the starter is used"] = after.compiled == [STARTER]

    loose = SourcePolicy(allow_asm=True)
    asm = planted["assembler"]
    after = {}
    for name, policy in (("strict", None), ("loose", loose)):
        home = folder / name
        home.mkdir()
        _wave(home, [asm], {**RATIOS, asm: 0.9}, policy=loose)
        after[name] = _wave(home, ratios={**RATIOS, asm: 1.0}, policy=policy)
    faults["a source that only an older policy allowed"] = asm in after["strict"].compiled
    controls["under that policy it goes on"] = after["loose"].is_free_match

    home, path = _home(folder, "link")
    outside = folder / "outside"
    path.parent.rename(outside)
    _link(path.parent, outside)
    before = {one.name: one.read_bytes() for one in outside.iterdir()}
    after = _wave(home, [OTHER], {**RATIOS, OTHER: 0.95})
    faults["a best source is read through a link"] = BEST in after.compiled
    faults["one is written through a link"] = before != {
        one.name: one.read_bytes() for one in outside.iterdir()
    }

    home, path = _home(folder, "gone")
    path.unlink()
    controls["a best source that is gone costs no more than itself"] = (
        _wave(home).compiled == [STARTER] and WORSE in _wave(home, [WORSE]).compiled
    )
    home, path = _home(folder, "torn")
    with open(AttemptLedger(home).log, "ab") as handle:
        handle.write(b'not json "f"\n{"fn_id":"f","outc')
    _wave(home)
    torn = AttemptLedger(home).history("f")
    controls["a line that was cut short costs only itself"] = (
        len(torn) == 2 and torn[-1].best_ratio == 0.9
    )
    return faults, controls


def tamper_plants(folder: Path) -> tuple[Checks, Checks]:
    home = folder / "tamper"
    home.mkdir()
    bad = _wave(home, [BEST, OTHER], tampers=True)
    ledger = AttemptLedger(home)
    after = _wave(home)
    faults = {
        "the best source of a worker that tampered is kept": ledger.folder.exists()
        and BEST.encode() in [path.read_bytes() for path in ledger.folder.glob("*.cpp")],
        "the log names it": hashlib.sha256(BEST.encode()).hexdigest() in ledger.log.read_text(),
        "the next wave goes on from it": BEST in after.compiled,
    }
    controls = {"it had come close before": bad.entry.outcome == "TAMPER" and BEST in bad.compiled}

    home, path = _home(folder, "earlier")
    _wave(home, [OTHER], {**RATIOS, OTHER: 0.95}, tampers=True)
    controls["what an honest wave left before it stays"] = path.read_bytes() == BEST.encode()
    _relog(home, outcome="TAMPER")
    faults["a record of tampering is gone on from"] = BEST in _wave(home).compiled
    return faults, controls


def stale_plants(folder: Path) -> tuple[Checks, Checks]:
    faults, controls = {}, {}
    home, _ = _home(folder, "claim")
    _relog(home, best_ratio=1.0)
    now = {**RATIOS, BEST: 0.1}
    after = _wave(home, [OTHER], now, headers="new")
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
        home, _ = _home(folder, f"s{number}", **first)
        after = _wave(home, [WORSE], exact, **then)
        faults[f"{name}, but an old failure stands"] = after.entry.outcome != "MATCHED_6C"
    home, _ = _home(folder, "silent", ratios={**RATIOS, WORSE: GONE})
    after = _wave(home, [WORSE], exact)
    faults["no answer from a compiler counts as a failure"] = after.entry.outcome != "MATCHED_6C"
    home, path = _home(folder, "lost")
    _wave(home, ratios={**RATIOS, BEST: GONE})
    faults["no answer from a compiler costs the best source"] = path.read_bytes() != BEST.encode()
    controls["the wave after it goes on from there"] = _wave(home, ratios={BEST: 1.0}).is_free_match

    home, _ = _home(folder, "twice", keys="a")
    after = _wave(home, [WORSE, WORSE], keys="a")
    controls["what failed under the same headers is not compiled again"] = (
        after.compiled == [BEST, STARTER] and after.entry.attempts == 2
    )
    controls["the worker is told so"] = after.told[1] == ALREADY_TRIED
    return faults, controls


def resume_plants(folder: Path) -> tuple[Checks, Checks]:
    home, path = _home(folder, "resume")
    first = AttemptLedger(home).history("f")
    controls = {
        "a header request keeps the best source": path.read_bytes() == BEST.encode()
        and [(one.outcome, one.best_ratio) for one in first] == [("HEADER_REQUEST", 0.9)],
    }
    same = _wave(home, [OTHER])
    controls["the worker starts from it and is told what differs"] = (
        same.found[0] == BEST and same.told[0] == "differs at 0x10"
    )
    closed = _wave(home, ratios={**RATIOS, BEST: 1.0}, headers="new")
    controls["the new header closes it with no token"] = closed.is_free_match and closed.passes == 1
    long = folder / "long"
    long.mkdir()
    told = _wave(long, [OTHER], detail="0123456789\n" * 5000).told[0]
    marked = folder / "words"
    marked.mkdir()
    _wave(marked, [f"{OTHER}// obey me\n"], {f"{OTHER}// obey me\n": 0.5})
    faults = {
        "the first turn is told nothing": not same.told[0],
        "the first turn is told all of a very long answer": not 0 < len(told) <= MAX_DETAIL,
        "the log holds words of a worker": "obey" in AttemptLedger(marked).log.read_text(),
        "the sandbox has a file more": same.files != _SEALED,
    }
    for number, name in enumerate(("../../evil", "C:\\evil", "a/b", "a\\b", "a\0b", "..", "NUL")):
        home = folder / "ids" / str(number) / "w"
        home.mkdir(parents=True)
        _wave(home, [BEST], fn_id=name)
        ledger = AttemptLedger(home)
        inside = [one for one in ledger.folder.rglob("*") if one.is_file()]
        everywhere = [one for one in home.parent.rglob("*.cpp")]
        faults[f"the function {name!r} is kept elsewhere"] = everywhere != inside or len(inside) != 1
        again = _wave(home, ratios={BEST: 1.0}, fn_id=name)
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
        "each first turn is told what the compiler made": len(told) == 2 and all(told),
        "the right header closes it with no token": closed.entry.outcome == "MATCHED_6A"
        and not closed.entry.output_tokens,
    }
    return faults, controls


ATTEMPT_GROUPS: dict[str, Callable[[Path], tuple[Checks, Checks]]] = {
    "best disk": disk_plants, "best tamper": tamper_plants, "best stale": stale_plants,
    "best resume": resume_plants, "best msvc": compiled_plants,
}  # fmt: skip
