"""Waves over one function whose verifier is a table of ratios, for the plants of what a wave takes over
from an earlier one. No compiler is needed: of a table with several builds, `check_builds` itself says
what they come to together."""
from __future__ import annotations

import json
import os
import warnings
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from core.wave import check as wave_check
from core.wave.orch import Orchestrator
from core.wave.orch_attempts import AttemptLedger
from core.wave.orch_support import read_ledger
from core.wave.orch_types import FunctionTask, Hooks, LedgerEntry, OrchSettings, Prepared
from core.ram_brake import RamBrake
from core.worker.sandbox import CheckResult, SessionLimits, WorkerTurn
from core.schema import ChangeEvidence, FastVerifyResult, HeaderChangeRequest
from core.worker.policy import SourcePolicy
from matching.fast_verify import VerifyReport
from matching.multi_ver import CompilerUnavailable

Checks = dict[str, bool]
STARTER, WORSE, BEST, OTHER = (f"int f() {{ return {n}; }}\n" for n in range(4))
Ratios = Mapping[str, float | tuple[float, ...]]  # a tuple has one for each build
RATIOS = {STARTER: 0.3, WORSE: 0.2, BEST: 0.9, OTHER: 0.25}
REQUEST = HeaderChangeRequest(
    "hcr_1", "Point", "f", "add_struct_field", "Point", "int z;", (ChangeEvidence("B1", "0x10"),), "0x8",
)  # fmt: skip
PATIENT = SessionLimits(handoff_on_plateau=False)
GONE = -1.0  # in place of a ratio: the compiler gives no answer
SEALED = {"check.py", "lean_context.h", "dossier.md", "work.cpp"}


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
    in_6d: list[str] = field(default_factory=list)  # what Subtier 6D was given
    kept: LedgerEntry | None = None  # what the wave ledger holds afterwards

    @property
    def is_free_match(self) -> bool:
        spent = self.entry.attempts or self.entry.output_tokens or self.told
        return self.entry.outcome == "MATCHED_6A" and not spent


def _of_builds(ratios: tuple[float, ...], policy: SourcePolicy) -> CheckResult:
    """What `check_builds` makes of builds that came to these ratios."""

    def one(build: SimpleNamespace, source: bytes, temp_root: str):
        if build.ratio == GONE:
            return "", None, "it ran too long", True
        is_exact, name = build.ratio == 1.0, build.job.build_id
        report = VerifyReport(name, "f", is_exact, is_exact, is_exact, build.ratio, 4, 4)
        return f"{int(name[1:]):064x}", report, "", False

    builds = [
        SimpleNamespace(policy=policy, job=SimpleNamespace(build_id=f"V{number}"), ratio=ratio)
        for number, ratio in enumerate(ratios, 1)
    ]
    with patch.object(wave_check, "_one", one):
        return wave_check.check_builds(builds, b"")


def wave(
    folder: Path, script: Sequence[str] = (), ratios: Ratios = RATIOS, *,
    fn_id: str = "f", headers: str = "old", keys: str | None = None, policy: SourcePolicy | None = None,
    asks: bool = False, tampers: bool = False, detail: str = "differs at 0x10",
    limits: SessionLimits = PATIENT, same_cfg: bool = False, **facts: object,
) -> Seen:  # fmt: skip
    """The worker writes one text of `script` a turn; in its last turn it may ask for a header, or
    put a file into the sandbox. `facts` are further fields of its task."""
    seen = Seen()

    def check(task: FunctionTask, data: bytes) -> CheckResult:
        text = data.decode()
        seen.compiled.append(text)
        ratio = ratios.get(text, 0.0)
        if isinstance(ratio, tuple):
            return _of_builds(ratio, task.policy)
        if ratio == GONE:
            raise CompilerUnavailable("it ran too long")
        if ratio < 1.0:
            return CheckResult(ratio, cfg_matches=same_cfg, detail=detail)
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

    def subtier_6d(task: FunctionTask, source: bytes, checked: CheckResult) -> None:
        seen.in_6d.append(source.decode())

    hooks = Hooks(
        lambda task: Prepared(STARTER, "# f\n", "", "pass\n"), check, worker=worker if script else None,
        subtier_6d=subtier_6d, verdict_keys=(lambda task, source: {"B1": keys}) if keys else None,
    )  # fmt: skip
    brake = RamBrake(sampler=lambda: 10.0)
    orchestrator = Orchestrator(hooks, folder, OrchSettings(limits), ram_brake=brake)
    task = FunctionTask(fn_id, header_wave_id=headers, policy=policy or SourcePolicy(), **facts)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # that a best source could not be kept
        # These controls deliberately change the score table between waves.
        seen.entry = orchestrator.run_wave([task], skip_calibrate=True).entries[fn_id]
    seen.kept = read_ledger(folder).functions.get(fn_id)
    seen.passes = len(list(orchestrator.memo.directory.glob("*.json")))
    return seen


def home_at_best(folder: Path, name: str, **options: object) -> tuple[Path, Path]:
    """A workspace whose function stopped at BEST, and the file that holds it."""
    home = folder / name
    home.mkdir()
    wave(home, [WORSE, BEST], asks=True, **options)
    return home, AttemptLedger(home).path_of("f")


def relog(home: Path, **changes: object) -> None:
    """Rewrite the last line of the log."""
    log = AttemptLedger(home).log
    *before, last = log.read_text("ascii").splitlines()
    log.write_text("\n".join([*before, json.dumps(json.loads(last) | changes), ""]), "ascii")


def link(folder: Path, target: Path) -> None:
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target), str(folder))
    else:
        os.symlink(target, folder)
