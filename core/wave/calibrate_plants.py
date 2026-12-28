"""Live MSVC calibration controls and host-only cross-wave failure records."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from core.wave.attempt_fixture import BEST, OTHER, RATIOS, STARTER, WORSE, Checks, wave
from core.wave.orch import Orchestrator
from core.wave.orch_attempts import AttemptLedger
from core.wave.orch_matched import RetryLater
from core.wave.orch_support import read_ledger
from core.wave.orch_types import FunctionTask, Hooks, Prepared
from core.ram_brake import RamBrakeTimeoutError
from core.worker.sandbox import CheckResult
from core.wave.calibrate import CalibrationError, calibrate
from core.wave.wave_fixture import small_spec
from core.wave.wave_plants import NEAR, WANTED
from core.wave.project import wave_hooks
from matching.mismatch import MismatchClass
from matching.multi_ver import CompilerUnavailable


def calibration_plants(folder: Path) -> tuple[Checks, Checks]:
    """Establish a PASS and a near miss, then contradict each live verdict in turn."""
    faults, controls = {}, {}
    for exact in (True, False):
        name = "matched" if exact else "open"
        root = folder / name
        spec = small_spec(root, WANTED, WANTED if exact else NEAR, header_wave_id="same")
        task = spec.task
        hooks = replace(wave_hooks({task.fn_id: spec}), subtier_6d=None)
        host = Orchestrator(hooks, root)
        first = host.run_wave([task]).entries[task.fn_id]
        controls[f"{name} fixture scored"] = first.is_match == exact and first.match_ratio > 0
        before = read_ledger(root)
        with patch.object(host.memo, "lookup", side_effect=AssertionError("calibration read memo")):
            counted = calibrate([task], hooks, host.sources, host.attempts, host.ram_brake)
            controls[f"{name} live compile"] = counted == ((1, 0) if exact else (0, 1))

        for label, error in (("compiler", CompilerUnavailable), ("RAM", RamBrakeTimeoutError)):
            limited = Orchestrator(hooks, root)
            failure = Mock(side_effect=error("busy"))
            if error is RamBrakeTimeoutError:
                limited.ram_brake.admit = failure
            else:
                limited.hooks = replace(hooks, check=failure)
            try:
                limited.run_wave([task])
            except RetryLater:
                faults[f"{name} {label} failure changed ledger"] = not failure.called or read_ledger(root) != before
            except CalibrationError:
                faults[f"{name} {label} failure called a contradiction"] = True
            else:
                faults[f"{name} {label} failure gave a verdict"] = True

        def wrong(task, source):
            return hooks.check(task, (NEAR if exact else WANTED).encode())

        broken = Orchestrator(replace(hooks, check=wrong), root)
        try:
            broken.run_wave([task])
        except CalibrationError:
            faults[f"{name} contradiction"] = read_ledger(root) != before
        else:
            faults[f"{name} contradiction"] = True
        if exact:
            controls["explicit skip uses existing PASS"] = bool(broken.run_wave([task], skip_calibrate=True).reused)
    return faults, controls


def dead_end_plants(folder: Path) -> tuple[Checks, Checks]:
    home = folder / "scope"
    first = wave(home, [WORSE], keys="a")
    same = wave(home, [BEST], keys="a")
    more = wave(home, [WORSE], keys="a", technique_stamp="other")
    flags = wave(home, [WORSE], keys="b")
    headers = wave(home, [WORSE], keys="a", headers="new")
    blocked = "int f() { volatile int temp = 3; return temp; }"
    source = folder / "seed"
    wave(source, [BEST], asks=True)
    wave(source, [blocked], {**RATIOS, blocked: 0.99}, detail="compiler echoed worker prose")
    ledger = AttemptLedger(source)
    facts = MismatchClass(regalloc_only=True)
    fail = CheckResult(0.6, mismatch_class=facts, sem_excess=3)
    hooks = Hooks(lambda _: Prepared(STARTER, "", "", ""), lambda *_: fail)
    host = Orchestrator(hooks, folder / "facts")
    host.run_wave([FunctionTask("f")])
    records = (host.attempts.history("f")[-1], read_ledger(host.workspace).functions["f"])
    return {
        "same stalled worker retried": bool(same.told),
        "match_only replaced a sound seed": ledger.path_of("f").read_bytes() != BEST.encode(),
        "worker prose in attempts": "worker prose" in ledger.log.read_text(),
        "lost mismatch evidence": any(r.mismatch_class != facts or r.sem_excess != 3 for r in records),
    }, {
        "first session tried": bool(first.told),
        "host tools still run": same.in_6d == [STARTER],
        "new technique, flags and headers reopen 6C": all(r.told for r in (more, flags, headers)),
        "a clean seed survives": BEST in wave(source, [OTHER]).compiled,
    }
