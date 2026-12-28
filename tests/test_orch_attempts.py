"""What a wave takes over from a function that an earlier one left open."""
from __future__ import annotations

import pytest

from core.wave.attempt_plants import ATTEMPT_GROUPS
from matching.doctor.doctor_fixtures import has_msvc
from symbols.plant_report import judge_plants


@pytest.mark.parametrize("group", ATTEMPT_GROUPS)
def test_no_planted_fault_survives_and_no_control_is_refused(work, group):
    if group.endswith("msvc") and not has_msvc():
        pytest.skip("MSVC 6 of bw1-decomp is not here")
    report = judge_plants(*ATTEMPT_GROUPS[group](work))
    assert report.passed, (report.survived, report.refused_controls)


def test_index_tracks_saves_and_reloads_after_rollback(work):
    from core.wave.orch_attempts import AttemptLedger
    from core.wave.orch_loop import Match
    from core.wave.orch_types import FunctionTask, Hooks, LedgerEntry
    from core.worker.sandbox import CheckResult

    def changed():
        raise ValueError("headers changed")

    ledger = AttemptLedger(work)
    hooks = Hooks(None, None, scope_keys=lambda _: {"b": "key"}, confirm_headers=changed)
    task = FunctionTask("f", header_wave_id="h")
    match = Match(LedgerEntry("UNMATCHED"), best_source=b"int f(){return 1;}", best_check=CheckResult(.5))
    with ledger.wave(hooks):
        assert not ledger.history("f")
        record = ledger.save(task, match, hooks)
        assert record.check_scope and ledger.history("f") == [record]
    with ledger.wave(hooks):
        assert not ledger.history("f")[0].check_scope


def test_6d_gain_reopens_after_stall(work):
    from core.wave.attempt_fixture import STARTER, BEST, OTHER, wave
    from core.wave.orch import Orchestrator
    from core.wave.orch_types import Candidate, FunctionTask, Hooks, Prepared
    from core.worker.sandbox import CheckResult, WorkerTurn

    def worker(task, request):
        request.sandbox.write_work(BEST)
        return WorkerTurn(1)

    hooks = Hooks(lambda _: Prepared(STARTER, "", "", ""), lambda _, s: CheckResult(.6 if s == BEST.encode() else .3),
                  worker=worker, scope_keys=lambda _: {"b": "key"},
                  subtier_6d=lambda *_: Candidate(OTHER.encode(), CheckResult(.7)))
    host = Orchestrator(hooks, work)
    task = FunctionTask("f", header_wave_id="old")
    result = host.run_wave([task]).entries["f"]
    assert result.match_ratio == .7 and result.attempts == 3
    assert not host.attempts.history("f")[-1].exhausted_6c_scope
    assert wave(work, [BEST], keys="key").told
