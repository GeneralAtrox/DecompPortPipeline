"""Worker sandbox, call-graph order and the four-subtier wave."""
from __future__ import annotations

import os
import threading
from contextlib import contextmanager
from pathlib import Path

import pytest

from core.headers.requests import list_requests
from core.wave.louvain import bottom_up_communities, bottom_up_order, louvain_communities
from core.wave.orch import Orchestrator
from core.wave.orch_support import PREFETCH_THREAD, RateLimitError, read_ledger, with_backoff
from core.wave.orch_types import Candidate, FunctionTask, Hooks, OrchSettings, Prepared
from core.ram_brake import RamBrake
from core.worker.sandbox import CheckResult, SandboxSession, SessionLimits, WorkerSandbox, WorkerTurn
from core.worker.sandbox_plants import (
    POLICY_SOURCES,
    SEALED,
    STARTER,
    TAMPER_FAULTS,
    run_sandbox_plants,
    run_session,
)
from core.schema import ChangeEvidence, FastVerifyResult, HeaderChangeRequest
from core.stamp import short_temp_dir
from core.wave.verdict_memo import VerdictMemo
from matching.multi_ver import CompileError

KEY = "ab" * 32


def exact(builds=("B1",)) -> CheckResult:
    report = FastVerifyResult("B1", "f", True, True, True, 1.0, 4, 4)
    return CheckResult(1.0, True, True, tuple(builds), ((KEY, report),))


def near(ratio: float, cfg: bool = False) -> CheckResult:
    return CheckResult(ratio, cfg_matches=cfg)


def header_request() -> HeaderChangeRequest:
    return HeaderChangeRequest(
        "hcr_1", "Point", "f", "add_struct_field", "Point", "int z;",
        (ChangeEvidence("B1", "0x10"),), "0x8",
    )  # fmt: skip


def writing(tokens: int = 10, **turn):
    """A worker that writes another source on every turn."""

    def worker(request):
        request.sandbox.write_work(f"int f() {{ return {request.attempt}; }}\n")
        return WorkerTurn(tokens, **turn)

    return worker


@pytest.fixture
def sandbox_paths(monkeypatch):
    paths = []

    @contextmanager
    def tracking(*args, **kwargs):
        with short_temp_dir(*args, **kwargs) as folder:
            paths.append(folder)
            yield folder

    monkeypatch.setattr("core.worker.sandbox.short_temp_dir", tracking)
    yield
    assert paths and not any(path.exists() for path in paths)


def test_no_planted_fault_survives_the_sandbox(sandbox_paths):
    result = run_sandbox_plants()
    assert result["passed"], (result["survived"], result["correct_answers_refused"])
    assert result["planted"] == result["rejected"] == len(TAMPER_FAULTS) + len(POLICY_SOURCES) + 3


def test_sandbox_is_sealed_isolated_and_removed():
    with WorkerSandbox(SEALED, STARTER, key="t4b-isolation") as sandbox:
        root = sandbox.root
        with WorkerSandbox(SEALED, STARTER, key="t4b-isolation") as other:
            assert root != other.root and root.is_dir()
        assert sorted(os.listdir(root)) == ["check.py", "dossier.md", "lean_context.h", "work.cpp"]
        assert not (root / "check.py").stat().st_mode & 0o222
        assert sandbox.read_text("dossier.md") == "# f\n"
        assert sandbox.read_text(root / "work.cpp") == STARTER
        for good in (
            '#include "lean_context.h"\n#pragma pack(push, 4)\nint f();\n',
            "#pragma warning(disable : 4786)\n#include <string.h>\nint f();\n",
        ):
            sandbox.write_work(good)
            assert sandbox.read_submission().decode() == good
    assert not root.exists()


@pytest.mark.parametrize(
    "source",
    [
        "#define inline include_alias\n#pragma inline\n",
        "#pragma setlocale(\"japanese\")\n",
        "??=include \"c:/x.h\"\n",
        "#inc\\\nlude </etc/passwd>\n",
    ],
)
def test_hidden_reads_in_a_submission_are_tampering(source):
    def worker(request):
        request.sandbox.write_work(source)
        return WorkerTurn(1)

    result = run_session(worker, lambda data: exact(), key="t4b-hidden")
    assert result.outcome == "TAMPER" and not result.accepted


@pytest.mark.parametrize(
    "source",
    ["#pragma GCC optimize(\"O3\")\n", "#define option 1\n", "int f();\0\n"],
)
def test_an_unknown_pragma_is_refused_uncompiled_but_is_no_tampering(source):
    def worker(request):
        request.sandbox.write_work(source)
        return WorkerTurn(1)

    result = run_session(worker, lambda data: pytest.fail("compiled"), key="t4b-doubt")
    assert (result.outcome, result.attempts) == ("STALL_CUTOFF", 2)
    assert result.best_source == STARTER.encode()


def test_an_unchanged_starter_is_not_compiled_again():
    with WorkerSandbox(SEALED, STARTER, key="t4b-baseline") as sandbox:
        result = SandboxSession(
            sandbox, lambda r: WorkerTurn(1), lambda data: pytest.fail("compiled"),
            baseline=near(0.3),
        ).run()  # fmt: skip
    assert (result.outcome, result.best_ratio) == ("STALL_CUTOFF", 0.3)


def test_tampering_during_the_check_is_not_accepted():
    holder = {}

    def worker(request):
        holder["root"] = request.sandbox.root
        return WorkerTurn(1)

    def check(data):
        (holder["root"] / "late.obj").write_bytes(b"x")
        return exact()

    assert run_session(worker, check, key="t4b-late").outcome == "TAMPER"


def test_failed_compiles_are_stalls_and_a_repeated_source_is_compiled_once():
    compiled = []

    def check(data):
        compiled.append(data)
        raise CompileError("syntax error")

    result = run_session(lambda request: WorkerTurn(5), check, key="t4b-compile")
    assert (result.outcome, result.attempts, len(compiled)) == ("STALL_CUTOFF", 2, 1)
    assert result.handoff == "subtier_6d" and result.best_source == STARTER.encode()


def test_plateau_hands_off_the_best_source_and_can_be_turned_off():
    result = run_session(writing(), lambda data: near(0.95), key="t4b-plateau")
    assert (result.outcome, result.attempts) == ("NEAR_MISS_PLATEAU", 1)
    assert b"return 1" in result.best_source and result.best_check.match_ratio == 0.95
    limits = SessionLimits(handoff_on_plateau=False)
    result = run_session(writing(), lambda data: near(0.95), key="t4b-flat", limits=limits)
    assert (result.outcome, result.attempts) == ("STALL_CUTOFF", 3)


def test_louvain_finds_the_clusters_and_orders_leaves_first():
    graph = {
        "a1": ["a2", "a3", "printf"], "a2": ["a3"], "a3": [],
        "b1": ["b2", "b3", "a1"], "b2": ["b3"], "b3": [],
        "c1": ["c2"], "c2": ["c1"], "lone": [],
    }  # fmt: skip
    assert louvain_communities(graph) == [
        ["a1", "a2", "a3"], ["b1", "b2", "b3"], ["c1", "c2"], ["lone"],
    ]  # fmt: skip
    shuffled = dict(reversed(list(graph.items())))
    assert louvain_communities(shuffled) == louvain_communities(graph)
    order = bottom_up_order(graph)
    assert order == bottom_up_order(shuffled) and sorted(order) == sorted(graph)
    for caller, callees in graph.items():
        if not caller.startswith("c"):  # a cycle has no leaf
            assert all(order.index(c) < order.index(caller) for c in callees if c in graph)
    assert [group[-1] for group in bottom_up_communities(graph)].index("a1") < order.index("b1")
    assert louvain_communities({}) == [] and bottom_up_order({"x": ["x"]}) == ["x"]


def prepared(task=None) -> Prepared:
    return Prepared(STARTER, "# f\n", "struct P;\n", "pass\n")


def wave(folder: Path, hooks: Hooks, tasks, **options):
    settings = OrchSettings(SessionLimits(output_token_cap=100), backoff_base_s=1.0)
    memo = VerdictMemo(folder / "memo")
    report = Orchestrator(hooks, folder, settings, memo=memo, **options).run_wave(tasks)
    return report, memo


def test_6a_closes_twins_and_6b_wins_by_probe(work):
    def check(task, data):
        return exact() if task.fn_id == "a" else near(0.4)

    def probe(task, data, result):
        return Candidate(b"int f(){return 1;}", exact(("B1", "B2")))

    hooks = Hooks(prepared, check, probe, worker=lambda *_: pytest.fail("no tokens for these"))
    tasks = [FunctionTask("a", twin_builds=("B9",)), FunctionTask("b", callees=("a",))]
    report, memo = wave(work, hooks, tasks)
    assert report.order == ("a", "b") and report.stopped is None
    assert report.entries["a"].outcome == "MATCHED_6A"
    assert report.entries["a"].closed_builds == ("B1", "B9")
    assert report.entries["b"].outcome == "MATCHED_6B"
    assert read_ledger(work).functions == report.entries
    assert memo.lookup(KEY) is not None


def test_near_miss_with_matching_cfg_goes_straight_to_6d(work):
    def refuse(*_):
        pytest.fail("6B and 6C are skipped")

    hooks = Hooks(
        prepared, lambda task, data: near(0.93, cfg=True), refuse, refuse,
        lambda task, data, result: Candidate(data, exact()),
    )  # fmt: skip
    report, memo = wave(work, hooks, [FunctionTask("a")])
    assert report.entries["a"].outcome == "MATCHED_6D" and memo.lookup(KEY) is not None


@pytest.mark.parametrize(
    ("tokens", "attempts"), [(10, 2), (100, 1)], ids=["two stalls", "token cap"]
)
def test_6c_cutoff_hands_its_best_source_to_6d(work, tokens, attempts):
    seen = []

    def check(task, data):
        return near(0.5) if b"return" in data and b"return 0" not in data else near(0.3)

    def doctor(task, data, result):
        seen.append((data, result.match_ratio))
        return Candidate(data, exact())

    worker = writing(tokens)
    hooks = Hooks(prepared, check, worker=lambda task, r: worker(r), subtier_6d=doctor)
    report, _ = wave(work, hooks, [FunctionTask("a")])
    entry = report.entries["a"]
    # one improving turn, then two stalls unless the cap comes first
    assert (entry.outcome, entry.attempts) == ("MATCHED_6D", attempts + (tokens == 10))
    assert b"return 1" in seen[0][0] and seen[0][1] == 0.5


def test_6c_match_and_header_request(work):
    def check(task, data):
        return exact() if task.fn_id == "a" and b"return 1" in data else near(0.2)

    def worker(task, request):
        turn = {"header_request": header_request()} if task.fn_id == "h" else {}
        return writing(**turn)(request)

    tasks = [FunctionTask("a"), FunctionTask("h")]
    report, _ = wave(work, Hooks(prepared, check, worker=worker), tasks)
    assert report.entries["a"].outcome == "MATCHED_6C"
    assert (report.entries["h"].outcome, report.entries["h"].reason) == ("HEADER_REQUEST", "hcr_1")
    assert [item.request for item in list_requests(work, "queued")] == [header_request()]


def test_6c_tamper_is_a_hard_stop_with_no_pass(work):
    def worker(task, request):
        (request.sandbox.root / "rogue").write_bytes(b"x")
        return WorkerTurn(1)

    def check(task, data):
        return near(0.2) if data == STARTER.encode() else exact()

    hooks = Hooks(prepared, check, worker=worker, subtier_6d=lambda *_: pytest.fail("no 6D"))
    report, memo = wave(work, hooks, [FunctionTask("a")])
    assert report.entries["a"].outcome == "TAMPER"
    assert "rogue" in report.entries["a"].reason
    assert memo.lookup(KEY) is None and not (work / "memo").exists()


def test_mode_b_cap_spends_no_tokens_and_a_tool_error_costs_one_function(work):
    def check(task, data):
        if task.fn_id == "bad":
            raise RuntimeError("broker died")
        return near(0.5)

    hooks = Hooks(prepared, check, worker=lambda *_: pytest.fail("no tokens at a compiler gap"))
    tasks = [FunctionTask("bad"), FunctionTask("gap", mode_cap="mode_b")]
    report, _ = wave(work, hooks, tasks)
    assert report.entries["gap"].outcome == "MODE_B_CAPPED"
    assert report.entries["gap"].output_tokens == 0
    assert report.entries["bad"].outcome == "UNMATCHED"
    assert "broker died" in report.entries["bad"].reason


def test_prefetch_overlaps_the_current_function_and_joins(work):
    second_started = threading.Event()
    threads, calls = [], []

    def prepare(task):
        calls.append(task.fn_id)
        threads.append(threading.current_thread().name)
        if task.fn_id == "b":
            second_started.set()
        return prepared()

    def check(task, data):
        if task.fn_id == "a":
            assert second_started.wait(10), "b was not prepared while a ran"
            assert "c" not in calls, "more than one ahead"
        return exact()

    report, _ = wave(work, Hooks(prepare, check), [FunctionTask(n) for n in "abc"])
    assert [e.outcome for e in report.entries.values()] == ["MATCHED_6A"] * 3
    assert calls == ["a", "b", "c"] or calls == ["b", "a", "c"]
    assert sum(name.startswith(PREFETCH_THREAD) for name in threads) == 2
    assert not [t for t in threading.enumerate() if t.name.startswith(PREFETCH_THREAD)]


def test_ram_brake_holds_admission_and_ends_the_wave(work):
    clock = {"now": 0.0}

    def sleep(seconds):
        clock["now"] += seconds

    samples = iter([90.0, 86.0, 70.0, 70.0])
    brake = RamBrake(85, lambda: next(samples, 70.0), clock=lambda: clock["now"], sleep=sleep)
    hooks = Hooks(prepared, lambda task, data: exact())
    report, _ = wave(work, hooks, [FunctionTask("a")], ram_brake=brake)
    assert brake.waits == 1 and report.entries["a"].outcome == "MATCHED_6A"
    full = RamBrake(85, lambda: 85.0, timeout_s=3, clock=lambda: clock["now"], sleep=sleep)
    report, _ = wave(work, hooks, [FunctionTask("z")], ram_brake=full)
    assert report.stopped == "ram_brake" and not report.entries
    assert "z" not in read_ledger(work).functions


def test_rate_limit_backoff_is_exponential_and_bounded(work):
    delays, fails = [], [RateLimitError(), RateLimitError(), RateLimitError(retry_after_s=30)]

    def call():
        if fails:
            raise fails.pop(0)
        return "ok"

    assert with_backoff(call, sleep=delays.append) == "ok" and delays == [1.0, 2.0, 30.0]

    def limited(*_):
        raise RateLimitError()

    delays.clear()
    with pytest.raises(RateLimitError):
        with_backoff(limited, retries=8, cap_s=20, sleep=delays.append)
    assert delays == [1, 2, 4, 8, 16, 20, 20, 20]
    delays.clear()
    hooks = Hooks(prepared, lambda task, data: near(0.1), worker=limited)
    report, _ = wave(work, hooks, [FunctionTask("a"), FunctionTask("b")], sleep=delays.append)
    assert report.stopped == "rate_limit" and not report.entries and delays == [1, 2, 4, 8, 16]
    assert not [t for t in threading.enumerate() if t.name.startswith(PREFETCH_THREAD)]


def test_settings_come_from_the_config():
    from core.config import load_config
    from dp import REPO

    settings = OrchSettings.from_config(load_config(REPO / "config.json"))
    limits = settings.limits
    assert (limits.max_stalls, limits.output_token_cap, limits.max_attempts) == (2, 12000, 5)
    assert limits.min_ratio_delta == 0.01 and limits == SessionLimits()
    assert settings.ram_brake_pct == 85 and settings.fast_track_ratio == 0.92


def test_session_refuses_nonsense_from_a_worker(sandbox_paths):
    with WorkerSandbox(SEALED, STARTER, key="t4b-nonsense") as sandbox:
        session = SandboxSession(sandbox, lambda r: WorkerTurn(-1), lambda data: near(0.1))
        with pytest.raises(ValueError, match="token count"):
            session.run()
    with pytest.raises(ValueError, match="starter"):
        with WorkerSandbox(SEALED, '#include "../x.h"\n', key="t4b-bad-starter"):
            pass
