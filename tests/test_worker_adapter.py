"""The sandboxed worker of the proving grounds: its four tools, its budget and its script."""
from __future__ import annotations

import pytest

from core.wave.orch import Orchestrator
from core.wave.orch_types import FunctionTask, Hooks, Prepared
from core.worker.sandbox import CheckResult, TamperError, WorkerRequest, WorkerSandbox
from projects.base import MODE_B
from projects.worker_adapter import MAX_CHECKS, SandboxedWorker, ScriptedRunner, ScriptedTurn
from projects.worker_adapter import TokenBudgetError, ToolRefused, load_script


GOOD = "int f() { return 7; }\n"
STUB = "int f() { return 0; }\n"


def check_seven(task: FunctionTask, source: bytes) -> CheckResult:
    return CheckResult(1.0 if b"7" in source else 0.5, detail="the host's own words")


def one_turn(runner, *, cap: int = 100, **settings):
    """The runner's turn in a real sandbox. Returns what it left in work.cpp and its turn."""
    sealed = {"dossier.md": "# f\n", "check.py": "# nothing\n", "lean_context.h": ""}
    with WorkerSandbox(sealed, STUB, key="proving-ground-worker") as sandbox:
        worker = SandboxedWorker(runner, check=check_seven, **settings)
        turn = worker(FunctionTask("f"), WorkerRequest(sandbox, 1, cap, 0.5, ""))
        return sandbox.read_submission().decode(), turn


def test_worker_has_four_tools_and_no_way_out():
    kept = []

    def runner(tools, context):
        kept.append(tools)
        assert tools.read_text("dossier.md") == "# f\n" and context.max_output_tokens == 100
        for name in ("shell", "open", "__init__", "_turn", "read_file"):
            with pytest.raises(ToolRefused, match="no tool"):
                tools.call(name, {"rel_path": "dossier.md"})
        with pytest.raises(ToolRefused):
            tools.call("read_text", {"rel_path": "dossier.md", "mode": "w"})
        assert not hasattr(tools, "__dict__")
        assert not tools.check().verified
        tools.write_work(GOOD)
        for _ in range(MAX_CHECKS - 1):
            assert tools.check().match_ratio == 1.0
        with pytest.raises(ToolRefused, match="checks"):
            tools.check()
        return 5

    source, turn = one_turn(runner)
    assert source == GOOD and turn.output_tokens == 5
    with pytest.raises(ToolRefused, match="over"):
        kept[0].write_work(STUB)


@pytest.mark.plant
@pytest.mark.parametrize("path", ["../secret.txt", "C:/Windows/win.ini", "/etc/passwd", "..\\x", "//host/x"])
def test_plant_read_outside_the_sandbox(path):
    with pytest.raises(TamperError):
        one_turn(lambda tools, context: tools.read_text(path) and 1)


def test_worker_token_budget_holds_before_and_after_the_call():
    asked = []

    def greedy(tools, context):
        asked.append(context.max_output_tokens)
        return context.max_output_tokens + 1

    with pytest.raises(TokenBudgetError, match="41 output tokens where 40"):
        one_turn(greedy, max_output_tokens=40)
    assert one_turn(greedy, cap=0)[1].output_tokens == 0 and asked == [40]
    capped = FunctionTask("f", mode_cap=MODE_B)
    with pytest.raises(TokenBudgetError, match="capped"):
        SandboxedWorker(greedy)(capped, WorkerRequest(None, 1, 100, 0.0, ""))
    assert asked == [40]


def test_scripted_worker_replays_the_same_turns():
    script = '{"f": [{"output_tokens": 3}, {"source": "int f() { return 7; }", "output_tokens": 9}]}'
    assert one_turn(load_script(script)) == one_turn(load_script(script))
    runner = ScriptedRunner({"f": (ScriptedTurn(GOOD, 200),)})
    assert one_turn(runner, cap=100)[0] == STUB, "a reply that the budget cuts off is no reply"


def test_capped_function_never_reaches_the_worker(work):
    runner = ScriptedRunner({})
    hooks = Hooks(
        lambda task: Prepared(STUB, "# f\n", "", "# nothing\n"), check_seven, worker=SandboxedWorker(runner)
    )  # fmt: skip
    entry = Orchestrator(hooks, work).run_wave([FunctionTask("f", mode_cap=MODE_B)]).entries["f"]
    assert (entry.outcome, entry.output_tokens, runner.asked) == ("MODE_B_CAPPED", 0, [])
