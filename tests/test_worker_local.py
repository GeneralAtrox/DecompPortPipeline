"""Local models as Subtier 6C's worker, against a planted server on a free port of 127.0.0.1."""
from __future__ import annotations

import json
import socket
from types import SimpleNamespace

import pytest

from core.orch import Orchestrator
from core.orch_types import Candidate, FunctionTask, Hooks, Prepared
from core.sandbox import CheckResult
from core.worker_local import PRESETS, EndpointRefused, LocalModelConfig, LocalServerError
from core.worker_local import _require_loopback, extract_source, list_local_models
from core.worker_local import make_local_worker, probe_local_server, strip_thinking
from core.worker_local_plants import CONTROLS, FAULTS, GOOD, STARTER, Answer, HostCheck
from core.worker_local_plants import fenced, mock_server, run_local_session, run_local_worker_plants, says


@pytest.mark.plant
def test_no_planted_fault_survives_the_local_worker():
    report = run_local_worker_plants()
    assert report.survived == () and report.refused_controls == ()
    assert (report.rejected, report.controls) == (len(FAULTS), len(CONTROLS)) and report.passed


def test_presets_are_loopback_and_deterministic():
    for name, url in PRESETS.items():
        config = LocalModelConfig.preset(name, "m")
        assert (config.base_url, config.provider, config.temperature) == (url, name, 0.0)
    assert LocalModelConfig("http://[::1]:8080/v1/").base_url == "http://[::1]:8080/v1"
    assert LocalModelConfig.preset("ollama", max_tokens=50).max_tokens == 50
    with pytest.raises(ValueError, match="no preset"):
        LocalModelConfig.preset("cloud")
    for wrong in ({"temperature": 3.0}, {"max_tokens": 0}, {"timeout_s": float("inf")}, {"max_turns": 0}):
        with pytest.raises(ValueError):
            LocalModelConfig.preset("ollama", "m", **wrong)
    with pytest.raises(ValueError, match="name of a model"):
        make_local_worker(LocalModelConfig.preset("ollama"))


@pytest.mark.plant
def test_plant_localhost_that_leads_elsewhere():
    with pytest.raises(EndpointRefused, match="led to"):
        _require_loopback(SimpleNamespace(getpeername=lambda: ("10.0.0.5", 80)))


def test_an_absent_server_is_a_status_and_a_structured_error():
    with socket.socket() as taken:  # bound but not listening: nothing answers there
        taken.bind(("127.0.0.1", 0))
        config = LocalModelConfig(f"http://127.0.0.1:{taken.getsockname()[1]}/v1", provider="ollama")
        status = probe_local_server(config, timeout_s=0.3)
        assert (status.reachable, status.provider, status.models) == (False, "ollama", ())
        assert status.error.startswith("offline")
        with pytest.raises(LocalServerError) as caught:
            list_local_models(config, timeout_s=0.3)
    assert caught.value.kind == "offline"
    with mock_server(models=Answer(b'{"object": "list", "data": null}')) as mock:
        assert list_local_models(mock.config()) == (), "Ollama without a model"
    with mock_server(models=Answer(b"nope", 404)) as mock:
        status = probe_local_server(mock.config())
    assert status.reachable and "404" in status.error


@pytest.mark.parametrize("text, source", [
    (fenced("int a;\n"), "int a;\n"),
    ("Here:\r\n```C++\r\nint a;\r\n```\r\nDone.", "int a;\n"),
    (fenced("int draft;\n") + fenced("int a;\n", "") + fenced("make", "sh"), "int a;\n"),
    (fenced('{"source": "int a;"}\n', "json"), "int a;"),
    ("```cpp\nint a;\n", None),
    ("int a;", None),
    ("<think>" + fenced("int a;\n"), None),
    ('{"source": 7}', None),
])  # fmt: skip
def test_extract_source(text, source):
    found, why = extract_source(text)
    assert found == source and bool(why) == (source is None)


def test_strip_thinking_is_linear_and_handles_nesting():
    assert strip_thinking("a<think>x<think>y</think>b") == "ab"
    assert strip_thinking("<think>" * 200_000) == ""


def test_request_is_bounded_by_the_cap_and_carries_the_rules():
    dossier = "# f\n" + "line\n" * 5000
    with mock_server(says("no code", 30), says(fenced(GOOD))) as mock:
        result = run_local_session(mock, HostCheck(), dossier=dossier, max_tokens=500)
        first, second = mock.asked
        assert len(mock.prompt(0).encode()) < 13 * 1024 and STARTER in mock.prompt(0)
        assert "held no ```cpp block" in mock.prompt(1)
    assert result.accepted and result.output_tokens == 50
    assert (first["max_tokens"], first["temperature"], first["stream"]) == (500, 0.0, False)
    rules = first["messages"][0]["content"]
    for word in ("ONLY", "inline helper", "__asm", "#pragma optimize", "(char*)this", "param_1", "quirk"):
        assert word in rules
    assert second["messages"][0]["content"] == rules


def test_max_turns_stops_asking_and_hands_off():
    with mock_server(says("no code")) as mock:
        result = run_local_session(mock, HostCheck(), max_turns=1)
        assert len(mock.asked) == 1
    assert (result.outcome, result.handoff) == ("STALL_CUTOFF", "subtier_6d")


def wave(work, mock, *, seen=None, **options):
    """One function through the real orchestrator, with a 6D that knows the answer."""

    def check(task, source):
        ratio = 1.0 if b"return 7" in source else 0.6 if b"return 6" in source else 0.5
        return CheckResult(ratio, verified=ratio == 1.0, builds=("B1",))

    def subtier_6d(task, source, result):
        seen.append(source.decode())
        return Candidate(GOOD.encode(), CheckResult(1.0, verified=True, builds=("B1",)), "6d")

    worker = make_local_worker(mock.config())
    hooks = Hooks(
        lambda task: Prepared(STARTER, "# f\n", "", "# nothing\n"), check, worker=worker,
        subtier_6d=subtier_6d if seen is not None else None,
    )  # fmt: skip
    return Orchestrator(hooks, work, **options).run_wave([FunctionTask("f")])


def test_wave_matches_in_6c(work):
    with mock_server(says(fenced("int f() { return 6; }\n")), says(fenced(GOOD))) as mock:
        entry = wave(work, mock).entries["f"]
    assert (entry.outcome, entry.attempts, entry.output_tokens) == ("MATCHED_6C", 2, 40)


@pytest.mark.parametrize("last", [says(fenced("int f() { return 1; }\n")), says(fenced(GOOD), 99_999)],
                         ids=["stall", "over the cap"])  # fmt: skip
def test_wave_hands_the_best_source_to_6d(work, last):
    """After two stalls, and after a reply over the cap."""
    seen = []
    with mock_server(says(fenced("int f() { return 6; }\n")), last) as mock:
        entry = wave(work, mock, seen=seen).entries["f"]
    assert entry.outcome == "MATCHED_6D" and seen == ["int f() { return 6; }\n"]


def test_a_busy_server_is_waited_for_and_then_ends_the_wave(work):
    waits = []
    busy = Answer(b"loading model", 503, {"Retry-After": "7"})
    with mock_server(busy, says(fenced(GOOD))) as mock:
        assert wave(work, mock, sleep=waits.append).entries["f"].is_match
    assert waits == [7.0]
    (work / "second").mkdir()
    with mock_server(busy) as mock:
        report = wave(work / "second", mock, sleep=waits.append)
    assert report.stopped == "rate_limit" and not report.entries


@pytest.mark.parametrize("body", [
    b"not json", b"[]", b'{"choices": []}', b'{"error": "x"}', b"[" * 50_000,
    json.dumps({"choices": [{"message": {"content": 7}}]}).encode(),
], ids=["text", "list", "no choice", "error", "deep", "number"])  # fmt: skip
def test_a_broken_answer_costs_the_function_and_says_so(work, body):
    with mock_server(Answer(body)) as mock:
        entry = wave(work, mock).entries["f"]
    assert entry.outcome == "UNMATCHED" and "protocol" in entry.reason
