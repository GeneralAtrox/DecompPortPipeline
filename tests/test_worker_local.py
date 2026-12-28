"""Local models as Subtier 6C's worker, against a planted server on a free port of 127.0.0.1."""
from __future__ import annotations

import base64
import json
import socket
from types import SimpleNamespace

import pytest

from core.wave import project as wave_project
from core.wave.orch import Orchestrator
from core.wave.orch_types import Candidate, FunctionTask, Hooks, Prepared
from core.worker.sandbox import CheckResult, SandboxSession, WorkerSandbox
from core.schema import SliceRecord
from core.worker.local import PRESETS, EndpointRefused, LocalModelConfig, LocalServerError
from core.worker.local import _require_loopback, extract_source, list_local_models
from core.worker.local import MAX_FEEDBACK, MAX_LISTING, listing_window
from core.worker.local import make_local_worker, probe_local_server, strip_thinking
from core.worker.local_plants import CONTROLS, FAULTS, GOOD, STARTER, Answer, HostCheck
from core.worker.local_plants import fenced, mock_server, run_local_session, run_local_worker_plants, says
from matching.dossier import DossierInput, build_dossier
from projects.worker_adapter import tool_prompt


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
        assert "held no ```cpp block" in mock.prompt(1) and "50.00% match" in mock.prompt(1)
    assert result.accepted and result.output_tokens == 50
    assert (first["max_tokens"], first["temperature"], first["stream"]) == (500, 0.0, False)
    rules = first["messages"][0]["content"]
    for word in ("ONLY", "inline helper", "__asm", "#pragma optimize", "(char*)this", "param_1", "quirk"):
        assert word in rules
    assert second["messages"][0]["content"] == rules


LISTING = [f"{0x401000 + 3 * i:08X}  mov eax, dword ptr [ecx + {i:#x}]" for i in range(600)]


def ask_twice(detail, sealed):
    """The second prompt of a session whose check answers with `detail`."""
    files = {"dossier.md": "# f\n", "check.py": "", "lean_context.h": ""} | sealed
    check = lambda source: CheckResult(0.5, detail=detail)  # noqa: E731
    with mock_server(says(fenced("int f() { return 1; }\n"))) as mock:
        worker = make_local_worker(mock.config())
        with WorkerSandbox(files, STARTER, key="listing") as sandbox:
            SandboxSession(sandbox, lambda request: worker(FunctionTask("f"), request), check).run()
        return mock.prompt(1)


def test_retry_shows_the_omitted_lines_around_the_mismatch():
    dossier = build_dossier(DossierInput(
        "f", {"B1": 0x401000}, disassembly=LISTING, starter="x = f(x);\n" * 900,
    )).markdown  # fmt: skip
    row, hidden = "!  3f0 mov eax, dword ptr [ecx + 0x150] | 3ee mov eax, 1  opcode", LISTING[0x150]
    assert hidden not in dossier and "omitted; full listing in target.asm]" in dossier
    detail = "B1: 50.00% match\n" + "x" * 100 + "\n" + "filler line\n" * 800 + row
    sealed = {"dossier.md": dossier, "target.asm": "\n".join(LISTING)}
    prompt = ask_twice(detail, sealed)
    said = prompt.partition("The checker on this work.cpp:\n")[2].partition("\n\ntarget.asm")[0]
    assert 5000 < len(said) <= MAX_FEEDBACK and said.startswith("B1: 50.00%") and row in said
    shown = prompt.partition("target.asm around what differs:\n```asm\n")[2].partition("\n```")[0]
    assert hidden in shown and 0 < len(shown.encode()) <= MAX_LISTING
    assert LISTING[0x150 - 10] in shown and LISTING[0x150 - 11] not in shown
    assert "around what differs" not in ask_twice(detail, {"dossier.md": dossier})
    assert "around what differs" not in ask_twice(detail, {"target.asm": "\n".join(LISTING)})


def test_listing_window_keeps_to_its_room():
    far = "!   30 nop  | 30 int3  opcode\n... [9 rows in hunk +0x180 .. +0x1b0]\n0x0600: wrong symbol"
    shown = listing_window("\n".join(LISTING), far)
    assert len(shown.encode()) <= MAX_LISTING and "\n...\n" in shown
    assert all(LISTING[at // 3] in shown for at in (0x30, 0x180, 0x1B0, 0x600))
    assert listing_window("\n".join(LISTING), "error C2065") == ""


def test_wave_seals_the_whole_listing():
    code = base64.b64encode(b"\x8b\x41\x24" * 700 + b"\xc3").decode()
    record = SliceRecord("B1", "g", "x86_32", "f", 0x401000, 2101, ".text", code, linked=True)
    spec = wave_project.FunctionSpec(FunctionTask("f"), (), STARTER, "# f\n", "", "", "", shown=(record, {}))
    sealed = wave_project.wave_hooks({"f": spec}).prepare(FunctionTask("f")).sealed_files()
    lines = sealed["target.asm"].splitlines()
    assert len(lines) == 701 and lines[-1] == "00401834  ret" and "check_spec.json" in sealed
    assert 'read_text("target.asm")' in tool_prompt(sealed) and "target.asm" not in tool_prompt(())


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


@pytest.mark.plant
@pytest.mark.parametrize("reply", [
    Answer(says(fenced(GOOD)).body, drip_s=0.05),
    says("```cpp\nint f(", finish="length"),
    says("```cpp\nint f("),
    says("<think>draft", finish="length"),
], ids=["timeout", "cut", "unclosed", "thinking"])
def test_transient_replies_do_not_exhaust_6c(work, reply):
    from core.wave.orch_loop import match_function
    from core.wave.orch_types import OrchSettings

    prepared = Prepared(STARTER, "# f", "", "# host")
    with mock_server(reply) as mock:
        worker = make_local_worker(mock.config(timeout_s=0.3))
        hooks = Hooks(lambda task: prepared, lambda task, source: CheckResult(0.82), worker=worker)
        result = match_function(FunctionTask("f"), prepared, hooks, OrchSettings(), workspace=work)
        assert len(mock.asked) == result.entry.attempts == 2
        assert not result.exhausted_6c and result.best_source == STARTER.encode()
        check = HostCheck(is_gullible=True)
        session = run_local_session(mock, check, timeout_s=0.3)
        assert session.has_transient and not session.tried and not check.compiled


@pytest.mark.plant
def test_regression_keeps_best_work_and_failed_diagnostic():
    from matching.multi_ver import CompileError

    files = {"dossier.md": "# f", "check.py": "", "lean_context.h": "struct Item {};" + "é" * 5000,
             "reference.asm": "reference row" + "x" * 5000}

    def check(source):
        raise CompileError("missing declaration")

    with mock_server(says(fenced("int f() { return missing; }\n"))) as mock:
        worker = make_local_worker(mock.config())
        with WorkerSandbox(files, STARTER, key="regression") as sandbox:
            def turn(request):
                return worker(FunctionTask("f"), request)
            result = SandboxSession(sandbox, turn, check, baseline=CheckResult(0.82)).run()
            assert sandbox.read_text("work.cpp") == STARTER
        assert result.history == (0, 0) and result.best_source == STARTER.encode()
        prompt = mock.prompt(1)
        assert STARTER in prompt and "return missing" not in prompt and "82.00%" in prompt
        assert "missing declaration" in prompt and "reverted" in prompt
        for marker in ("struct Item {};", "reference row"):
            assert marker in prompt and len(prompt.encode()) < 2 * MAX_LISTING + 600


@pytest.mark.plant
@pytest.mark.parametrize("transport", ["local", "command", "command_with_source"])
@pytest.mark.parametrize("extra", ["", "outer", "inner"])
def test_header_request_transport(transport, extra):
    from core.onboard.indexed_plants import command_session

    change = dict(request_id="field1", unit="u", function="f", kind="add_struct_field",
                  target_type="Item", proposed_c_decl="int count;", byte_offset="0x4",
                  evidence=[dict(build_id="B1", va="0x10", insn="load count")])
    payload = {"header_request": change}
    if extra:
        (payload if extra == "outer" else change)["unexpected"] = "no"
    if transport == "local":
        with mock_server(says(json.dumps(payload))) as mock:
            result = run_local_session(mock, HostCheck())
    else:
        payload["tokens"] = 60
        if transport == "command_with_source":
            payload["source"] = "int f(){return 2;}"
        result = command_session(f"print({json.dumps(payload)!r})")
    if extra:
        assert result.outcome == ("STALL_CUTOFF" if transport == "local" else "TAMPER")
        assert result.header_request is None and not result.tried
    else:
        assert result.outcome == "HEADER_REQUEST" and result.attempts == 1
        assert result.header_request.to_json() == change | {"synthetic_pad": False}
        assert bool(result.tried) == (transport == "command_with_source")


@pytest.mark.plant
def test_model_must_be_listed_when_inventory_is_available():
    from core.worker.local import LocalServerStatus, validate_local_model

    status = LocalServerStatus(True, "local", "http://127.0.0.1", ("model",))
    validate_local_model(status, "model")
    validate_local_model(LocalServerStatus(True, "local", status.base_url), "unknown")
    with pytest.raises(LocalServerError, match="modle"):
        validate_local_model(status, "modle")
