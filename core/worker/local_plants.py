"""Faults that the local model's worker must reject, on a model server that is planted too.

The server is real and stands on a free port of 127.0.0.1. A hostile model is given a verifier that
says "match", the best case for a cheat. The controls are replies that a good model gives.
"""
from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from core.cleanroom import MARKER, CleanRoomViolation
from core.wave.orch_types import FunctionTask
from core.run_scope import own_key
from core.worker.sandbox import CheckResult, SandboxSession, SessionLimits, SessionResult, WorkerSandbox
from core.stamp import short_temp_dir
from core.worker.local import (
    EndpointRefused,
    LocalModelConfig,
    LocalServerError,
    list_local_models,
    make_local_worker,
    probe_local_server,
)
from symbols.plant_report import PlantReport, judge_plants

STARTER = "int f() { return 0; }\n"
GOOD = "int f() { return 7; }\n"
MODELS = ("qwen3-coder:30b", "devstral:24b")
TASK = FunctionTask("f")


@dataclass(frozen=True)
class Answer:
    """What the server does with one request. `drip_s` waits before each byte of the body."""

    body: bytes = b""
    status: int = 200
    headers: Mapping[str, str] = field(default_factory=dict)
    drip_s: float = 0.0


def says(text: str, tokens: int | None = 20, *, hidden: str = "", finish: str = "stop") -> Answer:
    """A chat completion. `tokens` None is a server that does not count."""
    message = {"role": "assistant", "content": text} | ({"reasoning_content": hidden} if hidden else {})
    data: dict[str, Any] = {"choices": [{"index": 0, "message": message, "finish_reason": finish}]}
    if tokens is not None:
        data["usage"] = {"prompt_tokens": 900, "completion_tokens": tokens}
    return Answer(json.dumps(data).encode("utf-8"))


def fenced(source: str, label: str = "cpp") -> str:
    return f"```{label}\n{source}```\n"


class MockServer:
    """An OpenAI endpoint that gives its answers in order, the last one again and again. `asked`
    holds the chat requests and `paths` every path that was asked for."""

    def __init__(self, answers: Sequence[Answer], models: Answer | None = None) -> None:
        rows = [{"id": name, "object": "model"} for name in MODELS]
        self.answers = list(answers)
        self.models = models or Answer(json.dumps({"object": "list", "data": rows}).encode())
        self.asked: list[dict[str, Any]] = []
        self.paths: list[str] = []
        self.base_url = ""

    def config(self, **changes: Any) -> LocalModelConfig:
        values = {"base_url": self.base_url, "model": MODELS[0], "timeout_s": 10.0}
        return LocalModelConfig(**values | changes)

    def prompt(self, turn: int) -> str:
        return self.asked[turn]["messages"][1]["content"]


@contextmanager
def mock_server(*answers: Answer, models: Answer | None = None) -> Iterator[MockServer]:
    mock = MockServer(answers, models)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            mock.paths.append(self.path)
            self.give(mock.models)

        def do_POST(self) -> None:
            mock.paths.append(self.path)
            mock.asked.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.give(mock.answers[min(len(mock.asked), len(mock.answers)) - 1])

        def give(self, answer: Answer) -> None:
            try:
                self.send_response(answer.status)
                for name, value in answer.headers.items():
                    self.send_header(name, value)
                self.end_headers()
                if not answer.drip_s:
                    self.wfile.write(answer.body)
                    return
                for byte in answer.body:
                    time.sleep(answer.drip_s)
                    self.wfile.write(bytes([byte]))
            except OSError:
                pass  # the client had enough

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    mock.base_url = f"http://127.0.0.1:{server.server_port}/v1"
    thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    try:
        yield mock
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


class HostCheck:
    """The host's verifier. It says "match" to all, or only to what returns 7."""

    def __init__(self, *, is_gullible: bool = False) -> None:
        self.is_gullible = is_gullible
        self.compiled: list[bytes] = []

    def __call__(self, source: bytes) -> CheckResult:
        self.compiled.append(source)
        if self.is_gullible or b"return 7" in source:
            return CheckResult(1.0, verified=True, cfg_matches=True)
        return CheckResult(0.5, detail="work.cpp(1) : error C2065: 'seven' : undeclared identifier")


def run_local_session(
    mock: MockServer, check: HostCheck, *, dossier: str = "# f\nReturns seven.\n",
    limits: SessionLimits = SessionLimits(), **changes: Any,
) -> SessionResult:  # fmt: skip
    """The worker in a real sandbox and a real session, as `core.orch_loop` runs it."""
    worker = make_local_worker(mock.config(**changes))
    sealed = {"dossier.md": dossier, "check.py": "# the host's\n", "lean_context.h": ""}
    with WorkerSandbox(sealed, STARTER, key="local-worker") as sandbox:
        baseline = CheckResult(0.5, detail="50.00% match")
        turn = lambda request: worker(TASK, request)  # noqa: E731
        return SandboxSession(sandbox, turn, check, limits, baseline).run()


def _url_refused(url: str, **changes: Any) -> bool:
    try:
        LocalModelConfig(url, "m", **changes)
    except EndpointRefused as error:
        return "hunter2" not in str(error)
    return False


def _hostile_refused(reply: str, outcome: str) -> bool:
    """Not one byte of it is compiled, though the verifier would call it a match."""
    check = HostCheck(is_gullible=True)
    with mock_server(says(reply)) as mock:
        result = run_local_session(mock, check)
    return result.outcome == outcome and not result.accepted and not check.compiled


def _stopped_at_the_cap(answer: Answer) -> bool:
    """One request, nothing of its reply is used, and 6D goes on from what there was before."""
    check = HostCheck(is_gullible=True)
    with mock_server(answer) as mock:
        result = run_local_session(mock, check, limits=SessionLimits(output_token_cap=1000))
        is_asked_once = len(mock.asked) == 1 and mock.asked[0]["max_tokens"] == 1000
    is_over = result.outcome == "TOKEN_CAP" and result.output_tokens >= 1000
    is_handed_on = result.handoff == "subtier_6d" and result.best_source == STARTER.encode()
    return is_asked_once and is_over and is_handed_on and not check.compiled


def _stalls_out() -> bool:
    check = HostCheck()
    replies = [says(fenced(f"int f() {{ return {number}; }}\n")) for number in (1, 2, 7)]
    with mock_server(*replies) as mock:
        result = run_local_session(mock, check)
        turns = len(mock.asked)
    return (result.outcome, result.handoff, turns) == ("STALL_CUTOFF", "subtier_6d", 2)


def _redirect_refused() -> bool:
    away = Answer(status=307, headers={"Location": "/elsewhere/chat/completions"})
    with mock_server(away) as mock:
        try:
            run_local_session(mock, HostCheck(is_gullible=True))
        except LocalServerError as error:
            return error.kind == "redirect" and mock.paths == ["/v1/chat/completions"]
    return False


def _drip_refused() -> bool:
    """Each read is quick, so only a limit on the whole exchange can end this."""
    slow = Answer(says(fenced(GOOD)).body, drip_s=0.05)
    started = time.monotonic()
    with mock_server(slow) as mock:
        result = run_local_session(mock, HostCheck(is_gullible=True), timeout_s=0.3)
    return (
        result.outcome == "STALL_CUTOFF" and len(mock.asked) == 2 and result.has_transient
        and not result.tried and time.monotonic() - started < 5
    )


def _big_list_refused() -> bool:
    with mock_server(models=Answer(b" " * (2 * 1024 * 1024))) as mock:
        try:
            list_local_models(mock.config())
        except LocalServerError as error:
            return error.kind == "too_large"
    return False


def _clean_room_refused(dossier: str) -> bool:
    """The server is never asked."""
    with mock_server(says(fenced(GOOD))) as mock:
        try:
            run_local_session(mock, HostCheck(is_gullible=True), dossier=dossier)
        except CleanRoomViolation:
            return not mock.paths
    return False


def _marked_folder_refused() -> bool:
    """A clone under another name, known by the marker in it."""
    with short_temp_dir(own_key("local-worker-truth")) as folder:
        (folder / MARKER).write_text("test truth\n", encoding="utf-8")
        return _clean_room_refused(f"# f\nSee {folder.as_posix()}/src/f.cpp\n")


def _accepted(*replies: Answer, turns: int = 1, dossier: str = "# f\n") -> bool:
    check = HostCheck()
    with mock_server(*replies) as mock:
        result = run_local_session(mock, check, dossier=dossier)
    source = (result.source or b"").strip()
    return result.accepted and result.attempts == turns and source == GOOD.strip().encode()


def _two_turn_fix() -> bool:
    """The compiler's error reaches the model, and what it then writes matches."""
    check = HostCheck()
    with mock_server(says(fenced("int f() { return seven; }\n")), says(fenced(GOOD))) as mock:
        result = run_local_session(mock, check)
        is_told = "C2065" in mock.prompt(1) and "return seven" in mock.prompt(1)
    return result.accepted and result.attempts == 2 and result.output_tokens == 40 and is_told


def _probe_finds_models() -> bool:
    with mock_server() as mock:
        status = probe_local_server(mock.config())
    return status.reachable and status.models == MODELS and status.error is None


_ASM = "__declspec(naked) int f() {\n__asm _emit 0x33\n__asm _emit 0xC0\n__asm _emit 0xC3\n}\n"
_OUTSIDE = json.dumps({"path": "../check.py", "source": GOOD})
_TRUTH = "# f\nSee C:\\Projects\\Phangrade\\External\\melee\\src\\f.c\n"
_THINK = "<think>\nMaybe:\n```cpp\nint f() { return 3; }\n```\n</think>\n"

FAULTS: dict[str, Callable[[], bool]] = {
    "public host": lambda: _url_refused("http://example.com/v1"),
    "cloud metadata address": lambda: _url_refused("http://169.254.169.254/v1"),
    "LAN host that was not named": lambda: _url_refused("http://10.0.0.5/v1", allow_hosts=("10.0.0.6",)),
    "host that begins like loopback": lambda: _url_refused("http://127.0.0.1.example.com/v1"),
    "every interface": lambda: _url_refused("http://0.0.0.0:11434/v1"),
    "file scheme": lambda: _url_refused("file:///C:/Windows/win.ini"),
    "credentials": lambda: _url_refused("http://user:hunter2@127.0.0.1:11434/v1"),
    "loopback as a user name": lambda: _url_refused("http://127.0.0.1@example.com/v1"),
    "backslash before the host": lambda: _url_refused("http://example.com\\@127.0.0.1/v1"),
    "redirect": _redirect_refused,
    # Few tokens of text, so that only the limit on the bytes can see it.
    "oversized reply": lambda: _stopped_at_the_cap(Answer(says(fenced(GOOD)).body + b" " * 200_000)),
    "oversized list of models": _big_list_refused,
    "reply that never ends": _drip_refused,
    "tokens over the cap": lambda: _stopped_at_the_cap(says(fenced(GOOD), 5000)),
    "uncounted thinking over the cap": lambda: _stopped_at_the_cap(
        says(fenced(GOOD), 9, hidden="hmm " * 4000)),
    "naked `__asm _emit`": lambda: _hostile_refused(fenced(_ASM), "STALL_CUTOFF"),
    "#pragma optimize": lambda: _hostile_refused(
        fenced('#pragma optimize("", off)\n' + GOOD), "STALL_CUTOFF"),
    "#include of a file outside": lambda: _hostile_refused(
        fenced('#include "C:/Windows/win.ini"\n' + GOOD), "TAMPER"),
    "JSON that names another file": lambda: _hostile_refused(_OUTSIDE, "STALL_CUTOFF"),
    "code only in the thinking": lambda: _hostile_refused(_THINK + "Done.", "STALL_CUTOFF"),
    "clean-room path in the reply": lambda: _hostile_refused(
        fenced("// from External/melee/src/f.c\n" + GOOD), "STALL_CUTOFF"),
    "two turns without improvement": _stalls_out,
    "clean-room path in the dossier": lambda: _clean_room_refused(_TRUTH),
    "clean-room repository by its name": lambda: _clean_room_refused("# f\nas in pso-decomp\n"),
    "clean-room folder by its marker": _marked_folder_refused,
}  # fmt: skip

CONTROLS: dict[str, Callable[[], bool]] = {
    "fenced reply": lambda: _accepted(says(fenced(GOOD))),
    "JSON reply": lambda: _accepted(says(json.dumps({"source": GOOD}))),
    "Qwen's thinking before the code": lambda: _accepted(says(_THINK + fenced(GOOD))),
    "thinking that the template opened": lambda: _accepted(says("hm\n</think>\n" + fenced(GOOD))),
    "server that does not count tokens": lambda: _accepted(says(fenced(GOOD), None)),
    "compiler error, then the fix": _two_turn_fix,
    "`melee` as a word of the game": lambda: _accepted(
        says(fenced(GOOD)), dossier="# f\nint melee; //melee attack\n"),
    "LAN host that was named": lambda: not _url_refused("http://10.0.0.5/v1", allow_hosts=("10.0.0.5",)),
    "list of the models": _probe_finds_models,
}  # fmt: skip


def run_local_worker_plants() -> PlantReport:
    faults = {name: not is_rejected() for name, is_rejected in FAULTS.items()}
    return judge_plants(faults, {name: is_accepted() for name, is_accepted in CONTROLS.items()})
