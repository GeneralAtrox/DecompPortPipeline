"""Subtier 6C's worker on a model that runs here: Ollama, LM Studio, llama-server, or any other
server with OpenAI's `/chat/completions` on the loopback interface.

`make_local_worker(config)` is a `Hooks.worker`. Each turn of the session is one request: the
dossier, `work.cpp` as it stands and what the host's check said of it. The session checks the answer,
so the stall cutoff, the token cap, tampering and the handoff to 6D are the same as for any worker.

Prompts hold what a project keeps to itself, so they go to a loopback address, or to a host that was
named in `allow_hosts`, and nowhere else: no redirect is followed and no proxy is used.

A server may cut a prompt that is longer than its context without saying so. Give the model a context
of at least 8k tokens beside `max_tokens`; Ollama's own default can be less.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import threading
from collections.abc import Callable, Sequence
from contextlib import closing, suppress
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from core.cleanroom import FORBIDDEN_REPOS, MARKER, CleanRoomViolation
from core.cleanroom import assert_clean_room_path, refuse_forbidden_names
from core.codec import Record
from core.orch_support import RateLimitError
from core.orch_types import FunctionTask
from core.sandbox import SessionLimits, WorkerRequest, WorkerTurn
from core.sandbox_guard import WORK_FILE
from matching.dossier import MAX_DOSSIER_BYTES
from projects.worker_adapter import SandboxedWorker, TurnContext, WorkerTools

PRESETS: dict[str, str] = {
    "ollama": "http://127.0.0.1:11434/v1",
    "lmstudio": "http://127.0.0.1:1234/v1",
    "llama-server": "http://127.0.0.1:8080/v1",
}
LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})
PROBE_S = 3.0
MAX_TIMEOUT_S = 3600.0
MAX_LIST_BYTES = 1024 * 1024
MAX_FEEDBACK = 2000  # characters of what the check said
_ENVELOPE_BYTES = 64 * 1024  # a reply's JSON around the text
_BYTES_PER_TOKEN = 16  # far more than any text has, JSON's escapes included
_BLOCKS = frozenset({"", "c", "cc", "cpp", "c++", "cxx", "json"})

SYSTEM_PROMPT = f"""\
You write C++ that has to compile to exactly the bytes of one function of an old program.
Reply with ONLY the whole new content of {WORK_FILE} in one ```cpp block: its #include lines as they \
are, and the implementation of the requested function. No explanation.
(A JSON object {{"source": "..."}} with nothing else in it is accepted too.)

Rules:
- Prefer the methods, members and types that the headers already have, and the idioms of the matched \
neighbours in the dossier.
- Never add an inline helper function, a new file or another #include.
- Never use __asm, _emit, a naked function or #pragma optimize.
- Never reach a member by a number, as in (char*)this + 0x24. Use the member.
- Never use a decompiler's names: fn_..., param_1, iVar1, field_0x24. Give real names.
- Never write comments on compiler quirks, such as // MSVC6 quirk.
- After a mismatch, change what the checker's answer points to and keep what already matches."""


class EndpointRefused(ValueError):
    """An address that prompts may not be sent to."""


class LocalServerError(RuntimeError):
    """A request that brought no usable answer. `kind` is `offline`, `timeout`, `busy`, `redirect`,
    `http`, `too_large` or `protocol`. `tokens` are those of a reply that is too large, or 0 if it
    was not read to its end."""

    def __init__(
        self, kind: str, message: str, *, retry_after_s: float | None = None, tokens: int = 0
    ) -> None:
        super().__init__(f"{kind}: {message}")
        self.kind, self.retry_after_s, self.tokens = kind, retry_after_s, tokens


def _checked_url(url: str, allow_hosts: Sequence[str]) -> str:
    """The address without a slash at its end. What is refused is not repeated: it may be a secret."""
    if not re.fullmatch(r"[!-~]+", url) or "\\" in url:
        raise EndpointRefused("base_url holds a character that no address has")
    try:
        parts = urlsplit(url)
        host = parts.hostname
        parts.port  # raises if it is no port
    except ValueError as error:
        raise EndpointRefused(f"base_url is not an address: {error}") from None
    if parts.scheme not in ("http", "https"):
        raise EndpointRefused(f"base_url must be http or https, not {parts.scheme or 'nothing'!r}")
    if "@" in parts.netloc:
        raise EndpointRefused("base_url holds credentials")
    if "?" in url or "#" in url:
        raise EndpointRefused("base_url holds a query or a fragment")
    if not host or host not in LOOPBACK and host not in allow_hosts:
        raise EndpointRefused(f"{host!r} is not a loopback address and not in allow_hosts")
    return url.rstrip("/")


@dataclass(frozen=True)
class LocalModelConfig(Record):
    """`max_tokens` bounds one reply, below what the session's `output_token_cap` still allows.
    `allow_hosts` names other machines, each exactly as it stands in `base_url`. `model` is only
    needed to work, not to ask a server which models it has."""

    base_url: str
    model: str = ""
    temperature: float = 0.0
    max_tokens: int = SessionLimits.output_token_cap
    timeout_s: float = 300.0  # for the whole of one reply
    max_turns: int = SessionLimits.max_attempts
    allow_hosts: tuple[str, ...] = ()
    provider: str = "custom"

    def __post_init__(self) -> None:
        hosts = tuple(host.casefold() for host in self.allow_hosts)
        object.__setattr__(self, "allow_hosts", hosts)
        object.__setattr__(self, "base_url", _checked_url(self.base_url, hosts))
        if not 0.0 <= self.temperature <= 2.0:
            raise ValueError("temperature must be within 0..2")
        if min(self.max_tokens, self.max_turns) < 1:
            raise ValueError("max_tokens and max_turns must be at least 1")
        if not 0.0 < self.timeout_s <= MAX_TIMEOUT_S:
            raise ValueError(f"timeout_s must be over 0 and at most {MAX_TIMEOUT_S:.0f}")

    @classmethod
    def preset(cls, name: str, model: str = "", **changes: Any) -> LocalModelConfig:
        if name not in PRESETS:
            raise ValueError(f"no preset {name!r}; there are {', '.join(PRESETS)}")
        return cls(**{"base_url": PRESETS[name], "model": model, "provider": name} | changes)


def _require_loopback(sock: socket.socket) -> None:
    """`localhost` is only a name: what it led to has to be this machine."""
    address = sock.getpeername()[0]
    if not ipaddress.ip_address(address.partition("%")[0]).is_loopback:
        raise EndpointRefused(f"a loopback name led to {address}")


def _request(config: LocalModelConfig, path: str, body: bytes | None, max_bytes: int, timeout_s: float) -> Any:
    """The JSON that the server answers with. The time limit holds for the whole exchange, not for
    each read, so a server that sends a byte now and then can't hold it open."""
    parts = urlsplit(config.base_url)
    connection_type = getattr(http.client, f"{parts.scheme.upper()}Connection")
    expired = threading.Event()
    with closing(connection_type(parts.hostname, parts.port, timeout=timeout_s)) as connection:
        try:
            connection.connect()
        except OSError as error:
            raise LocalServerError("offline", f"no server at {config.base_url} ({error})") from error
        sock = connection.sock
        if parts.hostname in LOOPBACK:
            _require_loopback(sock)

        def cut() -> None:
            expired.set()
            with suppress(OSError):  # it may be closed already
                sock.shutdown(socket.SHUT_RDWR)

        watchdog = threading.Timer(timeout_s, cut)
        watchdog.daemon = True
        watchdog.start()
        try:
            headers = {"Content-Type": "application/json"}
            connection.request("POST" if body else "GET", parts.path + path, body, headers)
            response = connection.getresponse()
            data = response.read(max_bytes + 1)
        except (OSError, http.client.HTTPException) as error:
            if expired.is_set() or isinstance(error, TimeoutError):
                raise LocalServerError("timeout", f"no whole answer in {timeout_s:g} s") from error
            kind = "offline" if isinstance(error, OSError) else "protocol"
            raise LocalServerError(kind, f"{type(error).__name__}: {error}") from error
        finally:
            watchdog.cancel()
    if expired.is_set():
        raise LocalServerError("timeout", f"no whole answer in {timeout_s:g} s")
    if len(data) > max_bytes:
        raise LocalServerError("too_large", f"over {max_bytes} bytes")
    if response.status != 200:
        _refuse_status(response, data)
    try:
        return json.loads(data)
    except (ValueError, RecursionError) as error:
        raise LocalServerError("protocol", f"the answer is not JSON: {error}") from error


def _refuse_status(response: http.client.HTTPResponse, data: bytes) -> None:
    if 300 <= (status := response.status) < 400:
        raise LocalServerError("redirect", f"HTTP {status}, and redirects are not followed")
    said = " ".join(data[:300].decode("utf-8", "replace").split())
    wait = response.getheader("Retry-After", "")
    retry_after = float(wait) if re.fullmatch(r"\d{1,6}", wait) else None
    kind = "busy" if status in (429, 503) else "http"
    raise LocalServerError(kind, f"HTTP {status}: {said}", retry_after_s=retry_after)


@dataclass(frozen=True)
class LocalServerStatus(Record):
    reachable: bool
    provider: str
    base_url: str
    models: tuple[str, ...] = ()
    error: str | None = None


def list_local_models(config: LocalModelConfig, *, timeout_s: float = PROBE_S) -> tuple[str, ...]:
    """The ids of the installed models. LocalServerError of the kind `offline` if nothing answers."""
    data = _request(config, "/models", None, MAX_LIST_BYTES, timeout_s)
    rows = (data["data"] or []) if isinstance(data, dict) and "data" in data else None
    if not isinstance(rows, list):  # null is Ollama without a model
        raise LocalServerError("protocol", "the answer is no list of models")
    names = [row.get("id") for row in rows if isinstance(row, dict)]
    return tuple(name for name in names if isinstance(name, str) and name.isprintable() and name)


def probe_local_server(config: LocalModelConfig, *, timeout_s: float = PROBE_S) -> LocalServerStatus:
    """The same as a status that never raises for a server's sake."""
    try:
        models = list_local_models(config, timeout_s=timeout_s)
    except LocalServerError as error:
        reachable = error.kind not in ("offline", "timeout")
        return LocalServerStatus(reachable, config.provider, config.base_url, error=str(error))
    return LocalServerStatus(True, config.provider, config.base_url, models)


@dataclass(frozen=True)
class Reply:
    text: str
    tokens: int  # thinking included
    is_cut: bool = False  # it ended at `max_tokens`


def chat(config: LocalModelConfig, question: str, max_tokens: int) -> Reply:
    """One completion of at most `max_tokens`, whatever the server makes of that number."""
    messages = [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": question}]
    body = json.dumps({
        "model": config.model, "messages": messages, "temperature": config.temperature,
        "max_tokens": max_tokens, "stream": False,
    }).encode("utf-8")  # fmt: skip
    max_bytes = _ENVELOPE_BYTES + _BYTES_PER_TOKEN * max_tokens
    data = _request(config, "/chat/completions", body, max_bytes, config.timeout_s)
    try:
        choice = data["choices"][0]
        message = choice["message"]
        text = (message.get("content") or "").encode("utf-8", "replace")
        hidden = message.get("reasoning_content") or message.get("reasoning") or ""
        size = len(text) + len(hidden.encode("utf-8", "replace"))
        reported = (data.get("usage") or {}).get("completion_tokens")
    except (LookupError, TypeError, AttributeError) as error:
        raise LocalServerError("protocol", "the answer is no chat completion") from error
    tokens = _count_tokens(reported, size, max_tokens)
    if tokens > max_tokens:
        raise LocalServerError("too_large", f"{tokens} tokens, over {max_tokens}", tokens=tokens)
    return Reply(text.decode("utf-8"), tokens, choice.get("finish_reason") == "length")


def _count_tokens(reported: object, size: int, allowed: int) -> int:
    """What the server says, but no less than a token for 8 bytes. Without its word, a token for 4
    bytes: that is a guess, so it alone does not make a reply too long."""
    if type(reported) is not int or reported < 1:
        reported = min(size // 4 + 1, allowed)
    return max(reported, size // 8)


def strip_thinking(text: str) -> str:
    """Without `<think>...</think>`. Some templates open it in the prompt, so that a reply only
    closes it; what stands after an open one is all thinking."""
    head, *rest = text.split("<think>")
    kept = head + "".join(piece.partition("</think>")[2] for piece in rest)
    return kept.rpartition("</think>")[2]


def extract_source(text: str) -> tuple[str | None, str]:
    """(source, "") or (None, why there is none). The last closed C++ block counts, since a draft
    may stand before it."""
    text = strip_thinking(text).replace("\r\n", "\n").strip()
    if text.startswith("{"):
        return _payload(text)
    label, lines, found = None, [], ("", "")
    for line in text.split("\n"):
        mark = line.strip()
        if label is None:
            if mark.startswith("```"):
                label, lines = mark[3:].strip().casefold(), []
        elif mark == "```":
            if label in _BLOCKS:
                found = label, "\n".join(lines)
            label = None
        else:
            lines.append(line)
    if label in _BLOCKS:
        return None, "its last code block was not closed"
    if not found[1].strip():
        return None, "it held no ```cpp block"
    return _payload(found[1]) if found[0] == "json" else (found[1] + "\n", "")


def _payload(text: str) -> tuple[str | None, str]:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None, "its JSON can't be read"
    if not isinstance(data, dict) or set(data) != {"source"} or not isinstance(data["source"], str):
        return None, 'its JSON may hold "source" and nothing else; no other file can be written'
    source = data["source"].encode("utf-8", "replace").decode("utf-8")
    return (source, "") if source.strip() else (None, "its source is empty")


_WORDS = FORBIDDEN_REPOS - {"melee", "tp"}  # those two are ordinary names in a game's code
_BARE = re.compile(rf"\b(?:{'|'.join(map(re.escape, sorted(_WORDS)))}|{re.escape(MARKER)})\b", re.I)
_TOKEN = re.compile(r"[^\s\"'`<>|()\[\]{},;=*?]+")


def refuse_clean_room_text(text: str) -> None:
    """Raise if a text names a repository that is test truth only, or a path that leads into one."""
    if found := _BARE.search(text):
        raise CleanRoomViolation(f"the text names clean-room repository {found[0]!r}")
    for token in set(_TOKEN.findall(text)):
        path = token.lstrip("\\/")  # `//melee` is a comment
        if "/" not in path and "\\" not in path:
            continue
        refuse_forbidden_names(path)
        if re.match(r"[A-Za-z]:[\\/]|/[^/]", token) and "\0" not in token:
            assert_clean_room_path(token)


class _LocalRunner:
    """A `ModelRunner`: one request for each turn. `_notes` says why a function's last reply was not
    used, which the host's check can't know."""

    def __init__(self, config: LocalModelConfig) -> None:
        self._config = config
        self._notes: dict[str, str] = {}

    def __call__(self, tools: WorkerTools, context: TurnContext) -> int:
        note = self._notes.get(context.fn_id, "") if context.attempt > 1 else ""
        if context.attempt > self._config.max_turns:
            return 0  # nothing new is a stall, so the session goes on to 6D
        question = self._question(tools, context, note)
        refuse_clean_room_text(question)
        try:
            reply = chat(self._config, question, context.max_output_tokens)
        except LocalServerError as error:
            if error.kind in ("offline", "busy"):  # waited for, and then the wave ends
                raise RateLimitError(str(error), error.retry_after_s) from error
            if error.kind != "timeout":
                raise
            self._notes[context.fn_id] = "it took too long; think less"
            return 0
        source, why = extract_source(reply.text)
        try:
            refuse_clean_room_text(source or "")
        except OSError:  # CleanRoomViolation is one
            source, why = None, "it named a file that may not be used"
        if source is not None:
            tools.write_work(source)
        elif reply.is_cut:
            why += " (cut at the token limit)"
        self._notes[context.fn_id] = why
        return reply.tokens

    def _question(self, tools: WorkerTools, context: TurnContext, note: str) -> str:
        parts = [
            f"Function: {context.fn_id}",
            tools.read_text("dossier.md").encode("utf-8")[:MAX_DOSSIER_BYTES].decode("utf-8", "ignore"),
            f"{WORK_FILE} as it stands:\n```cpp\n{tools.read_text(WORK_FILE)}\n```",
        ]
        if context.attempt > 1:
            if note:
                parts.append(f"Your last reply was not used: {note}.")
            said = context.last_detail[:MAX_FEEDBACK] or "it does not match"
            parts.append(f"The checker on this {WORK_FILE}:\n{said}")
            parts.append(f"Best so far: {context.best_ratio:.2%}. Correct {WORK_FILE}.")
        return "\n\n".join(parts)


def make_local_worker(config: LocalModelConfig) -> Callable[[FunctionTask, WorkerRequest], WorkerTurn]:
    """`Hooks.worker` on a local model. The session's own check answers each turn."""
    if not config.model.strip():
        raise ValueError("a worker needs the name of a model")
    refuse_clean_room_text(config.model)
    worker = SandboxedWorker(_LocalRunner(config), max_output_tokens=config.max_tokens)

    def turn(task: FunctionTask, request: WorkerRequest) -> WorkerTurn:
        try:
            return worker(task, request)
        except LocalServerError as error:
            if error.kind != "too_large":
                raise
            # Nothing of the reply is used, and the session ends at its cap.
            return WorkerTurn(max(error.tokens, request.max_output_tokens))

    return turn
