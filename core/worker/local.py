"""Subtier 6C's worker on a model that runs here: Ollama, LM Studio, llama-server, or any other
server with OpenAI's `/chat/completions` on the loopback interface.

`make_local_worker(config)` is a `Hooks.worker`. Each turn of the session is one request: the
dossier, `work.cpp` as it stands and what the host's check said of it. The session checks the answer,
so the stall cutoff, the token cap, tampering and the handoff to 6D are the same as for any worker.

Prompts hold what a project keeps to itself, so they go to a loopback address, or to a host that was
named in `allow_hosts`, and nowhere else: no redirect is followed and no proxy is used.

A server may cut a prompt that is longer than its context without saying so. Give the model a context
of at least 12k tokens beside `max_tokens`; Ollama's own default can be less. `probe_local_server`
warns of that where the model is loaded already.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass

from core.cleanroom import FORBIDDEN_REPOS, MARKER, CleanRoomViolation
from core.cleanroom import assert_clean_room_path, refuse_forbidden_names
from core.wave.orch_support import RateLimitError
from core.wave.orch_types import FunctionTask
from core.worker.sandbox import WorkerRequest, WorkerTurn
from core.worker.sandbox_guard import WORK_FILE
from core.worker.local_http import (
    LOOPBACK as LOOPBACK,
    PRESETS as PRESETS,
    EndpointRefused as EndpointRefused,
    LocalModelConfig,
    LocalServerError,
    LocalServerStatus as LocalServerStatus,
    _request,
    _require_loopback as _require_loopback,
    check_ollama_runtime as check_ollama_runtime,
    list_local_models as list_local_models,
    probe_local_server as probe_local_server,
)
from matching.dossier import MAX_DOSSIER_BYTES
from projects.worker_adapter import TARGET_LISTING, SandboxedWorker, TurnContext, WorkerTools, clip_detail

MAX_FEEDBACK = 6000  # characters of what the check said
MAX_LISTING = 1500  # bytes of `target.asm` around what differs
_LISTING_MARGIN = 0x20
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


_OMITTED = f"omitted; full listing in {TARGET_LISTING}"
# The target's offset in a row that differs, in a message on a reference, or of a hunk's middle.
_OFFSET = re.compile(r"^! {1,4}([0-9a-f]+) |^0x([0-9a-f]+): |\+0x([0-9a-f]+)(?= \.\. |\]$)", re.M)
_LISTED = re.compile(r"([0-9A-F]{8,16})  ")


def listing_window(listing: str, feedback: str, limit: int = MAX_LISTING) -> str:
    """The lines of `target.asm` around what the feedback says differs, in `limit` bytes. Where that
    is not enough for the whole span, the lines nearest to a difference are taken."""
    wrong = sorted({int(next(filter(None, found)), 16) for found in _OFFSET.findall(feedback)})
    lines = [(int(at[1], 16), line) for line in listing.splitlines() if (at := _LISTED.match(line))]
    if not wrong or not lines:
        return ""
    start = lines[0][0]
    low, high = wrong[0] - _LISTING_MARGIN, wrong[-1] + _LISTING_MARGIN
    span = [(at - start, line) for at, line in lines if low <= at - start <= high]
    room, kept = limit, set()
    nearest = sorted(range(len(span)), key=lambda i: min(abs(span[i][0] - one) for one in wrong))
    for index in nearest:
        room -= len(span[index][1].encode("utf-8")) + 5  # it may need a "..." before it
        if room < 0:
            break
        kept.add(index)
    found: list[str] = []
    for index in sorted(kept):
        if found and index - 1 not in kept:
            found.append("...")
        found.append(span[index][1])
    return "\n".join(found)


class CompletionRunner:
    """A `ModelRunner`: one request for each turn. `_notes` says why a function's last reply was not
    used, which the host's check can't know."""

    def __init__(self, complete: Callable[[str, int], Reply], max_turns: int) -> None:
        self._complete, self._max_turns = complete, max_turns
        self._notes: dict[str, str] = {}

    def __call__(self, tools: WorkerTools, context: TurnContext) -> int:
        note = self._notes.get(context.fn_id, "") if context.attempt > 1 else ""
        if context.attempt > self._max_turns:
            return 0  # nothing new is a stall, so the session goes on to 6D
        question = self._question(tools, context, note)
        refuse_clean_room_text(question)
        try:
            reply = self._complete(question, context.max_output_tokens)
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
        dossier = tools.read_text("dossier.md")
        parts = [
            f"Function: {context.fn_id}",
            dossier.encode("utf-8")[:MAX_DOSSIER_BYTES].decode("utf-8", "ignore"),
            f"{WORK_FILE} as it stands:\n```cpp\n{tools.read_text(WORK_FILE)}\n```",
        ]
        if context.attempt > 1 or context.last_detail:
            if note:
                parts.append(f"Your last reply was not used: {note}.")
            said = clip_detail(context.last_detail, MAX_FEEDBACK) or "it does not match"
            parts.append(f"The checker on this {WORK_FILE}:\n{said}")
            if TARGET_LISTING in context.sealed_files and _OMITTED in dossier:
                if shown := listing_window(tools.read_text(TARGET_LISTING), said):
                    parts.append(f"{TARGET_LISTING} around what differs:\n```asm\n{shown}\n```")
            parts.append(f"Best so far: {context.best_ratio:.2%}. Correct {WORK_FILE}.")
        return "\n\n".join(parts)


def make_local_worker(config: LocalModelConfig) -> Callable[[FunctionTask, WorkerRequest], WorkerTurn]:
    """`Hooks.worker` on a local model. The session's own check answers each turn."""
    if not config.model.strip():
        raise ValueError("a worker needs the name of a model")
    refuse_clean_room_text(config.model)
    return completion_worker(lambda question, limit: chat(config, question, limit), config.max_turns, config.max_tokens)


def completion_worker(complete: Callable[[str, int], Reply], turns: int, tokens: int):
    """Share the prompt, answer policy and session accounting across transports."""
    worker = SandboxedWorker(CompletionRunner(complete, turns), max_output_tokens=tokens)

    def turn(task: FunctionTask, request: WorkerRequest) -> WorkerTurn:
        try:
            return worker(task, request)
        except LocalServerError as error:
            if error.kind != "too_large":
                raise
            # Nothing of the reply is used, and the session ends at its cap.
            return WorkerTurn(max(error.tokens, request.max_output_tokens))

    return turn
