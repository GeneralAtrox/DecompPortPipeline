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
from pathlib import Path

from core.cleanroom import FORBIDDEN_REPOS, MARKER, CleanRoomViolation
from core.cleanroom import assert_clean_room_path, refuse_forbidden_names
from core.codec import loads_json
from core.worker.patch_mode import BatchJudge, apply_edits, evaluate_patch_candidates, parse_edits
from core.schema import HeaderChangeRequest
from core.wave.orch_support import RateLimitError
from core.wave.orch_types import FunctionTask
from core.worker.policy import STRICT, SourcePolicy
from core.worker.sandbox import WorkerRequest, WorkerTurn
from core.worker.sandbox_guard import WORK_FILE
from core.worker.local_http import (
    LOOPBACK as LOOPBACK,
    PRESETS as PRESETS,
    EndpointRefused as EndpointRefused,
    LocalModelConfig,
    LocalServerError,
    LocalServerStatus as LocalServerStatus,
    _completion_data,
    _require_loopback as _require_loopback,
    check_ollama_runtime as check_ollama_runtime,
    list_local_models as list_local_models,
    probe_local_server as probe_local_server,
    validate_local_model as validate_local_model,
)
from matching.dossier import MAX_DOSSIER_BYTES
from projects.worker_adapter import TARGET_LISTING, SandboxedWorker, TurnContext, WorkerTools, clip_detail

MAX_FEEDBACK = 6000  # characters of what the check said
MAX_LISTING = 1500  # bytes of `target.asm` around what differs
_LISTING_MARGIN = 0x20
_BLOCKS = frozenset({"", "c", "cc", "cpp", "c++", "cxx", "json"})

SYSTEM_PROMPT = f"""\
You write C++ that has to compile to exactly the bytes of one function of an old program.
Reply with ONLY the whole new content of {WORK_FILE} in one ```cpp block: its #include lines as they \
are, and the implementation of the requested function. No explanation.
Alternatively return JSON {{"source": "..."}}. For a small change, return
{{"edits":[{{"find":"exact unique text","replace":"new text"}}]}} in application order.
If a shared header needs changing, return
{{"header_request": {{"request_id":"...", "unit":"...", "function":"...", "kind":"add_struct_field",
"target_type":"...", "proposed_c_decl":"...", "byte_offset":"0x...", "evidence":[{{"build_id":"...",
"va":"0x...", "insn":"..."}}]}}}}. Use actual evidence. Other kinds: fix_vtable_slot, decl_count_window.

Rules:
- Prefer the methods, members and types that the headers already have, and the idioms of the matched \
neighbours in the dossier.
- Never add an inline helper function, a new file or another #include.
- Never copy-paste, rename, or locally redefine shared-header constants or .CRT$XCU/TU-local \
initializers inside a .cpp file; keep the shared header #include in its original top-of-file order.
- Never move #include directives mid-file after definitions, remove a shared-constants #include to \
replace it with local statics, manipulate .bss hash order, or invent unbacked *Inline.h/*Helpers.h/\
*Utils.h/duplicate *Constants.h headers.
- When integrating a matched TU across headers/TUs, place inline utilities directly into the owning \
class's existing header (and re-verify PCH + all builds), never invent a brand-new .h file without \
binary __FILE__/debug backing or explicit human approval, and fold repeated helpers/constants across TUs.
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
    alternatives: tuple[str, ...] = ()


def chat(config: LocalModelConfig, question: str, max_tokens: int) -> Reply:
    """Share the turn budget across samples and charge once for all reasoning and output."""
    messages = [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": question}]
    n = min(config.n_candidates, max_tokens)
    texts, reported, choices = _completion_data(config, messages, max_tokens // n, n)
    size = 0
    try:
        for text, choice in zip(texts, choices):
            message = choice["message"]
            hidden = message.get("reasoning_content") or message.get("reasoning") or ""
            size += len(text.encode("utf-8", "replace")) + len(hidden.encode("utf-8", "replace"))
    except AttributeError as error:
        raise LocalServerError("protocol", "the answer is no chat completion") from error
    tokens = _count_tokens(reported, size, max_tokens)
    if tokens > max_tokens:
        raise LocalServerError("too_large", f"{tokens} tokens, over {max_tokens}", tokens=tokens)
    texts = [text.encode("utf-8", "replace").decode() for text in texts]
    return Reply(texts[0], tokens, choices[0].get("finish_reason") == "length", tuple(texts[1:]))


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


@dataclass(frozen=True)
class _Edit:
    source: str | None = None
    header: HeaderChangeRequest | None = None
    reason: str = ""
    truncated: bool = False


def extract_source(text: str) -> tuple[str | None, str]:
    """The last closed source block, or the reason no source was supplied."""
    edit = _extract(text)
    return edit.source, edit.reason or ("" if edit.source else "header request only")


def _extract(text: str, *, base_source: str = "") -> _Edit:
    text = strip_thinking(text).replace("\r\n", "\n").strip()
    if text.startswith("{"):
        return _payload(text, base_source=base_source)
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
        return _Edit(reason="its last code block was not closed", truncated=True)
    if not found[1].strip():
        return _Edit(reason="it held no ```cpp block")
    return _payload(found[1], base_source=base_source) if found[0] == "json" else _Edit(found[1] + "\n")


def _payload(text: str, *, base_source: str = "") -> _Edit:
    try:
        data = loads_json(text.encode())
    except (ValueError, RecursionError):
        return _Edit(reason="its JSON can't be read", truncated=not text.rstrip().endswith("}"))
    if not isinstance(data, dict) or not data or data.keys() - {"source", "edits", "header_request"}:
        return _Edit(reason="only source, edits and header_request are allowed")
    source = data.get("source")
    if "edits" in data:
        if "source" in data:
            return _Edit(reason="choose source or edits")
        try:
            source = apply_edits(base_source, parse_edits({"edits": data["edits"]}))
        except (ValueError, OSError):
            return _Edit(reason="invalid edits")
    if ("source" in data or "edits" in data) and (not isinstance(source, str) or not source.strip()):
        return _Edit(reason="invalid source")
    try:
        header = HeaderChangeRequest.from_json(data["header_request"]) if "header_request" in data else None
        if header:
            refuse_clean_room_text(json.dumps(header.to_json(), ensure_ascii=False))
        if source:
            source = source.encode("utf-8", "replace").decode("utf-8")
    except (ValueError, OSError):
        return _Edit(reason="invalid header request")
    return _Edit(source, header)


_WORDS = FORBIDDEN_REPOS - {"melee", "tp"}  # those two are ordinary names in a game's code
_BARE = re.compile(rf"\b(?:{'|'.join(map(re.escape, sorted(_WORDS)))}|{re.escape(MARKER)})\b", re.I)
_TOKEN = re.compile(r"[^\s\"'`<>|()\[\]{},;=*]+")


def refuse_clean_room_text(text: str, workspace: Path | None = None) -> None:
    """Raise if a text names a repository that is test truth only, or a path that leads into one."""
    if found := _BARE.search(text):
        raise CleanRoomViolation(f"the text names clean-room repository {found[0]!r}")
    bases = (Path.cwd(), workspace) if workspace is not None else (Path.cwd(),)
    quoted = {m[2] for m in re.finditer(r"""(["'])([^\r\n]*?)\1""", text)}
    for token in quoted | set(_TOKEN.findall(text)):
        token = token.replace("\\", "/")
        if token.startswith("//?/"):
            token = token[4:]
            if token[:4].casefold() == "unc/":
                token = "//" + token[4:]
        if "/" not in token.lstrip("/") and not re.match(r"^[A-Za-z]:", token):
            continue  # e.g. //melee in a comment
        refuse_forbidden_names(token)
        if "\0" in token:
            raise CleanRoomViolation("invalid path")
        for base in bases:
            assert_clean_room_path(base / token)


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
    """One request per turn. Retry feedback belongs to the session, never to the wave."""

    def __init__(self, complete: Callable[[str, int], Reply], max_turns: int,
                 judge_batch: BatchJudge | None = None, policy: SourcePolicy = STRICT) -> None:
        self._policy = policy
        self._judge_batch = judge_batch
        self._complete, self._max_turns = complete, max_turns

    def __call__(self, tools: WorkerTools, context: TurnContext) -> int | WorkerTurn:
        if context.attempt > self._max_turns:
            return WorkerTurn(0, unused_reason="turn limit reached")
        base = tools.read_text(WORK_FILE)
        question = self._question(tools, context, base)
        refuse_clean_room_text(question)
        try:
            reply = self._complete(question, context.max_output_tokens)
        except LocalServerError as error:
            if error.kind in ("offline", "busy"):  # waited for, and then the wave ends
                raise RateLimitError(str(error), error.retry_after_s) from error
            if error.kind != "timeout":
                raise
            return WorkerTurn(0, unused_reason="it took too long", has_transient=True)
        edit = self._select(reply, base)
        if edit.reason:
            reason = edit.reason + (" (cut at the token limit)" if reply.is_cut else "")
            return WorkerTurn(reply.tokens, unused_reason=reason, has_transient=reply.is_cut or edit.truncated)
        if edit.source is not None:
            try:
                refuse_clean_room_text(edit.source)
            except OSError:
                return WorkerTurn(reply.tokens, unused_reason="it named a file that may not be used")
            tools.write_work(edit.source)
        if edit.header:
            tools.request_header_change(edit.header)
        return reply.tokens

    def _select(self, reply: Reply, base: str) -> _Edit:
        edits = [_extract(text, base_source=base) for text in (reply.text, *reply.alternatives)]
        if not reply.alternatives:
            return edits[0]
        candidates = [edit for edit in edits if edit.source]
        if candidates and self._judge_batch:
            result = evaluate_patch_candidates(base, [{"source": e.source} for e in candidates],
                                               judge_batch=self._judge_batch, policy=self._policy)
            if result.winning_index is not None:
                return candidates[result.winning_index]
            return next((e for e in edits if not e.reason and not e.source), _Edit(reason=result.detail))
        return next((edit for edit in edits if not edit.reason), edits[0])

    def _question(self, tools: WorkerTools, context: TurnContext, base: str) -> str:
        dossier = tools.read_text("dossier.md")
        parts = [
            f"Function: {context.fn_id}",
            dossier.encode("utf-8")[:MAX_DOSSIER_BYTES].decode("utf-8", "ignore"),
            f"{WORK_FILE} as it stands:\n```cpp\n{base}\n```",
        ]
        for name, language in (("lean_context.h", "cpp"), ("reference.asm", "asm")):
            if name in context.sealed_files:
                raw = tools.read_text(name).encode("utf-8")
                if shown := raw[:MAX_LISTING].decode("utf-8", "ignore").strip():
                    parts.append(f"{name}:\n```{language}\n{shown}\n```")
        if context.attempt > 1 or context.last_detail:
            said = clip_detail(context.last_detail, MAX_FEEDBACK) or "it does not match"
            if said.startswith(("Previous edit regressed", "Your last reply was not used")):
                parts.append(said)
            else:
                parts.append(f"The checker on this {WORK_FILE}:\n{said}")
            if TARGET_LISTING in context.sealed_files and _OMITTED in dossier:
                if shown := listing_window(tools.read_text(TARGET_LISTING), said):
                    parts.append(f"{TARGET_LISTING} around what differs:\n```asm\n{shown}\n```")
            parts.append(f"Best so far: {context.best_ratio:.2%}. Correct {WORK_FILE}.")
        return "\n\n".join(parts)


def make_local_worker(
    config: LocalModelConfig, *, judge_batch: BatchJudge | None = None,
) -> Callable[[FunctionTask, WorkerRequest], WorkerTurn]:
    """`Hooks.worker` on a local model. The session's own check answers each turn."""
    if not config.model.strip():
        raise ValueError("a worker needs the name of a model")
    refuse_clean_room_text(config.model)
    return completion_worker(lambda question, limit: chat(config, question, limit), config.max_turns,
                             config.max_tokens, judge_batch=judge_batch)


def completion_worker(complete: Callable[[str, int], Reply], turns: int, tokens: int,
                      *, judge_batch: BatchJudge | None = None):
    """Share the prompt, answer policy and session accounting across transports."""
    def turn(task: FunctionTask, request: WorkerRequest) -> WorkerTurn:
        try:
            runner = CompletionRunner(complete, turns, judge_batch, task.policy)
            return SandboxedWorker(runner, max_output_tokens=tokens)(task, request)
        except LocalServerError as error:
            if error.kind != "too_large":
                raise
            # Nothing of the reply is used, and the session ends at its cap.
            return WorkerTurn(max(error.tokens, request.max_output_tokens))

    return turn
