"""Opt-in Subtier 6C transport for a trusted local model client.

Pass make_command_worker((absolute_client, ...)) as worker= to wave_hooks. The
client gets one UTF-8 JSON object on stdin (system, prompt, max_tokens) and
returns tokens plus source, header_request or both on stdout. Count reasoning in tokens.
The client gets a private working directory. SandboxExec owns its lifetime
and does not provide OS access control. As with the HTTP client, the model's
output is untrusted and only the host can score it.
"""
from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from core.cleanroom import assert_clean_room_path
from core.schema import HeaderChangeRequest
from core.exec_lint import starts_shell
from core.worker.sandbox import SessionLimits, TamperError
from core.worker.sandbox_exec import SandboxExec
from core.stamp import short_temp_dir
from core.worker.local import (
    SYSTEM_PROMPT, LocalServerError, Reply, completion_worker, refuse_clean_room_text,
)
from core.worker.local_http import MAX_TIMEOUT_S


def make_command_worker(command: Sequence[str], *, timeout_s: float = 90,
                        max_tokens: int = SessionLimits.output_token_cap,
                        max_turns: int = SessionLimits.max_attempts):
    """Return a Hooks.worker. SandboxSession owns the two stalls and cumulative budget."""
    if isinstance(command, (str, bytes)) or not command or not Path(command[0]).is_absolute():
        raise ValueError("supply an argv sequence starting with an absolute executable path")
    exe = assert_clean_room_path(command[0])
    if not exe.is_file() or exe.suffix.lower() in {".bat", ".cmd"} or starts_shell([str(exe)], needs_switch=False):
        raise ValueError("a local executable is required")
    argv = tuple(command)
    for arg in argv:
        refuse_clean_room_text(arg)
    if not 0 < timeout_s <= MAX_TIMEOUT_S or any(type(n) is not int or n < 1 for n in (max_turns, max_tokens)):
        raise ValueError("invalid worker limits")

    def complete(question: str, limit: int) -> Reply:
        data = json.dumps(dict(system=SYSTEM_PROMPT, prompt=question, max_tokens=limit)).encode()
        with short_temp_dir("worker command") as cwd:
            try:
                reply = _run(argv, cwd, data, limit, timeout_s)
            finally:
                if any(cwd.iterdir()):
                    raise TamperError("worker command wrote a file instead of using stdout")
            return _answer(reply, limit)

    return completion_worker(complete, max_turns, max_tokens)


def _run(argv, cwd, data, limit, timeout_s):
    """Bound stdout even for a client that writes forever. Kill the tree
    before joining either pipe thread, including on a blocked stdin write."""
    size = 65536 + 16 * limit

    def send(stream):
        try:
            with stream:
                stream.write(data)
        except BrokenPipeError:
            pass

    with ThreadPoolExecutor(2) as pool, SandboxExec.start(
        argv, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ) as process:
        deadline = time.monotonic() + timeout_s
        pool.submit(send, process.stdin)
        try:
            raw = pool.submit(process.stdout.read, size + 1).result(timeout_s)
            if len(raw) > size:
                raise LocalServerError("too_large", "oversized command reply", tokens=limit)
            code = process.wait(timeout=max(0, deadline - time.monotonic()))
        except (TimeoutError, subprocess.TimeoutExpired) as exc:
            raise LocalServerError("timeout", "worker command timed out") from exc
        if code:
            raise LocalServerError("protocol", f"worker command exited {code}")
        return raw


def _answer(raw: bytes, limit: int) -> Reply:
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise LocalServerError("protocol", "bad command JSON") from exc
    if not isinstance(obj, dict) or "tokens" not in obj or obj.keys() - {"source", "header_request", "tokens"}:
        raise TamperError("worker may return only source, header_request and tokens")
    tokens = obj.pop("tokens")
    text = obj.get("source", "")
    if not obj or not isinstance(text, str) or type(tokens) is not int or tokens < 1:
        raise LocalServerError("protocol", "invalid command reply")
    if "header_request" in obj:
        try:
            HeaderChangeRequest.from_json(obj["header_request"])
        except ValueError as error:
            raise TamperError("invalid header_request") from error
        text += json.dumps(obj["header_request"], ensure_ascii=False)
    tokens = max(tokens, (len(text.encode("utf-8", "replace")) + 7) // 8)
    if tokens > limit:
        raise LocalServerError("too_large", "command exceeded token cap", tokens=tokens)
    return Reply(json.dumps(obj), tokens)
