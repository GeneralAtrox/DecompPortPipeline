"""The way to a model server on this machine: which addresses may be asked, and one bounded request.

Prompts hold what a project keeps to itself, so an address is a loopback address or a host that was
named in `allow_hosts`. No redirect is followed and no proxy is used. `core.worker_local` is what
asks.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import threading
from collections.abc import Sequence
from contextlib import closing, suppress
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import urlsplit

from core.codec import Record
from core.worker.sandbox import SessionLimits

PRESETS: dict[str, str] = {
    "ollama": "http://127.0.0.1:11434/v1",
    "lmstudio": "http://127.0.0.1:1234/v1",
    "llama-server": "http://127.0.0.1:8080/v1",
}
LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})
_ENVELOPE_BYTES = 64 * 1024  # a reply's JSON around the text
_BYTES_PER_TOKEN = 16  # far more than any text has, JSON's escapes included
PROBE_S = 3.0
MAX_TIMEOUT_S = 3600.0
MAX_LIST_BYTES = 1024 * 1024
MIN_CONTEXT = 12 * 1024  # tokens; a dossier, the source and the check's answer need them


class EndpointRefused(ValueError):
    """An address that prompts may not be sent to."""


class LocalServerError(RuntimeError):
    """A request that brought no usable answer. `kind` is `offline`, `timeout`, `busy`, `redirect`,
    `http`, `too_large`, `model` or `protocol`. `tokens` are those of a reply that is too large, or 0 if it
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
    n_candidates: int = 1

    def __post_init__(self) -> None:
        _validate_n(self.n_candidates)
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
    warnings: tuple[str, ...] = ()  # of a server that answers, but may work badly


def validate_local_model(status: LocalServerStatus, model: str) -> None:
    """An empty inventory gives no evidence against a configured model."""
    if status.models and model not in status.models:
        raise LocalServerError("model", f"model {model!r} is not listed by the local server")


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
    warnings = check_ollama_runtime(config, timeout_s=timeout_s)
    return LocalServerStatus(True, config.provider, config.base_url, models, warnings=warnings)


def check_ollama_runtime(config: LocalModelConfig, *, timeout_s: float = PROBE_S) -> tuple[str, ...]:
    """What Ollama says of the model as it is loaded now, where that costs answers or time. Asked
    once. Empty for other servers, a model that is not loaded, and an Ollama that does not say."""
    if config.provider != "ollama":
        return ()
    # Ollama's own API stands beside `/v1`. The changed address is checked like the first one.
    server = replace(config, base_url=config.base_url.removesuffix("/v1"))
    try:
        data = _request(server, "/api/ps", None, MAX_LIST_BYTES, timeout_s)
    except LocalServerError:
        return ()
    rows = data.get("models") if isinstance(data, dict) else None
    wanted = _with_tag(config.model)
    for row in rows if isinstance(rows, list) else ():
        if isinstance(row, dict) and wanted in (_with_tag(row.get("name")), _with_tag(row.get("model"))):
            return _runtime_warnings(config.model, row)
    return ()


def _with_tag(name: object) -> str | None:
    """Ollama lists `qwen3` as `qwen3:latest`. A colon before the last slash is that of a port."""
    if not isinstance(name, str) or not name:
        return None
    return (name if ":" in name.rpartition("/")[2] else f"{name}:latest").casefold()


def _runtime_warnings(model: str, row: dict[str, Any]) -> tuple[str, ...]:
    context, size, in_vram = (
        value if type(value := row.get(key)) is int else None
        for key in ("context_length", "size", "size_vram")
    )
    found = []
    if context is not None and 0 < context < MIN_CONTEXT:  # 0 is an Ollama that does not know
        found.append(
            f"{model} is loaded with a context of {context} tokens, under {MIN_CONTEXT}: Ollama cuts "
            "longer prompts without saying so. Raise OLLAMA_CONTEXT_LENGTH or the model's num_ctx."
        )
    if size is not None and in_vram is not None and 0 <= in_vram < size:
        found.append(
            f"{model} is only partly on the GPU: {_amount(in_vram)} of {_amount(size)} in VRAM, "
            f"{_amount(size - in_vram)} in system memory. Its answers will be slow."
        )
    return tuple(found)


def _amount(size: int) -> str:
    return f"{size / 2**30:.2f} GiB" if size >= 2**30 else f"{size / 2**20:.1f} MiB"


def _validate_n(n: int) -> None:
    if type(n) is not int or not 1 <= n <= 16:
        raise ValueError("n must be within 1..16")


def _completion_data(config: LocalModelConfig, messages: Sequence[dict[str, str]], max_tokens: int, n: int):
    _validate_n(n)
    request = dict(model=config.model, messages=messages, temperature=config.temperature,
                   max_tokens=max_tokens, stream=False)
    if n > 1:
        request["n"] = n
    limit = _ENVELOPE_BYTES + _BYTES_PER_TOKEN * max_tokens * n
    data = _request(config, "/chat/completions", json.dumps(request).encode(), limit, config.timeout_s)
    try:
        choices = data["choices"]
        if not isinstance(choices, list) or not 1 <= len(choices) <= n:
            raise ValueError
        texts = [choice["message"].get("content") or "" for choice in choices]
        if not all(isinstance(text, str) for text in texts):
            raise ValueError
        tokens = (data.get("usage") or {}).get("completion_tokens")
        return texts, tokens, choices
    except (LookupError, ValueError, TypeError, AttributeError) as error:
        raise LocalServerError("protocol", "the answer is no chat completion") from error


def chat_completion_choices(config: LocalModelConfig, messages: Sequence[dict[str, str]],
                            max_tokens: int | None = None, *, n: int = 1) -> tuple[list[str], int]:
    texts, tokens, _ = _completion_data(config, messages, max_tokens or config.max_tokens, n)
    return texts, tokens if type(tokens) is int and tokens >= 0 else 0


def chat_completion(config: LocalModelConfig, messages: Sequence[dict[str, str]],
                    max_tokens: int | None = None) -> tuple[str, int]:
    texts, tokens = chat_completion_choices(config, messages, max_tokens)
    return texts[0], tokens
