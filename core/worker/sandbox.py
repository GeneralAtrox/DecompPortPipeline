"""Subtier 6C: a worker in a sealed folder, with a stall cutoff and an output-token cap.

The verdict never comes from the sandbox. The host reads `work.cpp`, checks it with its own
`check_fn` and accepts it only if the seal holds before and after. `check.py` is for the worker's
own use; it must build in another folder, since a new file in the sandbox counts as tampering.
Nothing here records a verdict: the caller does that, and only for `MATCHED`.
"""
from __future__ import annotations

import hashlib
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from core.headers.requests import enqueue_request
from core.schema import FastVerifyResult, HeaderChangeRequest
from core.short_root import DEFAULT_SHORT_ROOT
from core.stamp import short_temp_dir
from core.worker.sandbox_guard import MAX_WORK_BYTES, WORK_FILE, SealManifest, TamperError
from core.worker.sandbox_guard import check_seal, resolve_inside, seal, source_doubt, source_escape
from core.worker.policy import STRICT, SourcePolicy
from matching.mismatch import MismatchClass
from matching.multi_ver import CompileError, CompilerUnavailable

SUBTIER_6D = "subtier_6d"
SessionOutcome = Literal[
    "MATCHED", "TAMPER", "HEADER_REQUEST", "STALL_CUTOFF", "TOKEN_CAP", "NEAR_MISS_PLATEAU", "ATTEMPT_CAP",
]  # fmt: skip
MAX_DETAIL = 6000  # characters of what a check said
_CUT = "\n... [the middle is left out]\n"
ALREADY_TRIED = "already tried on this header wave without improvement; it was not compiled again"
_HANDOFFS = frozenset({"STALL_CUTOFF", "TOKEN_CAP", "NEAR_MISS_PLATEAU", "ATTEMPT_CAP"})


@dataclass(frozen=True)
class CheckResult:
    """What the host's verifier says of one source, over all builds that it compiled.

    `match_ratio` is the worst build's. `memo_entries` are (verdict key, result) pairs to remember
    if the source is accepted; the verifier itself must not remember them. `is_transient` says that
    all that kept it from a match is a compiler that gave no answer, which proves nothing.
    `has_transient` says that some build gave none, whatever the others said: the source may be no
    match, but its ratio is not known.
    """

    match_ratio: float
    verified: bool = False
    cfg_matches: bool = False
    builds: tuple[str, ...] = ()
    memo_entries: tuple[tuple[str, FastVerifyResult], ...] = ()
    detail: str = ""
    is_transient: bool = False
    has_transient: bool = False
    mismatch_class: MismatchClass | None = None
    sem_excess: int = 0
    compared: bool = False

    def __post_init__(self) -> None:
        if not 0.0 <= self.match_ratio <= 1.0:
            raise ValueError(f"match_ratio must be within 0..1, not {self.match_ratio}")
        if self.verified:
            if self.match_ratio != 1.0 or not all(r.verified for _, r in self.memo_entries):
                raise ValueError("verified is true but a build is not an exact match")

    @property
    def is_complete(self) -> bool:
        """Whether every build gave an answer, so that the ratio can be compared with another."""
        return not (self.is_transient or self.has_transient)


def run_check(check_fn: Callable[[bytes], CheckResult], source: bytes) -> CheckResult:
    """A source that does not compile is a result with no likeness, not a failure of the run."""
    try:
        return check_fn(source)
    except CompileError as error:
        is_transient = isinstance(error, CompilerUnavailable)
        detail = f"compile failed: {error}"
        return CheckResult(0.0, detail=detail, is_transient=is_transient, has_transient=is_transient)


def clip_detail(text: str, limit: int = MAX_DETAIL) -> str:
    """The start and the end of what a check said, in whole lines where they are not too long."""
    if len(text) <= limit:
        return text
    room = limit - len(_CUT)
    front = room * 7 // 10
    head, tail = text[:front], text[len(text) - (room - front) :]
    if (end := head.rfind("\n")) > front - 400:
        head = head[:end]
    if 0 <= (start := tail.find("\n")) < 400:
        tail = tail[start + 1 :]
    return f"{head}{_CUT}{tail}"


class SourceRefused(CompileError):
    """A submission that is not given to a compiler."""


class WorkerSandbox:
    """A sealed `<short root>/dp-<8hex>` folder, removed at the end of the `with` block.

    A worker reads and writes through `read_text` and `write_work`, or directly in `root`; either
    way `verify_integrity` sees what it did. One refused request latches: the sandbox stays
    tampered even if the worker catches the error itself.
    """

    def __init__(
        self, sealed: Mapping[str, str | bytes], starter: str | bytes, *, key: str,
        root: str | os.PathLike[str] = DEFAULT_SHORT_ROOT, policy: SourcePolicy = STRICT,
    ) -> None:  # fmt: skip
        self._sealed = {name: _bytes(data) for name, data in sealed.items()}
        self.starter = _bytes(starter)
        self._key, self._temp_root, self._policy = key, root, policy
        self._manifest: SealManifest | None = None
        self.tamper_reason: str | None = None

    def __enter__(self) -> WorkerSandbox:
        self._folder = short_temp_dir(f"sandbox:{self._key}", self._temp_root)
        folder = self._folder.__enter__()
        try:
            self._manifest = seal(folder, self._sealed, self.starter)
        except BaseException as error:
            self._folder.__exit__(type(error), error, error.__traceback__)
            raise
        return self

    def __exit__(self, *exc_info: object) -> None:
        root = self.manifest.root
        self._manifest = None
        # A worker may have put a link where the folder was; only the link is removed.
        if os.path.isjunction(root):
            os.rmdir(root)
        elif os.path.islink(root) or os.path.isfile(root):
            os.unlink(root)
        self._folder.__exit__(*exc_info)

    @property
    def manifest(self) -> SealManifest:
        if self._manifest is None:
            raise RuntimeError("the sandbox is not open")
        return self._manifest

    @property
    def root(self) -> Path:
        return self.manifest.root

    def _latch(self, error: TamperError) -> TamperError:
        self.tamper_reason = self.tamper_reason or str(error)
        return error

    def resolve_sandbox_path(
        self, requested: str | os.PathLike[str], *, write: bool = False
    ) -> Path:
        try:
            return resolve_inside(self.manifest, requested, write=write)
        except TamperError as error:
            raise self._latch(error)

    def guarded_read_path(self, requested: str | os.PathLike[str]) -> Path:
        return self.resolve_sandbox_path(requested)

    def read_text(self, requested: str | os.PathLike[str]) -> str:
        path = self.guarded_read_path(requested)
        self.verify_integrity()  # before reading through whatever stands there now
        return path.read_bytes().decode("utf-8", "replace")

    def write_work(self, text: str | bytes, requested: str = WORK_FILE) -> None:
        path = self.resolve_sandbox_path(requested, write=True)
        self.verify_integrity()  # or a planted link would be written through
        path.write_bytes(_bytes(text))

    def verify_integrity(self) -> None:
        if self.tamper_reason is not None:
            raise TamperError(self.tamper_reason)
        try:
            check_seal(self.manifest)
        except TamperError as error:
            raise self._latch(error)

    def read_submission(self) -> bytes:
        """The bytes of `work.cpp` that may be compiled: the seal holds, they read no file and
        keep to the policy.
        SourceRefused means that they must not be compiled."""
        self.verify_integrity()
        with open(self.root / WORK_FILE, "rb") as handle:
            source = handle.read(MAX_WORK_BYTES + 1)
        if len(source) > MAX_WORK_BYTES:
            raise self._latch(TamperError(f"{WORK_FILE} is over {MAX_WORK_BYTES} bytes"))
        if (reason := source_escape(source)) is not None:
            raise self._latch(TamperError(f"{WORK_FILE}: {reason}"))
        if (reason := source_doubt(source, self._policy)) is not None:
            raise SourceRefused(f"{WORK_FILE} was not compiled, {reason}")
        return source


def _bytes(data: str | bytes) -> bytes:
    return data.encode("utf-8") if isinstance(data, str) else bytes(data)


@dataclass(frozen=True)
class WorkerRequest:
    """One turn. `max_output_tokens` is what is left of the cap; the worker's model call must not
    ask for more. `last_detail` is feedback on the previous attempt."""

    sandbox: WorkerSandbox
    attempt: int
    max_output_tokens: int
    best_ratio: float
    last_detail: str = ""


@dataclass(frozen=True)
class WorkerTurn:
    output_tokens: int
    header_request: HeaderChangeRequest | None = None
    unused_reason: str = ""
    has_transient: bool = False


@dataclass(frozen=True)
class SessionLimits:
    """A turn is a stall unless it raises the ratio by `min_ratio_delta` over what it was when the
    stalls were last counted from zero, so that tiny gains do not buy turn after turn.

    From `plateau_threshold` on, 6D takes over. A session that begins there was asked for although
    6D may have had that source, so it goes on until a gain of its own is followed by a stall."""

    max_stalls: int = 2
    output_token_cap: int = 12000
    plateau_threshold: float = 0.85
    handoff_on_plateau: bool = True
    max_attempts: int = 5  # a bound even for a worker that reports no tokens
    min_ratio_delta: float = 0.01

    def __post_init__(self) -> None:
        if min(self.max_stalls, self.output_token_cap, self.max_attempts) < 1:
            raise ValueError("session limits must be at least 1")
        if not 0.0 < self.plateau_threshold <= 1.0:
            raise ValueError("plateau_threshold must be within 0..1")
        if not 0.0 <= self.min_ratio_delta < 1.0:
            raise ValueError("min_ratio_delta must be within 0..1")


@dataclass(frozen=True)
class SessionResult:
    """`best_source` is what Subtier 6D should start from, with `best_check` unless it is still the
    starter. `source` and `check` are only set for a match, and are exactly what was verified.
    `tried` are the SHA-256 of the sources that were compiled and did not match."""

    outcome: SessionOutcome
    attempts: int
    output_tokens: int
    best_ratio: float
    best_source: bytes
    source: bytes | None = None
    check: CheckResult | None = None
    best_check: CheckResult | None = None
    tamper_reason: str | None = None
    header_request: HeaderChangeRequest | None = None
    history: tuple[float, ...] = ()
    tried: tuple[str, ...] = ()
    has_transient: bool = False

    @property
    def accepted(self) -> bool:
        return self.outcome == "MATCHED"

    @property
    def handoff(self) -> str | None:
        return SUBTIER_6D if self.outcome in _HANDOFFS else None


@dataclass
class SandboxSession:
    """Run worker turns against one sandbox until a stopping rule holds. `dead_ends` are the SHA-256
    of sources that an earlier wave compiled in vain under what is still the same to the last bit:
    one of them is a stall, and is not compiled."""

    sandbox: WorkerSandbox
    worker: Callable[[WorkerRequest], WorkerTurn]
    check_fn: Callable[[bytes], CheckResult]
    limits: SessionLimits = field(default_factory=SessionLimits)
    baseline: CheckResult | None = None  # of the starter, if it was checked already
    workspace: str | os.PathLike[str] | None = None  # takes header requests
    dead_ends: frozenset[bytes] = frozenset()

    def run(self) -> SessionResult:
        self.attempts = self.tokens = 0
        self.best = self.baseline.match_ratio if self.baseline else 0.0
        self.best_source = self.sandbox.starter
        self.best_check = self.baseline
        self.history: list[float] = []
        self.tried: list[str] = []
        self.has_transient = False
        try:
            return self._turns()
        except TamperError as error:
            # Nothing that a tampering worker wrote goes on, its best source included.
            return self._result(
                "TAMPER", best_source=self.sandbox.starter, best_check=None,
                tamper_reason=str(error), tried=(),
            )  # fmt: skip

    def _result(self, outcome: SessionOutcome, **extra: object) -> SessionResult:
        values = {
            "outcome": outcome, "attempts": self.attempts, "output_tokens": self.tokens,
            "best_ratio": self.best, "best_source": self.best_source,
            "history": tuple(self.history), "best_check": self.best_check,
            "tried": tuple(self.tried), "has_transient": self.has_transient,
        }  # fmt: skip
        return SessionResult(**(values | extra))

    def _turn(self, detail: str) -> WorkerTurn:
        self.sandbox.verify_integrity()
        request = WorkerRequest(
            self.sandbox, self.attempts, self.limits.output_token_cap - self.tokens,
            self.best, clip_detail(detail),
        )  # fmt: skip
        try:
            turn = self.worker(request)
        except Exception:
            self.sandbox.verify_integrity()  # tampering tells more than the error
            raise
        if type(turn.output_tokens) is not int or turn.output_tokens < 0:
            raise ValueError(f"bad output token count {turn.output_tokens!r}")
        if not isinstance(turn.header_request, HeaderChangeRequest | None):
            raise TypeError("header_request is not a HeaderChangeRequest")
        return turn

    def _is_progress(self, gain: float) -> bool:
        return gain > self.limits.min_ratio_delta - 1e-9

    def _submission(self, seen: dict[bytes, CheckResult]) -> tuple[bytes, CheckResult]:
        try:
            source = self.sandbox.read_submission()
        except SourceRefused as error:
            return b"", CheckResult(0.0, detail=str(error))
        digest = hashlib.sha256(source).digest()
        if digest not in seen:
            seen[digest] = run_check(self.check_fn, source)
            if seen[digest].is_complete and not seen[digest].verified:
                self.tried.append(digest.hex())
        return source, seen[digest]

    def _is_plateau(self, start: float, stalls: int) -> bool:
        level = self.limits.plateau_threshold
        if not self.limits.handoff_on_plateau or self.best < level:
            return False
        return start < level or stalls > 0 and self._is_progress(self.best - start)

    def _turns(self) -> SessionResult:
        stalls, detail = 0, self.baseline.detail if self.baseline else ""
        start = mark = self.best
        seen = {digest: CheckResult(0.0, detail=ALREADY_TRIED) for digest in self.dead_ends}
        if self.baseline is not None:
            seen[hashlib.sha256(self.sandbox.starter).digest()] = self.baseline
        while self.attempts < self.limits.max_attempts:
            self.attempts += 1
            turn = self._turn(detail)
            self.tokens += turn.output_tokens
            if turn.unused_reason:
                source = self.best_source
                note = f"Your last reply was not used: {turn.unused_reason}."
                check = CheckResult(
                    self.best, detail=clip_detail(f"{note}\n{detail}"), is_transient=turn.has_transient,
                )
            else:
                source, check = self._submission(seen)
            self.has_transient |= turn.has_transient or not check.is_complete
            detail = check.detail
            self.sandbox.verify_integrity()  # again, before anything is accepted
            self.history.append(check.match_ratio)
            if check.match_ratio > self.best:
                self.best, self.best_source = check.match_ratio, source
                self.best_check = check
            elif check.match_ratio < self.best:
                self.sandbox.write_work(self.best_source)
                if detail != ALREADY_TRIED:
                    detail = f"Previous edit regressed and was reverted. Its diagnostic:\n{detail}"
            if check.match_ratio > mark and self._is_progress(check.match_ratio - mark):
                stalls, mark = 0, check.match_ratio
            else:
                stalls += 1
            if check.verified:
                self.best_source = source
                return self._result("MATCHED", source=source, check=check)
            if turn.header_request is not None:
                if self.workspace is not None:
                    enqueue_request(self.workspace, turn.header_request)
                return self._result("HEADER_REQUEST", header_request=turn.header_request)
            if stalls >= self.limits.max_stalls:
                return self._result("STALL_CUTOFF")
            if self.tokens >= self.limits.output_token_cap:
                return self._result("TOKEN_CAP")
            if self._is_plateau(start, stalls):
                return self._result("NEAR_MISS_PLATEAU")
        return self._result("ATTEMPT_CAP")
