"""Changes of headers that workers ask for while a wave runs.

Nobody edits a header during a wave. A `HeaderChangeRequest` goes into the queue of its workspace,
and the queued ones are tried together on a copy: only if no size, offset or virtual slot moves
that was not asked to, a new snapshot is made. The running wave keeps the old one either way.
"""
from __future__ import annotations

import base64
import os
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from itertools import combinations
from pathlib import Path
from threading import local
from typing import Any, Literal

from core.codec import Record, SchemaError, require
from core.filelock import FileLock, atomic_update_json, read_json
from core.headers.promotion import PromotionProof
from core.headers.canary import Canary, Refused
from core.headers.declaration import ChangeRefused
from core.headers.snapshot import (
    PchSource,
    SnapshotCheck,
    SnapshotError,
    discard_snapshot,
    next_wave_id,
    verify_snapshot_intact,
)
from core.headers.lean_select import UnitNotFound
from core.schema import PAD_NAME, HeaderChangeRequest
from matching.multi_ver import CompileError, run_compiler

QUEUE = "header_requests.json"
CANARY_LIMIT_S = 15.0
Status = Literal["queued", "staged", "conflict", "applied", "rejected"]


@dataclass(frozen=True)
class QueuedRequest(Record):
    request: HeaderChangeRequest
    status: Status = "staged"
    reason: str = ""
    wave_id: str | None = None  # the first wave that has the change
    matched: bool = False
    pending_source_b64: str | None = None

    def __post_init__(self) -> None:
        # Older queues did not distinguish pending guesses from matched changes.
        if self.status == "queued" and not (self.matched or self.request.synthetic_pad):
            object.__setattr__(self, "status", "staged")


@dataclass(frozen=True)
class RequestQueue(Record):
    schema: Literal["header-requests/1"] = "header-requests/1"
    items: tuple[QueuedRequest, ...] = ()

    def __post_init__(self) -> None:
        ids = [item.request.request_id for item in self.items]
        require(len(ids) == len(set(ids)), "two header requests with one id")


@dataclass(frozen=True)
class BatchResult:
    """`snapshot` is the new wave, or None when the old one stays the latest."""

    snapshot: Path | None
    applied: tuple[str, ...] = ()
    rejected: dict[str, str] | None = None  # request id: reason
    checks: int = 0  # sizes, offsets and slots compared, over all builds
    seconds: float = 0.0
    staged: dict[str, str] | None = None
    conflicts: dict[str, str] | None = None

    @property
    def passed(self) -> bool:
        return self.snapshot is not None


# --- the queue --------------------------------------------------------------------------------


def queue_path(workspace: str | os.PathLike[str]) -> Path:
    return Path(workspace) / "state" / QUEUE


def _update(workspace: str | os.PathLike[str], change: Callable[[RequestQueue], RequestQueue]) -> None:
    def apply(data: Any) -> Any:
        return change(RequestQueue() if data is None else RequestQueue.from_json(data)).to_json()

    atomic_update_json(queue_path(workspace), apply)


def enqueue_request(
    workspace: str | os.PathLike[str], request: HeaderChangeRequest, *, matched: bool = False,
    pending_source: bytes | None = None,
) -> bool:
    """Workers stage by default. Only the host may attest that the caller matched."""
    is_new = True
    encoded = base64.b64encode(pending_source).decode("ascii") if pending_source is not None else None

    def add(queue: RequestQueue) -> RequestQueue:
        nonlocal is_new
        for item in queue.items:
            if item.request.request_id == request.request_id:
                if item.request != request:
                    raise SchemaError(f"request {request.request_id} exists with other content")
                is_new = False
                if item.status == "staged" and encoded is not None:
                    updated = replace(item, pending_source_b64=encoded)
                    return replace(queue, items=tuple(updated if i == item else i for i in queue.items))
                return queue
        status = "queued" if matched or request.synthetic_pad else "staged"
        item = QueuedRequest(request, status, matched=matched, pending_source_b64=encoded)
        return replace(queue, items=(*queue.items, item))

    _update(workspace, add)
    return is_new


def resolve_window(workspace, request_id: str, declarations: str) -> None:
    """Host supplies real declarations for the count diagnosed by 6D."""
    from core.headers.declaration import declaration_text

    def resolve(queue):
        item = next((i for i in queue.items if i.request.request_id == request_id), None)
        require(item and item.status == "queued" and item.request.synthetic_pad
                and item.request.kind == "decl_count_window", "no queued declaration window")
        count = item.request.proposed_c_decl.count(PAD_NAME)
        real = declaration_text(declarations)
        require(count == len([d for d in real.split(";") if d.strip()]), "wrong declaration count")
        change = replace(item.request, synthetic_pad=False, proposed_c_decl=real)
        ready = replace(item, request=change, matched=True)
        return replace(queue, items=tuple(ready if i == item else i for i in queue.items))

    _update(workspace, resolve)


def list_requests(
    workspace: str | os.PathLike[str], status: Status | None = None
) -> tuple[QueuedRequest, ...]:
    data = read_json(queue_path(workspace), None)
    items = RequestQueue.from_json(data).items if data is not None else ()
    # The existing UI's "queued" view lists all pending work, including staged items.
    if status == "queued":
        return tuple(item for item in items if item.status in ("queued", "staged"))
    return tuple(item for item in items if status in (None, item.status))


def _record(workspace: str | os.PathLike[str], result: BatchResult) -> None:
    def note(item: QueuedRequest) -> QueuedRequest:
        name = item.request.request_id
        if name in result.applied:
            return replace(item, status="applied", reason="", wave_id=result.snapshot.name)
        if name in (result.conflicts or {}):
            return replace(item, status="conflict", reason=result.conflicts[name])
        if name in (result.staged or {}):
            return replace(item, status="staged", reason=result.staged[name])
        if name in (result.rejected or {}):
            return replace(item, status="rejected", reason=result.rejected[name])
        return item

    _update(workspace, lambda queue: replace(queue, items=tuple(map(note, queue.items))))


# --- the batch --------------------------------------------------------------------------------


_retry = local()


def _baseline_key(canary: Canary):
    """A rejected edit often returns immediately with a narrower declaration.
    Reuse only the unchanged parent layout, never the trial or its proof."""
    jobs = tuple(canary.compilers.values())
    if any(job.runner is not run_compiler for job in jobs):
        return None
    return canary.folder, canary.snapshot, jobs, tuple(
        (job.toolchain.stamp, tuple(sorted(job.env.items()))) for job in jobs
    )


def apply_batch_canary(
    workspace: str | os.PathLike[str], snapshot_dir: str | os.PathLike[str],
    pch_sources: Sequence[PchSource], requests: Sequence[HeaderChangeRequest] | None = None, *,
    limit_s: float = CANARY_LIMIT_S, allow_synthetic: bool = False,
    proof: PromotionProof | None = None, publish: Callable[[Path], None] | None = None,
) -> BatchResult:  # fmt: skip
    """Try pending requests under one deadline. Explicit unqueued changes are host
    layout trials. Passing a pending worker request explicitly keeps its proof gate.
    Conflicts and staged changes without proof are excluded before compiling.

    Dummy padding never goes into a header: such a request stays queued for the user, who has to
    find the declarations that it counts. `allow_synthetic` is for trials that are thrown away."""
    workspace, folder = Path(workspace), Path(snapshot_dir).absolute()
    lock = FileLock(queue_path(workspace).with_suffix(".canary.lock"))
    with lock, ThreadPoolExecutor(1) as side:
        started = time.perf_counter()
        known = {i.request.request_id: i for i in list_requests(workspace)}
        if requests is None:
            waiting = [i.request for i in known.values() if i.status in ("queued", "staged")]
            requests = [one for one in waiting if allow_synthetic or not one.synthetic_pad]
        if not allow_synthetic and (pads := [one for one in requests if one.synthetic_pad]):
            count = pads[0].proposed_c_decl.count(PAD_NAME)
            raise ValueError(
                f"{pads[0].request_id} is dummy padding: find the {count} declarations that are "
                f"missing before {pads[0].target_type or pads[0].function}, and ask for those"
            )
        if not requests or not pch_sources:
            raise ValueError("no header request to try" if pch_sources else "no build to try on")
        staged, conflicts = {}, _collisions(requests)
        for one in requests:
            key = one.request_id
            if item := known.get(key):
                if item.request != one or item.status not in ("staged", "queued"):
                    raise SchemaError(f"{key} is not the pending request")
                if item.status == "staged":
                    staged[key] = "awaiting binary and caller proof"
        candidates = [r for r in requests if r.request_id not in conflicts
                      and (proof is not None or r.request_id not in staged)]
        # The compilers need not wait for this check. Without its result nothing is decided.
        before = side.submit(verify_snapshot_intact, folder)
        made: list[Path] = []
        try:
            canary = Canary(workspace, folder, pch_sources, started + limit_s - _reserve(limit_s))
            baseline = _baseline_key(canary)
            previous = vars(_retry).pop("last", None)
            if baseline and previous and previous[0] == baseline:
                _, canary.names, canary.slotted, canary.scopes, canary.layouts, canary.trees = previous
                canary.checks = sum(layout.count for layout in canary.layouts.values())
            wave_id = next_wave_id(canary.snapshot.wave_id)
            canary.proof, canary.staged = proof, set(staged)
            applied, rejected = (), {}
            if candidates:
                reason = _refusal(lambda: made.append(canary.attempt(candidates, wave_id)))
                if reason is None:
                    applied = tuple(r.request_id for r in candidates)
                else:
                    rejected = _offenders(canary, candidates, reason, f"{wave_id}-trial", conflicts)
            for key in tuple(staged):
                if key in applied or key in conflicts:
                    del staged[key]
                elif key in rejected:
                    reason = rejected[key]
                    # A standalone decoder trial without a submitted source can be
                    # retried with new proof. Host wave evidence is authoritative.
                    provisional = (type(proof) is PromotionProof and known[key].pending_source_b64 is None
                                   and reason.startswith("unverified field access"))
                    if provisional or reason.startswith(("caller proof missing", "awaiting binary and caller proof")):
                        staged[key] = rejected.pop(key)
                    else:
                        del staged[key]
        except Exception:
            _refuse_damaged(folder, before.result(), made)  # this tells more
            raise
        _refuse_damaged(folder, before.result(), made)
        _refuse_damaged(folder, verify_snapshot_intact(folder), made)
        if baseline and not made and canary.layouts:
            _retry.last = (baseline, canary.names, canary.slotted, canary.scopes,
                           canary.layouts, canary.trees)
        seconds = time.perf_counter() - started
        result = BatchResult(made[0] if made else None, applied, rejected, canary.checks, seconds,
                             staged, conflicts)
        if publish and result.snapshot:
            try:
                publish(result.snapshot)
            except BaseException:
                discard_snapshot(result.snapshot)
                raise
        _record(workspace, result)
    return result


def _refuse_damaged(folder: Path, check: SnapshotCheck, made: Sequence[Path]) -> None:
    """What was made from a damaged snapshot goes with it."""
    if not check:
        for path in made:
            discard_snapshot(path)
        raise SnapshotError(f"{folder.name} is damaged: {'; '.join(check.problems)}")


def _reserve(limit_s: float) -> float:
    """What the end of a batch takes: deleting a trial's files and hashing the snapshot again."""
    return min(1.5, 0.1 * limit_s)


def _refusal(trial: Callable[[], object]) -> str | None:
    """Why the canary refuses, or None if it does not."""
    try:
        trial()
    except (Refused, ChangeRefused, UnitNotFound, CompileError) as error:
        return str(error)
    return None


def _collisions(requests: Sequence[HeaderChangeRequest]) -> dict[str, str]:
    groups = {}
    for r in requests:
        if r.byte_offset is not None:
            groups.setdefault((r.target_type, int(r.byte_offset, 16)), []).append(r)
    return {r.request_id: f"conflicting declarations at {owner}+{offset:#x}"
            for (owner, offset), group in groups.items()
            if len({item.proposed_c_decl for item in group}) > 1 for r in group}


def _offenders(
    canary: Canary, requests: Sequence[HeaderChangeRequest], reason: str, trial: str,
    conflicts: dict[str, str],
) -> dict[str, str]:
    """Separate individual failures from interactions. Timeouts prove neither."""
    if canary.is_late:
        return {}
    if len(requests) == 1:
        return {requests[0].request_id: reason}

    def whole(group):
        discard_snapshot(canary.attempt(group, trial))

    found: dict[str, str] = {}
    # Bisect a regression before trying individual compiles. Passing halves
    # need no further work unless the failure requires their interaction.
    def isolate(group, why):
        if canary.is_late:
            return
        if len(group) == 1:
            found[group[0].request_id] = why
            return
        mid = len(group) // 2
        for half in (group[:mid], group[mid:]):
            if problem := _refusal(lambda: whole(half)):
                isolate(half, problem)

    if reason.startswith("matched caller regressed:"):
        isolate(requests, reason)
        if found or canary.is_late:
            return found
    for check in (canary.check_alone, whole):
        for request in requests:
            if request.request_id not in found:
                why = _refusal(lambda: check([request]))
                if canary.is_late:
                    return found
                if why is not None:
                    found[request.request_id] = why
    clean = [r for r in requests if r.request_id not in found]
    for pair in combinations(clean, 2):
        why = reason if len(requests) == 2 else _refusal(lambda: whole(pair))
        if canary.is_late:
            return found
        if why is not None:
            conflicts.update({r.request_id: why for r in pair})
    # Reduce higher-order interactions to an inclusion-minimal failing subset.
    group = [r for r in clean if r.request_id not in conflicts]
    if len(group) > 2 and (why := _refusal(lambda: whole(group))):
        for one in tuple(group):
            smaller = [r for r in group if r != one]
            if refusal := _refusal(lambda: whole(smaller)):
                group, why = smaller, refusal
            if canary.is_late:
                return found
        conflicts.update({r.request_id: why for r in group})
    return found
