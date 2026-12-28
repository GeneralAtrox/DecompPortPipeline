"""Changes of headers that workers ask for while a wave runs.

Nobody edits a header during a wave. A `HeaderChangeRequest` goes into the queue of its workspace,
and the queued ones are tried together on a copy: only if no size, offset or virtual slot moves
that was not asked to, a new snapshot is made. The running wave keeps the old one either way.
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal

from core.codec import Record, SchemaError, require
from core.filelock import FileLock, atomic_update_json, read_json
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
from matching.multi_ver import CompileError

QUEUE = "header_requests.json"
CANARY_LIMIT_S = 15.0
Status = Literal["queued", "applied", "rejected"]


@dataclass(frozen=True)
class QueuedRequest(Record):
    request: HeaderChangeRequest
    status: Status = "queued"
    reason: str = ""
    wave_id: str | None = None  # the first wave that has the change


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


def enqueue_request(workspace: str | os.PathLike[str], request: HeaderChangeRequest) -> bool:
    """False if the very same request is there already."""
    is_new = True

    def add(queue: RequestQueue) -> RequestQueue:
        nonlocal is_new
        for item in queue.items:
            if item.request.request_id == request.request_id:
                if item.request != request:
                    raise SchemaError(f"request {request.request_id} exists with other content")
                is_new = False
                return queue
        return replace(queue, items=(*queue.items, QueuedRequest(request)))

    _update(workspace, add)
    return is_new


def list_requests(
    workspace: str | os.PathLike[str], status: Status | None = None
) -> tuple[QueuedRequest, ...]:
    data = read_json(queue_path(workspace), None)
    items = RequestQueue.from_json(data).items if data is not None else ()
    return tuple(item for item in items if status in (None, item.status))


def _record(workspace: str | os.PathLike[str], result: BatchResult) -> None:
    def note(item: QueuedRequest) -> QueuedRequest:
        name = item.request.request_id
        if name in result.applied:
            return replace(item, status="applied", wave_id=result.snapshot.name)
        if name in (result.rejected or {}):
            return replace(item, status="rejected", reason=result.rejected[name])
        return item

    _update(workspace, lambda queue: replace(queue, items=tuple(map(note, queue.items))))


# --- the batch --------------------------------------------------------------------------------


def apply_batch_canary(
    workspace: str | os.PathLike[str], snapshot_dir: str | os.PathLike[str],
    pch_sources: Sequence[PchSource], requests: Sequence[HeaderChangeRequest] | None = None, *,
    limit_s: float = CANARY_LIMIT_S, allow_synthetic: bool = False,
) -> BatchResult:  # fmt: skip
    """Try all queued requests, or the given ones, on the builds of `pch_sources`. The next wave's
    snapshot is made only if all of them pass. Otherwise those that fail on their own are rejected,
    and the others stay queued. `limit_s` is for all of it together.

    Dummy padding never goes into a header: such a request stays queued for the user, who has to
    find the declarations that it counts. `allow_synthetic` is for trials that are thrown away."""
    workspace, folder = Path(workspace), Path(snapshot_dir).absolute()
    lock = FileLock(queue_path(workspace).with_suffix(".canary.lock"))
    with lock, ThreadPoolExecutor(1) as side:
        started = time.perf_counter()
        if requests is None:
            waiting = [item.request for item in list_requests(workspace, "queued")]
            requests = [one for one in waiting if allow_synthetic or not one.synthetic_pad]
        if not allow_synthetic and (pads := [one for one in requests if one.synthetic_pad]):
            count = pads[0].proposed_c_decl.count(PAD_NAME)
            raise ValueError(
                f"{pads[0].request_id} is dummy padding: find the {count} declarations that are "
                f"missing before {pads[0].target_type or pads[0].function}, and ask for those"
            )
        if not requests or not pch_sources:
            raise ValueError("no header request to try" if pch_sources else "no build to try on")
        # The compilers need not wait for this check. Without its result nothing is decided.
        before = side.submit(verify_snapshot_intact, folder)
        made: list[Path] = []
        try:
            canary = Canary(workspace, folder, pch_sources, started + limit_s - _reserve(limit_s))
            wave_id = next_wave_id(canary.snapshot.wave_id)
            applied, rejected = tuple(request.request_id for request in requests), {}
            reason = _refusal(lambda: made.append(canary.attempt(requests, wave_id)))
            if reason is not None:
                applied, rejected = (), _offenders(canary, requests, reason, f"{wave_id}-trial")
        except Exception:
            _refuse_damaged(folder, before.result(), made)  # this tells more
            raise
        _refuse_damaged(folder, before.result(), made)
        _refuse_damaged(folder, verify_snapshot_intact(folder), made)
        seconds = time.perf_counter() - started
        result = BatchResult(made[0] if made else None, applied, rejected, canary.checks, seconds)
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


def _offenders(
    canary: Canary, requests: Sequence[HeaderChangeRequest], reason: str, trial: str
) -> dict[str, str]:
    """Which requests fail on their own. If none does, the last one conflicts with the others.
    All trials share the time of the whole batch: a request whose turn does not come, or does not
    end, is no worse for that and stays queued. The quick check of all comes before the whole
    trial of any, so that a batch with a plain fault in it always gets rid of that."""
    if len(requests) == 1:
        return {requests[0].request_id: reason}

    def whole(request: HeaderChangeRequest) -> None:
        discard_snapshot(canary.attempt([request], trial))

    found: dict[str, str] = {}
    for check in (lambda request: canary.check_alone([request]), whole):
        for request in requests:
            if request.request_id not in found:
                why = _refusal(lambda: check(request))
                if canary.is_late:  # whatever went wrong may be for want of time
                    return found
                if why is not None:
                    found[request.request_id] = why
    return found or {requests[-1].request_id: f"conflicts with the others: {reason}"}
