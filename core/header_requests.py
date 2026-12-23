"""Changes of headers that workers ask for while a wave runs.

Nobody edits a header during a wave. A `HeaderChangeRequest` goes into the queue of its workspace,
and the queued ones are tried together on a copy: only if no size, offset or virtual slot moves
that was not asked to, a new snapshot is made. The running wave keeps the old one either way.
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import Any, Literal

from core.codec import Record, SchemaError, require
from core.filelock import FileLock, atomic_update_json, read_json
from core.header_compile import HeaderCompiler
from core.header_edit import ChangeRefused, broken_overrides, edit_header
from core.header_index import HeaderTree
from core.header_snapshot import (
    PchSource,
    SnapshotError,
    create_snapshot,
    discard_snapshot,
    frozen,
    load_snapshot,
    next_wave_id,
    verify_snapshot_intact,
)
from core.header_sources import HeaderSources
from core.lean_proof import Layout, Questions, check_lean, include_lines, measure, questions_about
from core.lean_select import LeanContext, UnitNotFound, project_classes
from core.schema import HeaderChangeRequest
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


# --- the canary -------------------------------------------------------------------------------


class _Refused(Exception):
    """The batch may not become a snapshot."""


class _Canary:
    """Tries requests on the headers of a snapshot. One tree per build is kept for all trials."""

    def __init__(
        self, workspace: Path, folder: Path, pch_sources: Sequence[PchSource], limit_s: float
    ) -> None:
        self.workspace, self.folder = workspace, folder
        self.snapshot, self.pch_sources = load_snapshot(folder), tuple(pch_sources)
        self.deadline, self.checks = time.perf_counter() + limit_s, 0
        self.roots = [folder / "headers" / root.name for root in self.snapshot.header_roots]
        self.sources = HeaderSources(self.roots)
        self.compilers = {
            source.compiler.build_id: frozen(folder, self.snapshot, source.compiler)
            for source in pch_sources
        }
        self.trees = {
            build: HeaderTree(self.sources, compiler.defines)
            for build, compiler in self.compilers.items()
        }

    def in_time(self, compiler: HeaderCompiler) -> HeaderCompiler:
        left = self.deadline - time.perf_counter()
        if left <= 0:
            raise _Refused("the canary took too long")
        return replace(compiler, timeout_s=min(compiler.timeout_s, left))

    def attempt(self, requests: Sequence[HeaderChangeRequest], wave_id: str) -> Path:
        """The new snapshot, or `_Refused`. Each build is checked by its own compiler."""
        names = list(dict.fromkeys(request.target_type for request in requests))
        with ThreadPoolExecutor(len(self.compilers)) as pool:
            layouts = dict(zip(self.trees, pool.map(partial(self._truth, names), self.trees)))
            trees, texts = self._edit(requests, layouts)
            for build, tree in trees.items():
                for name in names:
                    if broken := broken_overrides(self.trees[build], tree, name):
                        told = ", ".join(broken[:5])
                        raise _Refused(f"{build}: virtual functions no longer line up in {told}")
            extra = [r.proposed_c_decl for r in requests if r.kind == "decl_count_window"]
            self._refuse_any(
                pool.map(lambda b: self._check_lean(trees[b], layouts[b], names, extra, b), trees)
            )
            folder = self._create(wave_id, texts)
            try:
                snapshot = load_snapshot(folder)
                compilers = {
                    s.compiler.build_id: frozen(folder, snapshot, s.compiler)
                    for s in self.pch_sources
                }
                self._refuse_any(
                    pool.map(
                        lambda b: self._check_pch(trees[b], layouts[b], names, compilers[b]), trees
                    )
                )
            except BaseException:
                discard_snapshot(folder)
                raise
        self.checks += sum(len(x.values) + len(x.slots) for x in layouts.values())
        return folder

    def _refuse_any(self, found: Iterable[tuple[str, ...]]) -> None:
        for build, wrong in zip(self.trees, found):
            if wrong:
                raise _Refused(f"{build}: {'; '.join(wrong[:4])}")

    def _truth(self, names: Sequence[str], build: str) -> Layout:
        """What the snapshot's own PCH says about the classes."""
        context, asked = _project(self.trees[build], names)
        compiler = self.in_time(self.compilers[build])
        return measure(compiler, include_lines(context, self.sources), asked)

    def _edit(
        self, requests: Sequence[HeaderChangeRequest], layouts: dict[str, Layout]
    ) -> tuple[dict[str, HeaderTree], dict[Path, str]]:
        """Every build's tree with the new texts. `layouts` is changed to what has to come out."""
        trees, texts = dict(self.trees), {}
        for request in requests:
            home = next((e.build_id for e in request.evidence if e.build_id in trees), None)
            if home is None:
                raise ChangeRefused("the evidence is from none of the snapshot's builds")
            seen = layouts[home]
            edit = edit_header(request, trees[home], seen)
            texts[edit.path] = edit.text
            for build, layout in layouts.items():
                trees[build] = trees[build].with_changes({edit.path: edit.text})
                layouts[build] = edit.after(layout, layout == seen)
        return trees, texts

    def _check_lean(
        self, tree: HeaderTree, layout: Layout, names: Sequence[str], extra: Sequence[str],
        build: str,
    ) -> tuple[str, ...]:  # fmt: skip
        """Compile the changed classes alone."""
        context, asked = _project(tree, names)
        text = context.text + "".join(f"{decl.strip().rstrip(';')};\n" for decl in extra)
        return check_lean(text, layout, self.in_time(self.compilers[build]), asked)

    def _check_pch(
        self, tree: HeaderTree, layout: Layout, names: Sequence[str], compiler: HeaderCompiler
    ) -> tuple[str, ...]:
        """The same through the new PCH, which the rest of the project's headers went into."""
        context, asked = _project(tree, names)
        lines = include_lines(context, tree.sources)
        return layout.differences(measure(self.in_time(compiler), lines, asked))

    def _create(self, wave_id: str, texts: dict[Path, str]) -> Path:
        origins = {root: r.origin for root, r in zip(self.roots, self.snapshot.header_roots)}
        fresh = [
            replace(s, prebuilt=None, companions=(), compiler=self.in_time(s.compiler))
            for s in self.pch_sources
        ]
        return create_snapshot(
            self.workspace, wave_id, self.roots, fresh, changed=texts, origins=origins
        )


def _project(tree: HeaderTree, names: Sequence[str]) -> tuple[LeanContext, Questions]:
    context = project_classes(tree, list(dict.fromkeys(names)))
    asked = questions_about(context.classes, tree)
    objects = [name for name in context.targets if not tree.pure_virtuals(tree.find_type(name))]
    return context, replace(asked, aligned=tuple(objects))


def apply_batch_canary(
    workspace: str | os.PathLike[str], snapshot_dir: str | os.PathLike[str],
    pch_sources: Sequence[PchSource], requests: Sequence[HeaderChangeRequest] | None = None, *,
    limit_s: float = CANARY_LIMIT_S,
) -> BatchResult:  # fmt: skip
    """Try all queued requests, or the given ones, on the builds of `pch_sources`. The next wave's
    snapshot is made only if all of them pass. Otherwise those that fail on their own are rejected,
    and the others stay queued."""
    workspace, folder = Path(workspace), Path(snapshot_dir).absolute()
    with FileLock(queue_path(workspace).with_suffix(".canary.lock")):
        started = time.perf_counter()
        if requests is None:
            requests = [item.request for item in list_requests(workspace, "queued")]
        if not requests or not pch_sources:
            raise ValueError("no header request to try" if pch_sources else "no build to try on")
        if check := verify_snapshot_intact(folder).problems:
            raise SnapshotError(f"{folder.name}: {'; '.join(check)}")
        canary = _Canary(workspace, folder, pch_sources, limit_s)
        wave_id = next_wave_id(canary.snapshot.wave_id)
        made, reason = _attempt(canary, requests, wave_id)
        seconds = time.perf_counter() - started
        ids = tuple(request.request_id for request in requests)
        if made is not None:
            result = BatchResult(made, ids, {}, canary.checks, seconds)
        else:
            rejected = _offenders(canary, requests, reason, f"{wave_id}-trial", limit_s)
            result = BatchResult(None, (), rejected, canary.checks, seconds)
        if check := verify_snapshot_intact(folder).problems:
            raise SnapshotError(f"{folder.name} changed during the canary: {'; '.join(check)}")
        _record(workspace, result)
    return result


def _attempt(
    canary: _Canary, requests: Sequence[HeaderChangeRequest], wave_id: str
) -> tuple[Path | None, str]:
    try:
        return canary.attempt(requests, wave_id), ""
    except (_Refused, ChangeRefused, UnitNotFound, CompileError) as error:
        return None, str(error)


def _offenders(
    canary: _Canary, requests: Sequence[HeaderChangeRequest], reason: str, trial: str, limit_s: float
) -> dict[str, str]:  # fmt: skip
    """Which requests fail on their own. If none does, the last one conflicts with the others."""
    if len(requests) == 1:
        return {requests[0].request_id: reason}
    found = {}
    for request in requests:
        canary.deadline = time.perf_counter() + limit_s
        made, why = _attempt(canary, [request], trial)
        if made is None:
            found[request.request_id] = why
        else:
            discard_snapshot(made)
    return found or {requests[-1].request_id: f"conflicts with the others: {reason}"}
