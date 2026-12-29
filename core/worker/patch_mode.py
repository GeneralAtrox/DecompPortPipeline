"""Exact, sequential model edits and one ordered judgement of distinct outputs."""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from core.cleanroom import FORBIDDEN_REPOS, CleanRoomViolation
from core.worker.policy import STRICT, SourcePolicy, policy_refusal
from core.worker.sandbox_guard import source_escape

if TYPE_CHECKING:
    from matching.variant_compile import Backend, MatchGoal

Verdict = tuple[bool, float, str]
BatchJudge = Callable[[Sequence[bytes]], Sequence[Verdict]]
_NAMES = re.compile(r"\b(?:" + "|".join(map(re.escape, sorted(FORBIDDEN_REPOS))) + r")\b", re.I)


class PatchError(ValueError):
    """An edit cannot be applied unambiguously."""


@dataclass(frozen=True)
class PatchEdit:
    find: str
    replace: str

    def __post_init__(self) -> None:
        if not isinstance(self.find, str) or not self.find or not isinstance(self.replace, str):
            raise PatchError("expected nonempty find and string replace")


def parse_edits(payload: Mapping[str, object]) -> tuple[PatchEdit, ...]:
    if not isinstance(payload, Mapping) or set(payload) != {"edits"}:
        raise PatchError("expected only edits")
    rows = payload["edits"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= 16:
        raise PatchError("expected 1..16 edits")
    edits = []
    for row in rows:
        if not isinstance(row, Mapping) or set(row) != {"find", "replace"}:
            raise PatchError("expected only find and replace")
        edits.append(PatchEdit(row["find"], row["replace"]))
    return tuple(edits)


def check_candidate_text(text: str, workspace: Path | None = None) -> None:
    """For edits and training, even a bare ambiguous repository name is excluded."""
    from core.worker.local import refuse_clean_room_text

    refuse_clean_room_text(text, workspace)
    if _NAMES.search(text):
        raise CleanRoomViolation("clean-room name in candidate")


def apply_edits(base_source: str, edits: Sequence[PatchEdit]) -> str:
    for edit in edits:
        count = base_source.count(edit.find)
        if not count:
            raise PatchError("target not found")
        if count > 1:
            raise PatchError("ambiguous target")
        base_source = base_source.replace(edit.find, edit.replace, 1)
    check_candidate_text(base_source)
    return base_source


@dataclass(frozen=True)
class BatchPatchOutcome:
    best_source: bytes | None
    best_ratio: float
    verified: bool
    evaluated: int
    valid_candidates: int
    rejected_patches: int
    winning_index: int | None
    detail: str


def _candidate(base: str, payload: Mapping[str, object], policy: SourcePolicy = STRICT) -> bytes:
    from matching.variant_compile import check_source
    from core.wave.lint_gate import check_source_lint

    if isinstance(payload, Mapping) and set(payload) == {"source"}:
        source = payload["source"]
        if not isinstance(source, str):
            raise PatchError("expected source text")
        check_candidate_text(source)
    else:
        source = apply_edits(base, parse_edits(payload))
    if not source.strip():
        raise PatchError("empty source")
    data = source.encode()
    check_source(source)
    if policy.review_lint and (hits := check_source_lint(source)):
        raise PatchError(f"review lint: {hits[0]}")
    if why := source_escape(data) or policy_refusal(data, policy):
        raise PatchError(why)
    return data


def evaluate_patch_candidates(
    base_source: str, candidate_payloads: Sequence[Mapping[str, object]], *,
    judge_batch: BatchJudge | None = None, judge_one: Callable[[bytes], Verdict] | None = None,
    policy: SourcePolicy = STRICT,
) -> BatchPatchOutcome:
    """Count valid replies before deduplication. Indices always refer to the original replies."""
    unique: dict[bytes, int] = {}
    rejected = 0
    for index, payload in enumerate(candidate_payloads):
        try:
            unique.setdefault(_candidate(base_source, payload, policy), index)
        except (ValueError, OSError):
            rejected += 1
    sources = list(unique)
    if not sources:
        return BatchPatchOutcome(None, 0.0, False, 0, 0, rejected, None, "no valid candidates")
    if isinstance(judge_batch, _CompilerJudge):
        results = judge_batch(sources, base=base_source)
    elif judge_batch is not None:
        results = judge_batch(sources)
    elif judge_one is not None:
        results = [judge_one(source) for source in sources]
    else:
        raise ValueError("a batch or single judge is required")
    if len(results) != len(sources):
        raise ValueError("expected one verdict per candidate")
    winner = max(range(len(results)), key=lambda i: (True, 0) if results[i][0] else (False, results[i][1]))
    verified, ratio, detail = results[winner]
    source = sources[winner]
    return BatchPatchOutcome(source, ratio, verified, len(unique), len(candidate_payloads) - rejected,
                             rejected, unique[source], detail)


@dataclass(frozen=True)
class _AuditedGoal:
    """Batch copies deliberately define siblings. Only standalone objects may prove a match."""
    goal: MatchGoal

    def verify(self, unit, compiled_symbol=None):
        from core.worker.object_audit import extra_definition
        from formats import FormatError

        if compiled_symbol is None:
            reason = extra_definition(unit, self.goal.compiled_name(unit))
            if reason is not None:
                raise FormatError(reason)
        return self.goal.verify(unit, compiled_symbol)


@dataclass(frozen=True)
class _CompilerJudge:
    goal: MatchGoal
    backend: Backend
    batch_size: int
    policy: SourcePolicy = STRICT

    def __call__(self, sources: Sequence[bytes], *, base: str | None = None) -> list[Verdict]:
        from matching.doctor.permuter_batch import BatchCompiler

        if not sources:
            return []
        texts = [source.decode() for source in sources]
        baseline = texts[0] if base is None else base
        for text in dict.fromkeys([baseline, *texts]):
            _candidate("", {"source": text}, self.policy)
        batch = BatchCompiler(self.backend, self.goal, baseline, self.batch_size)
        batch.goal = _AuditedGoal(self.goal)
        return [(r.verified, r.ratio, r.error or r.how) for r in batch.judge(texts)]


def make_batch_compiler_judge(goal: MatchGoal, backend: Backend, *, batch_size: int = 16,
                              policy: SourcePolicy = STRICT) -> BatchJudge:
    """Use the original starter as the control when called through evaluate_patch_candidates."""
    return _CompilerJudge(goal, backend, batch_size, policy)
