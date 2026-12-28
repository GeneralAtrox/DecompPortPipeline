"""Host-owned instruction and best-source inputs for staged header trials."""
from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path

from core.headers.declaration import ChangeRefused, declaration_text
from core.headers.edit import Edit
from core.headers.lean_proof import field_expressions
from core.headers.snapshot import compile_against_snapshot
from core.schema import HeaderChangeRequest
from matching.multi_ver import CompileJob, Compiler, run_compiler


@dataclass(frozen=True)
class Access:
    """An actual decoded memory operand, with its instruction in canonical assembly."""

    insn: str
    displacement: int
    width: int


@dataclass(frozen=True)
class Caller:
    """Best source and its worst-build baseline on the parent snapshot."""

    function: str
    source: bytes
    jobs: tuple[CompileJob, ...]
    ratio: float
    matched: bool = False
    # Host-verified references (type, byte offset, field type, byte width).
    references: tuple[tuple[str, int, str, int], ...] = ()


@dataclass(frozen=True)
class PromotionProof:
    """The host supplies a target decoder and all affected callers, including matched ones.

    The decoder reads by build and VA only. It must return None for ambiguous or
    unreadable accesses. No worker-provided assembly is passed to it.
    """

    instruction: Callable[[str, int], Access | None]
    callers: tuple[Caller, ...] = ()
    compiler: Compiler = run_compiler

    def evidence(self, request: HeaderChangeRequest, edit: Edit,
                 values: Mapping[str, Mapping[str, int]]) -> tuple[str, int, str, int]:
        if not request.evidence or len(edit.fields) != 1 or request.byte_offset is None:
            raise ChangeRefused("need instruction evidence for one field")
        field, = edit.fields
        offset = int(request.byte_offset, 16)
        place, size = field_expressions(edit.target, field)
        widths = set()
        for entry in request.evidence:
            try:
                facts = values[entry.build_id]
                actual = self.instruction(entry.build_id, int(entry.va, 16))
            except (LookupError, OSError, ValueError) as error:
                raise ChangeRefused(f"unreadable evidence at {entry.va}") from error
            if (not entry.insn or not entry.insn.strip() or actual is None
                    or entry.insn.split() != actual.insn.split()
                    or actual.displacement != offset or facts.get(place) != offset
                    or actual.width <= 0 or facts.get(size) != actual.width):
                raise ChangeRefused(f"unverified field access at {entry.build_id}:{entry.va}")
            widths.add(actual.width)
        if len(widths) != 1:
            raise ChangeRefused("inconsistent operand widths")
        prefix, _, suffix = declaration_text(request.proposed_c_decl).rpartition(field)
        return request.target_type, offset, (prefix + suffix).strip(), widths.pop()

    def corroborate(self, trial: Path, wanted: list[tuple[str, tuple[str, int, str, int]]],
                    deadline: float) -> None:
        verified, improved = set(), set()
        for caller in self.callers:
            if not caller.matched and not any(
                caller.function == name or ref in caller.references for name, ref in wanted
            ):
                continue
            left = deadline - time.perf_counter()
            if not caller.function or not all(j.target.symbol_id == caller.function for j in caller.jobs):
                raise ChangeRefused("caller does not own the supplied targets")
            if left <= 0 or not caller.jobs or not caller.source or not 0 <= caller.ratio <= 1:
                raise ChangeRefused("caller proof incomplete")
            jobs = [replace(j, timeout_s=min(left, j.timeout_s)) for j in caller.jobs]
            result = compile_against_snapshot(trial, caller.source, jobs, compiler=self.compiler)
            if result.invalidated or (caller.matched and not result.verified):
                raise ChangeRefused(f"matched caller regressed: {caller.function}")
            if result.verified:
                verified.add(caller.function)
            scores = [o.report.match_ratio if o.report else 0 for o in result.outcomes.values()]
            if scores and min(scores) > caller.ratio:
                improved.update((caller.function, ref) for ref in caller.references)
        for function, ref in wanted:
            if function not in verified and sum(r == ref for _, r in improved) < 2:
                raise ChangeRefused(f"caller proof missing for {function}")
        if time.perf_counter() >= deadline:
            raise ChangeRefused("caller proof timed out")
