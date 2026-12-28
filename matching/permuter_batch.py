"""Many variants of one function in one compiler run.

`BatchCompiler` writes one translation unit in which every variant is a function of its own,
`_dp_v000`, `_dp_v001` and so on, compiles it once and compares each of them with the target.

Three things keep a batch honest:
- Copies of the unchanged function stand before and after the variants. If either compiles to
  anything else than the function does alone, the unit is not a faithful stand-in, and variants are
  compiled as files of their own instead, still in one compiler run.
- A variant that matches is compiled again, alone and under its real name. Only that verdict counts.
- A variant that differs in no more than MSVC's order of symbols could match alone though it does
  not in a batch: `is_soft` says so, and `recheck` compiles those as files of their own.

There is never more than one compiler at work: the backend sees to that. While it compiles one
batch, though, the batch before it is read and compared and the one after it is parsed, so that
neither side waits for the other.
"""
from __future__ import annotations

import re
import time
from collections import Counter
from collections.abc import Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field

from arch import ArchError
from core.ram_brake import RamBrake
from formats import FormatError, ObjectUnit
from matching.cxx_source import SourceError
from matching.cxx_types import TypedFunction
from matching.doctor_evidence import Evidence
from matching.fast_verify import verify_slice
from matching.multi_ver import CompileError
from matching.symbol_names import find_function
from matching.variant_compile import Backend, MatchGoal, VariantResult, judge_alone, nameless

MIN_BATCH, DEFAULT_BATCH, MAX_BATCH = 4, 8, 16
_ERROR_LINE = re.compile(r"\((\d+)\) : (?:fatal )?error")
_HOST = "_dp_host"
_UNCLONABLE = frozenset("static inline __inline __forceinline template operator".split())


class NotBatchable(ValueError):
    """The function cannot stand beside copies of itself."""


@dataclass(frozen=True)
class CombinedUnit:
    text: str
    names: tuple[str, ...]
    lines: tuple[tuple[int, int], ...]  # first and last line of each copy


def _renamed(fn: TypedFunction, new: str, host: str | None) -> str:
    """The definition under another name. Calls of the function to itself follow."""
    kind = fn.own_members.get(fn.name)
    edits = [fn.edit(fn.name_at, fn.name_at + 1, new)]
    if host:
        scope = fn.name_at - 2
        edits.append(fn.edit(scope, scope + 1, host))
    for at in range(fn.body_at, fn.end_at):
        if fn.word(at) != fn.name or fn.word(at + 1) != "(" or fn.name in fn.locals:
            continue
        before = fn.word(at - 1)
        if before not in (".", "->", "::") or before == "->" and fn.word(at - 2) == "this" and kind:
            edits.append(fn.edit(at, at + 1, new))
    changed = fn.with_edits(edits)
    if changed is None:
        raise NotBatchable("a preprocessor line is in the way")
    after = len(fn.text) - fn.toks[fn.end_at - 1].end
    return changed[fn.toks[fn.first].start : len(changed) - after]


def _declarations(fn: TypedFunction, names: Sequence[str]) -> tuple[int, str]:
    """Where a class must declare the copies, and how; (-1, "") for a function of no class."""
    place = fn.class_body(fn.scope[-1])
    if place is None:
        return -1, ""
    for lo, hi in fn.member_spans(*place):
        bracket = next((i for i in range(lo, hi) if fn.word(i) == "("), None)
        if bracket is None or fn.word(bracket - 1) != fn.name:
            continue
        start, end = fn.toks[lo].start, fn.toks[hi - 1].end
        name = fn.toks[bracket - 1]
        head = re.sub(r"\bvirtual\b", "", fn.text[start : name.start])
        if "static" in head.split() or fn.word(hi - 1) != ";":
            raise NotBatchable("a static or in-class function")
        tail = re.sub(r"=\s*0\s*;$", ";", fn.text[name.end : end])
        return end, "".join(f" {head}{new}{tail}" for new in names)
    raise NotBatchable(f"{fn.scope[-1]} does not declare {fn.name}")


def combine(
    base: TypedFunction, copies: Sequence[tuple[str, TypedFunction]], msvc: bool = True
) -> CombinedUnit:
    """`copies` are (name, variant). All variants must be the same but for the function itself."""
    words = {base.word(i) for i in range(base.first, base.name_at)}
    if words & _UNCLONABLE or not base.name.isidentifier() or base.name in base.scope:
        raise NotBatchable(f"{base.name} cannot be copied under another name")
    names, host = [name for name, _ in copies], None
    head, tail = base.text[: base.toks[base.first].start], base.text[base.toks[base.end_at - 1].end :]
    if base.scope:
        at, text = _declarations(base, names)
        if at >= 0:
            head = head[:at] + text + head[at:]
        else:  # the class is in a header: a class derived from it has the same `this`
            host = _HOST
            lo, hi = base.first, base.name_at - 2 * len(base.scope)
            kind, rest = base.span(lo, hi), base.span(base.name_at + 1, base.body_at)
            members = " ".join(f"{kind} {name}{rest};" for name in names)
            head += f"struct {host} : public {'::'.join(base.scope)} {{ {members} }};\n"
    if msvc:
        head += "\n#pragma auto_inline(off)\n"
    parts, lines, line = [head], [], head.count("\n") + 1
    for name, variant in copies:
        text = _renamed(variant, name, host) + "\n"
        lines.append((line, line + text.count("\n") - 1))
        parts.append(text)
        line += text.count("\n")
    return CombinedUnit("".join([*parts, tail]), tuple(names), tuple(lines))


def symbol_of(unit: ObjectUnit, name: str) -> str:
    """The function `name` of a unit, as the compiler decorates it."""
    pattern = re.compile(rf"\?{name}@|_{name}(?:@\d+)?$|@{name}@\d+$|{name}(?:__|$)")
    found = {
        symbol.name
        for symbol in unit.symbols
        if symbol.is_function and symbol.section_index is not None and pattern.match(symbol.name)
    }
    if len(found) != 1:
        raise FormatError(f"{len(found)} functions are named {name}, not one")
    return found.pop()


@dataclass
class _Wave:
    """One batch on its way: the variants that can share a unit, and that unit being compiled."""

    sources: Sequence[str]
    placed: dict[int, TypedFunction] = field(default_factory=dict)
    combined: CombinedUnit | None = None
    compiled: Future[ObjectUnit] | None = None


def is_soft(result: VariantResult) -> bool:
    """Whether only the order of symbols may keep a variant of a batch from matching."""
    report = result.report
    if result.how != "combined" or report is None or report.compiled_size != report.target_size:
        return False
    return report.verified or Evidence(report).same_opcodes


@dataclass
class BatchCompiler:
    """Judges variants of `base`, `batch_size` of them in one compiler run."""

    backend: Backend
    goal: MatchGoal
    base: str
    batch_size: int = DEFAULT_BATCH
    is_msvc: bool = True
    function: str | None = None
    # Why variants are compiled as files of their own, if they are.
    isolated_because: str | None = None
    stopped_false_passes: int = 0
    counts: Counter[str] = field(default_factory=Counter)

    _first_only: bool = field(default=False, repr=False)
    _has_match: bool = field(default=False, repr=False)

    def __post_init__(self) -> None:
        if not MIN_BATCH <= self.batch_size <= MAX_BATCH:
            raise ValueError(f"batch_size must be within {MIN_BATCH}..{MAX_BATCH}")
        RamBrake().admit()
        unit = self.backend.compile_one(self.base)
        self.base_result = VariantResult(self.base, "single", self.goal.verify(unit))
        symbol = self.goal.compiled_name(unit)
        self._base_slice = unit.slice_symbol(symbol)
        self._base_key = unit.code_key(symbol)
        try:
            self._fn = find_function(self.base, self.function or self.goal.symbol)
            self.function = "::".join((*self._fn.scope, self._fn.name))
            combine(self._fn, [("_dp_b000", self._fn)], self.is_msvc)
        except (SourceError, NotBatchable) as error:
            self.isolated_because = str(error)

    def judge(self, sources: Sequence[str], stop_at_match: bool = False) -> list[VariantResult]:
        """Results in the order of `sources`; with `stop_at_match` perhaps not of all of them."""
        found: list[VariantResult] = []
        self._first_only, self._has_match = stop_at_match, False
        size = self.batch_size
        batches = [sources[start : start + size] for start in range(0, len(sources), size)]
        with ThreadPoolExecutor(2) as pool:
            following = self._start(pool, batches[0]) if batches else None
            for index in range(len(batches)):
                wave = following
                # Parsed while `wave` is compiled, and compiled while `wave` is compared.
                if index + 1 < len(batches):
                    following = self._start(pool, batches[index + 1])
                found += self._finish(pool, wave)
                if stop_at_match and any(result.verified for result in found):
                    break
        return found

    def recheck(self, results: Sequence[VariantResult], limit: int = 64) -> list[VariantResult]:
        """Compile the soft misses among `results` as files of their own."""
        self._first_only = False
        soft = [result.source for result in results if is_soft(result)][:limit]
        found = []
        for start in range(0, len(soft), MAX_BATCH):
            found += self._isolated(soft[start : start + MAX_BATCH])
        return found

    def _start(self, pool: ThreadPoolExecutor, sources: Sequence[str]) -> _Wave:
        """Parse a batch and have its unit compiled."""
        wave = _Wave(sources)
        if self.isolated_because is None:
            for index, source in enumerate(sources):
                if fn := self._same_surroundings(source):
                    wave.placed[index] = fn
            self._submit(pool, wave)
        return wave

    def _submit(self, pool: ThreadPoolExecutor, wave: _Wave) -> None:
        wave.combined = wave.compiled = None
        if not wave.placed:
            return
        copies = [(f"_dp_v{index:03}", fn) for index, fn in wave.placed.items()]
        copies = [("_dp_b000", self._fn), *copies, ("_dp_b001", self._fn)]
        try:
            wave.combined = combine(self._fn, copies, self.is_msvc)
        except NotBatchable:
            return
        RamBrake().admit()
        wave.compiled = pool.submit(self.backend.compile_one, wave.combined.text)

    def _finish(self, pool: ThreadPoolExecutor, wave: _Wave) -> list[VariantResult]:
        sources, placed = wave.sources, wave.placed
        if self.isolated_because is not None:
            return self._isolated(sources)
        found: dict[int, VariantResult] = {}
        for _ in range(2):  # once more without the variants that do not compile
            if wave.compiled is None:
                break
            try:
                unit = wave.compiled.result()
            except CompileError as error:
                bad = self._broken(wave.combined, error, placed)
                if not bad:
                    break
                found |= {i: VariantResult(sources[i], "combined", error=str(error)) for i in bad}
                for index in bad:
                    del placed[index]
                self._submit(pool, wave)
                continue
            if not all(self._is_faithful(unit, name) for name in ("_dp_b000", "_dp_b001")):
                self.isolated_because = "the function compiles otherwise beside copies of itself"
                return self._isolated(sources)
            for index in placed:
                found[index] = self._from_unit(unit, f"_dp_v{index:03}", sources[index])
            break
        rest = [index for index in range(len(sources)) if index not in found]
        found |= zip(rest, self._isolated([sources[index] for index in rest]))
        return [found[index] for index in range(len(sources))]

    def _same_surroundings(self, source: str) -> TypedFunction | None:
        try:
            fn = TypedFunction(source, self.function)
        except SourceError:
            return None
        ours, theirs = (
            (f.text[: f.toks[f.first].start], f.text[f.toks[f.end_at - 1].end :])
            for f in (self._fn, fn)
        )
        return fn if ours == theirs else None

    @staticmethod
    def _broken(unit: CombinedUnit, error: CompileError, placed: dict[int, TypedFunction]) -> set[int]:
        """The variants in whose lines the compiler reports errors; empty if there are others."""
        bad = set()
        for number in map(int, _ERROR_LINE.findall(error.output)):
            at = next((i for i, (lo, hi) in enumerate(unit.lines) if lo <= number <= hi), 0)
            if not 0 < at < len(unit.lines) - 1:
                return set()
            bad.add(list(placed)[at - 1])
        return bad

    def _is_faithful(self, unit: ObjectUnit, name: str) -> bool:
        try:
            symbol = symbol_of(unit, name)
            if self._base_key is not None and unit.code_key(symbol) == self._base_key:
                return True
            copy = unit.slice_symbol(symbol)
            is_same = nameless(copy) == nameless(self._base_slice)
            return is_same or verify_slice(self._base_slice, copy).verified
        except (FormatError, ArchError):
            return False

    def _from_unit(self, unit: ObjectUnit, name: str, source: str) -> VariantResult:
        self.counts["combined"] += 1
        try:
            result = VariantResult(source, "combined", self.goal.verify(unit, symbol_of(unit, name)))
        except (FormatError, ArchError) as error:
            return VariantResult(source, "combined", error=str(error))
        return self._confirmed(result)

    def _isolated(self, sources: Sequence[str]) -> list[VariantResult]:
        if not sources:
            return []
        found = []
        RamBrake().admit()
        for source, unit in zip(sources, self.backend.compile_each(sources)):
            self.counts["isolated"] += 1
            try:
                if isinstance(unit, CompileError):
                    raise unit
                result = VariantResult(source, "isolated", self.goal.verify(unit))
            except (CompileError, FormatError, ArchError) as error:
                result = VariantResult(source, "isolated", error=str(error))
            found.append(self._confirmed(result))
        return found

    def _confirmed(self, result: VariantResult) -> VariantResult:
        """A match in a batch is only a hint: it is compiled alone, and that verdict is returned."""
        if result.report is None or not result.report.verified:
            return result
        if self._first_only and self._has_match:
            return result  # one is enough; without its confirmation this one is not `verified`
        alone = judge_alone(self.backend, self.goal, result.source)
        self.counts["confirmations"] += 1
        self.stopped_false_passes += not alone.verified
        self._has_match |= alone.verified
        return alone


@dataclass(frozen=True)
class BatchOutcome:
    results: tuple[VariantResult, ...]
    invocations: int
    seconds: float
    stopped_false_passes: int = 0
    isolated_because: str | None = None

    @property
    def winner(self) -> VariantResult | None:
        return next((result for result in self.results if result.verified), None)


def compile_many_batch(
    sources: Sequence[str], goal: MatchGoal, backend: Backend, *, base: str,
    batch_size: int = DEFAULT_BATCH, stop_at_match: bool = False, is_msvc: bool = True,
) -> BatchOutcome:  # fmt: skip
    """Judge `sources`, variants of `base`, with one compiler run for every `batch_size` of them."""
    started, before = time.perf_counter(), backend.invocations
    batch = BatchCompiler(backend, goal, base, batch_size, is_msvc)
    results = tuple(batch.judge(sources, stop_at_match))
    return BatchOutcome(
        results, backend.invocations - before, time.perf_counter() - started,
        batch.stopped_false_passes, batch.isolated_because,
    )  # fmt: skip
