"""The MC68000 judge: does a C routine do all that a routine of a Mega Drive cartridge does?

The original's code runs in the interpreter of `m68k_cpu`, and the candidate as compiled C in the
harness. Mode C compares them for every entry of the routine: the registers in full, the condition
codes, the bytes of RAM, each transfer with a device, what observers and callees find and when, how
it returns, and how long it takes.
"""
from __future__ import annotations

import itertools
import os
import time
from dataclasses import dataclass, field, replace
from typing import Hashable, Iterable, Mapping, Sequence

from arch.m68k_flow import M68kFlow, discover, reader
from core.short_root import DEFAULT_SHORT_ROOT
from core.stamp import short_temp_dir
from formats.base import FormatError
from formats.md_rom import parse_md_rom
from matching.cxx_source import SourceError
from matching.m68k_bus import MMIO_READ, MMIO_WRITE
from matching.m68k_harness import Harness
from matching.m68k_msvc import Toolset, installed_toolset
from matching.m68k_object import CHARGE, DEVICE, OBSERVER, Promise
from matching.m68k_reach import Probe, probes, routine_mutants, unreached
from matching.m68k_runner import MOST_WORDS
from matching.m68k_spec import M68kRoutineSpec
from matching.m68k_trace import Original, Reader, Reading, explained
from matching.m68k_vectors import start_of, synthesize_m68k_vectors
from matching.m68k_vint import VINT
from modes.mode_c_mutants import EquivalentTag, Mutant, draw
from modes.mode_c_oracle import MAX_MUTANTS, CandidateError, Failure, Fill, OracleError, OracleReport, judge_mode_c
from modes.mode_c_vectors import Trace, Vector
from projects.m68k_lint import lint_m68k_source

FILLS: tuple[Fill, ...] = ("zero", "junk")
_JUDGE = "m68k_verify"
_counter = itertools.count()


class M68kOriginal:
    """All runs of the original for one entry, and how to read them."""

    def __init__(self, rom: bytes, spec: M68kRoutineSpec, entry: int) -> None:
        self.spec, self.entry = spec, entry
        self.flow = discover(reader(rom), [entry], spec.spans)
        self.vectors = synthesize_m68k_vectors(spec, entry)
        self.starts = {fill: [start_of(spec, vector, fill) for vector in self.vectors] for fill in FILLS}
        original = Original(rom, spec, entry, self.flow)
        began = time.perf_counter()
        self.runs = {fill: [original.run(start) for start in self.starts[fill]] for fill in FILLS}
        self.reader = Reader(spec)
        self.readings: list[Reading] = []
        self.traces: dict[Fill, list[Trace]] = {fill: [] for fill in FILLS}
        for number in range(len(self.vectors)):
            starts = [self.starts[fill][number] for fill in FILLS]
            runs = [self.runs[fill][number] for fill in FILLS]
            reading = original.reading(starts, runs)
            self.readings.append(reading)
            for fill, start, run in zip(FILLS, starts, runs):
                self.traces[fill].append(self.reader.trace(run, start, reading, self.flow.blocks))
        self.milliseconds = 1000 * (time.perf_counter() - began)

    def refuse(self) -> None:
        """Raise OracleError where the spec does not describe the original."""
        low, high = self.spec.clocks
        for vector, *pair in zip(self.vectors, *(self.traces[fill] for fill in FILLS)):
            where = f"{vector.group} vector {vector.index} of entry {self.entry:#x}"
            if fault := pair[0].fault or pair[1].fault:
                raise OracleError(f"the original did not end on {where}: {fault}")
            if text := explained(*pair):
                raise OracleError(f"the original reads what the spec does not declare: on {where}, {text}")
        for run in self.runs["zero"]:
            total = run.clocks + run.callee_clocks
            if not low <= total <= high:
                raise OracleError(f"the original takes {total} cycles, and the spec says {low}..{high}")

    @property
    def most_events(self) -> int:
        return max(len(run.moments) for runs in self.runs.values() for run in runs)


@dataclass
class M68kOracleBackend:
    """One entry of a routine for `judge_mode_c`. `first` is where its runs start in the harness's,
    which holds all entries, so that each candidate is compiled and run once."""

    original: M68kOriginal
    harness: Harness
    first: int
    seed: int = 1
    max_mutants: int = MAX_MUTANTS
    fills: tuple[Fill, ...] = FILLS
    _places: dict[Vector, int] = field(init=False, repr=False)
    _ahead: list[str] = field(default_factory=list, repr=False)
    _judged: str = field(default="", repr=False)

    def __post_init__(self) -> None:
        self._places = {vector: number for number, vector in enumerate(self.original.vectors)}

    def vectors(self) -> Sequence[Vector]:
        return self.original.vectors

    def blocks(self) -> frozenset[int]:
        return frozenset(self.original.flow.blocks.values())

    def reference(self, vectors: Sequence[Vector], fill: Fill) -> list[Trace]:
        self.original.refuse()
        return [self.original.traces[fill][self._places[vector]] for vector in vectors]

    def candidate(self, source: str, vectors: Sequence[Vector], fill: Fill) -> list[Trace]:
        if source in self._ahead:  # a mutant: those that come after it are built with it
            at = self._ahead.index(source) // self.max_mutants * self.max_mutants
            self.harness.load(None, self._ahead[at : at + self.max_mutants])
        elif source not in self.harness:
            self.harness.load(source, self._first_mutants(source))
        results, original = self.harness[source], self.original
        offset = self.first + self.fills.index(fill) * len(self._places)
        found = []
        for vector in vectors:
            number = self._places[vector]
            start, reading = original.starts[fill][number], original.readings[number]
            found.append(original.reader.trace(results[offset + number], start, reading))
        return found

    def _first_mutants(self, source: str) -> list[str]:
        """Those that the judge will try first, to be built with the candidate."""
        try:
            found = draw(routine_mutants(source, self.original.spec.symbol), self.seed)
        except SourceError:  # the compiler will say what is wrong with it
            return []
        return [mutant.source for mutant in found[: self.max_mutants]]

    def mutants(self, source: str) -> Sequence[Mutant]:
        try:
            found = routine_mutants(source, self.original.spec.symbol)
        except SourceError as error:
            raise OracleError(f"no wrong versions can be made of the source: {error}") from error
        self._ahead = [mutant.source for mutant in draw(found, self.seed)]
        return found

    def identity(self, source: str) -> Hashable | None:
        return self.harness.identity(source)

    def explain(self, failure: Failure) -> Failure:
        """The same failure, saying only what differs."""
        at = next(place for vector, place in self._places.items()
                  if (vector.group, vector.index) == (failure.group, failure.index))  # fmt: skip
        return replace(failure, text=self.explained_at(at) or failure.text)

    def explained_at(self, number: int) -> str | None:
        vector = self.original.vectors[number]
        source = self._judged
        texts = (explained(self.original.traces[fill][number], self.candidate(source, [vector], fill)[0])
                 for fill in self.fills)  # fmt: skip
        return next(filter(None, texts), None)

    def judge(self, source: str, equivalents: Sequence[EquivalentTag]) -> OracleReport:
        report = judge_mode_c(
            self, source, equivalents=equivalents, seed=self.seed, max_mutants=self.max_mutants
        )
        self._judged = source
        return replace(report, failures=tuple(map(self.explain, report.failures)))


@dataclass(frozen=True)
class EntryReport:
    entry: int
    report: OracleReport


@dataclass(frozen=True)
class M68kVerifyReport:
    """`findings` are what is wrong for all entries: with the text and the spec, or with what no vector
    came to. `timings` are milliseconds."""

    symbol: str
    findings: tuple[str, ...]
    entries: tuple[EntryReport, ...] = ()
    timings: Mapping[str, float] = field(default_factory=dict)
    compiler: str = ""

    @property
    def accepted(self) -> bool:
        return not self.findings and bool(self.entries) and all(one.report.accepted for one in self.entries)

    @property
    def texts(self) -> list[str]:
        """Everything that speaks against the candidate, with hidden vectors: not for a worker."""
        found = list(self.findings)
        for one in self.entries:
            texts = [*one.report.reasons, *(f"{each.group}: {each.text}" for each in one.report.failures)]
            found += [f"entry {one.entry:#x}: {text}" for text in texts]
        return found

    def as_json(self) -> dict:
        """What a worker may see: of the vectors that differ, the dev ones alone."""
        return {
            "symbol": self.symbol, "accepted": self.accepted, "findings": list(self.findings),
            "entries": [
                {"entry": f"{one.entry:#08x}", "reasons": list(one.report.reasons),
                 "mutants": dict(one.report.mutants), **one.report.agent_view()}
                for one in self.entries
            ],
            "timings_ms": {name: round(value, 1) for name, value in self.timings.items()},
            "compiler": self.compiler,
        }  # fmt: skip


def spec_problems(rom: bytes, spec: M68kRoutineSpec, flow: M68kFlow | None = None) -> list[str]:
    """Where the spec does not fit the code of the cartridge. Nothing is run for it."""
    if any(end > len(rom) for _, end in spec.spans):
        return ["the routine runs past the end of the cartridge"]
    flow = flow or discover(reader(rom), spec.entries, spec.spans)
    stubs = {stub.target for stub in spec.callee_stubs}
    found = [f"the jump at {at:#x} goes through a table that cannot be read" for at in flow.unresolved]
    found += [f"it calls {at:#x}, which no callee stub describes" for at in flow.callees if at not in stubs]
    found += [f"it leaves to {at:#x}, which is no declared exit" for at in flow.exits if at not in spec.exit_pcs]
    found += [f"nothing leads to the observer at {at:#x}" for at in spec.observer_pcs if at not in flow.insns]
    waits = spec.vint.waits if spec.vint else ()
    found += [f"nothing leads to the wait for a V-Int at {at:#x}" for at in waits if at not in flow.insns]
    found += [f"the entry {at:#x} is no instruction" for at in spec.entries if at not in flow.insns]
    return found


def peer_problems(spec: M68kRoutineSpec, peers: Iterable[tuple[str, int, int]]) -> list[str]:
    """`peers` are the other routines of a manifest: name, first address and end."""
    first, end = spec.spans[0]
    return [f"{spec.symbol} {first:#x}..{end:#x} overlaps {name} {low:#x}..{high:#x}"
            for name, low, high in peers if low < end and first < high]  # fmt: skip


def _foreign_kills(reports: Sequence[EntryReport]) -> dict[int, list[EquivalentTag]]:
    """A mutant of code that only one entry reaches does nothing wrong at the others. For each entry,
    those that survived there and were caught at another one."""
    killed = {name: one.entry for one in reports for name, how in one.report.mutants if how == "killed"}
    return {
        one.entry: [
            EquivalentTag(name, f"caught at entry {killed[name]:#x}", _JUDGE)
            for name, how in one.report.mutants if how == "survived" and name in killed
        ]
        for one in reports
    }  # fmt: skip


def _judge_all(
    backends: Sequence[M68kOracleBackend], source: str, equivalents: Sequence[EquivalentTag]
) -> tuple[EntryReport, ...]:
    reports = [EntryReport(one.original.entry, one.judge(source, equivalents)) for one in backends]
    foreign = _foreign_kills(reports)
    return tuple(
        EntryReport(done.entry, one.judge(source, [*equivalents, *foreign[done.entry]]))
        if foreign[done.entry] else done
        for one, done in zip(backends, reports)
    )  # fmt: skip


def _unused_promises(spec: M68kRoutineSpec, originals: Sequence[M68kOriginal]) -> list[str]:
    """A device that is only declared would have the kit call the routine at the wrong time, and with a V-Int
    that never comes no wait would be compared."""
    kinds = {moment.kind for one in originals for runs in one.runs.values() for run in runs for moment in run.moments}
    found = []
    if spec.device and not kinds & {MMIO_READ, MMIO_WRITE}:
        found.append(f"{spec.symbol}_DEVICE is declared, but no vector brings the original to a device")
    if spec.vint and VINT not in kinds:
        found.append("a V-Int is declared, but no vector has the original wait for one")
    return found


def _branch_problems(
    source: str, built: Sequence[Probe], harness: Harness, originals: Sequence[M68kOriginal]
) -> list[str]:
    """The branches of a candidate that is right otherwise, and that no run came to. As many are let go
    as there are blocks of the original without a run."""
    found = []
    for probe in built:
        try:
            found += unreached(source, probe, [harness[probe.source].reached()])
        except CandidateError as error:
            return [f"its branches cannot be told apart: {error}"]
    blocks = {block for one in originals for block in one.flow.blocks.values()}
    hit = {block for one in originals for trace in one.traces[FILLS[0]] for block in trace.blocks}
    return found if len(found) > len(blocks - hit) else []


def _probes_of(source: str, symbol: str) -> tuple[list[Probe], list[str]]:
    """The probes of a candidate, and why there are none."""
    try:
        return probes(source, symbol), []
    except (SourceError, IndexError, KeyError, ValueError) as error:
        return [], [f"its branches cannot be read: {error}"]


def promises_of(spec: M68kRoutineSpec) -> list[Promise]:
    """What the manifest says of the routine, for the kit's functions that its object reaches."""
    return [
        (DEVICE, spec.device, f"{spec.symbol}_DEVICE is"),
        (CHARGE, spec.cycles_fixed is None, "ranged cycles are"),
        (OBSERVER, bool(spec.observer_pcs), "observers are"),
    ]


def verify_m68k_routine(
    rom_image: bytes, spec: M68kRoutineSpec, source: str, *,
    manifest_peers: Iterable[tuple[str, int, int]] = (), equivalents: Sequence[EquivalentTag] = (),
    seed: int = 1, max_mutants: int = MAX_MUTANTS, tools: Toolset | None = None,
    root: str | os.PathLike[str] = DEFAULT_SHORT_ROOT, trace_words: int = MOST_WORDS,
) -> M68kVerifyReport:  # fmt: skip
    """The whole judgement of one candidate. Raises CompilerUnavailable where there is none. `trace_words` is the
    room for one answer of the harness, which takes as many programs as it needs: no verdict hangs on it, but
    for a candidate whose trace of one vector has no room."""
    began = time.perf_counter()
    try:
        parse_md_rom(rom_image)
    except FormatError as error:
        return M68kVerifyReport(spec.symbol, (str(error),))
    findings = [str(found) for found in lint_m68k_source(source, spec).bans]
    findings += peer_problems(spec, manifest_peers) + spec_problems(rom_image, spec)
    if findings:
        return M68kVerifyReport(spec.symbol, tuple(findings))
    return judge_compiled(
        rom_image, spec, source, equivalents=equivalents, seed=seed, max_mutants=max_mutants, tools=tools,
        root=root, began=began, trace_words=trace_words,
    )  # fmt: skip


def judge_compiled(
    rom_image: bytes, spec: M68kRoutineSpec, source: str, *, equivalents: Sequence[EquivalentTag] = (),
    seed: int = 1, max_mutants: int = MAX_MUTANTS, tools: Toolset | None = None,
    root: str | os.PathLike[str] = DEFAULT_SHORT_ROOT, began: float | None = None,
    trace_words: int = MOST_WORDS,
) -> M68kVerifyReport:  # fmt: skip
    """The judgement without the lint. It is no verdict on a source: the self-test comes here, to see
    that what a lint might miss is refused by its object, before it runs."""
    began = time.perf_counter() if began is None else began
    tools = tools or installed_toolset()
    originals = [M68kOriginal(rom_image, spec, entry) for entry in spec.entries]
    starts = [(one.entry, start) for one in originals for fill in FILLS for start in one.starts[fill]]
    built, findings = _probes_of(source, spec.symbol)
    visible = [(one.addr & 0xFFFF, one.size) for one in spec.ram_visible] or [(0, 0x10000)]
    with short_temp_dir(f"m68k-c|{os.getpid()}|{next(_counter)}", root) as folder:
        harness = Harness(
            folder, tools, rom_image, starts, spec.symbol, spec.defines, visible,
            max_events=2 * max(one.most_events for one in originals) + 64, promises=promises_of(spec),
            probes=[one.source for one in built], vint=spec.vint, trace_words=trace_words,
        )  # fmt: skip
        each = len(FILLS) * len(originals[0].vectors)
        backends = [
            M68kOracleBackend(one, harness, number * each, seed, max_mutants)
            for number, one in enumerate(originals)
        ]
        reports = _judge_all(backends, source, equivalents)
        if all(one.report.mutants for one in reports):  # else it is wrong already
            findings += _branch_problems(source, built, harness, originals)
    findings += _unused_promises(spec, originals)
    timings = {
        "reference": sum(one.milliseconds for one in originals),
        "total": 1000 * (time.perf_counter() - began),
    }
    return M68kVerifyReport(spec.symbol, tuple(findings), reports, timings, tools.stamp)
