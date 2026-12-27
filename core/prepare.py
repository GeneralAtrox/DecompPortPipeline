"""`dp.py prepare`, stage 4: group each function's copies across the target builds, then write a
starter and a dossier for it.

Everything goes to `<workspace>/.work/prepare/`: `clusters.json`, `index.json`, which lists what the
last run wrote, and `units/<unit>/<function>/{dossier.md, starter.cpp}`. Programs are only read.
"""
from __future__ import annotations

import json
import sys
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any, Callable, Iterable, Iterator, Sequence

from arch import ArchError
from core.broker import AnalysisBroker, BrokerAnalysis
from core.broker_ghidra import GHIDRA_DEFAULT, GhidraError, SlotTimeoutError
from core.broker_zword import ZWORD_DEFAULT, ZwordError, vet_binary
from core.cleanroom import assert_clean_room_path
from core.codec import require
from core.config import load_config
from core.filelock import FileLock, atomic_write_bytes, lock_path_for, write_json
from core.header_compile import flag_defines
from core.idiom_index import IdiomIndex
from core.onboard import Workspace, ingest, open_workspace
from core.prepare_inputs import Function, Program, current_symbols, load_programs, scope_of
from core.prepare_neighbors import Neighbors, evidence, open_index
from core.prepare_types import Types, frozen_wave, type_roots
from core.project_files import require_files
from core.ram_brake import RamBrakeTimeoutError
from core.schema import load_project
from core.stamp import slug
from formats.base import FormatError
from matching.dossier import prepare_function
from matching.starter import pretty_name
from matching.twin_cluster import TwinCluster, cluster_twins, write_clusters
from symbols.neutral_names import neutral_name

REPO = Path(__file__).resolve().parents[1]
INDEX_SCHEMA = "prepare-index/1"
OUTPUT = Path(".work", "prepare")
JOBS_AHEAD = 4  # for each worker
_EXIT_BAD_INPUT, _EXIT_NO_VERDICT = 2, 4

BrokerFactory = Callable[[Path, bool], "AnalysisBroker | None"]


def open_broker(store: Path, ghidra: bool) -> AnalysisBroker | None:
    """None where Zword is not installed: the drafts then come from the disassembly."""
    if not ZWORD_DEFAULT.is_file():
        return None
    return AnalysisBroker(store, ghidra_path=GHIDRA_DEFAULT if ghidra else None)


# --- which functions --------------------------------------------------------------------------


def _matches_unit(function: Function, wanted: str) -> bool:
    scope = scope_of(function.name)
    names = (function.unit, PureWindowsPath(function.unit).stem, scope, scope.rpartition("::")[2])
    return wanted.casefold() in (name.casefold() for name in names if name)


def homes(programs: Sequence[Program], primary: str) -> dict[str, tuple[Program, Function]]:
    """Each target function once, in the primary build if it is there."""
    targets = [p for p in programs if p.binary.build.role == "target"]
    targets.sort(key=lambda p: p.binary.build.id != primary)
    found: dict[str, tuple[Program, Function]] = {}
    for program in targets:
        for name, function in program.functions.items():
            found.setdefault(name, (program, function))
    return found


def _refusal(unit: str | None, prefix: str | None) -> str:
    return f"unit {unit!r} is third-party: ignored_unit_prefixes has {prefix!r}"


def _verdict(ingested: dict[str, Any], function: Function) -> tuple[str, str | None]:
    """The compiler of a function's unit and the mode that it caps the unit at. The project's word
    on the compiler counts; a gap found either way caps."""
    binary = next(b for b in ingested["binaries"] if b["key"] == function.binary.key)
    found = binary["units"].get(function.unit) or binary["fingerprint"]
    declared = binary["declared"].get(function.unit) or binary["declared"].get("*") or {}
    compiler = declared.get("compiler_id") or found["compiler_id"]
    return compiler, declared.get("mode_cap") or found.get("mode_cap")


def cluster(programs: Sequence[Program], ingested: dict[str, Any]) -> list[TwinCluster]:
    targets = [p for p in programs if p.binary.build.role == "target"]
    records = {}
    for program in targets:
        for name, function in program.functions.items():
            records.setdefault((name, program.binary.build.id), function.record)
    compilers, names = {}, {}
    for program in targets:
        build = program.binary.build
        binary = next(b for b in ingested["binaries"] if b["key"] == program.binary.key)
        compilers.setdefault(
            build.id, build.default_compiler or binary["fingerprint"]["compiler_id"]
        )
        # Several programs of a build can use one address for different things.
        known = names.setdefault(build.id, {})
        for va, name in program.names.items():
            known[va] = name if known.get(va, name) == name else ""
    return cluster_twins(records.values(), compilers=compilers, names=names)


# --- the reference build ------------------------------------------------------------------------


@dataclass
class Reference:
    """The first reference build whose functions have names."""

    program: Program
    by_name: dict[str, Function]  # by the name that is the same on every system
    usable: bool  # whether the analysis tools can read its file

    @classmethod
    def of(cls, programs: Sequence[Program]) -> Reference | None:
        for program in programs:
            if program.binary.build.role != "reference" or not program.functions:
                continue
            seen: dict[str, list[Function]] = {}
            for name, function in program.functions.items():
                seen.setdefault(neutral_name(name) or name, []).append(function)
            by_name = {key: found[0] for key, found in seen.items() if len(found) == 1}
            try:
                vet_binary(program.binary.path)
            except FormatError:
                return cls(program, by_name, False)
            return cls(program, by_name, True)
        return None

    def find(self, name: str) -> Function | None:
        return self.program.functions.get(name) or self.by_name.get(neutral_name(name) or name)


# --- packets -----------------------------------------------------------------------------------


def _analyse(broker: AnalysisBroker | None, function: Function, reference: Reference | None) -> BrokerAnalysis:
    ref = reference.find(function.name) if reference and reference.usable else None
    if broker is not None:
        try:
            return broker.analyze_function(
                function.binary.path, function.va, symbol_name=function.name,
                ref_binary=ref.binary.path if ref else None, ref_va=ref.va if ref else None,
                ghidra_wait_s=60.0,
            )  # fmt: skip
        except RamBrakeTimeoutError:
            raise
        except (FormatError, ZwordError, GhidraError, SlotTimeoutError) as error:
            note = f"analysis: {error}"
    else:
        note = "zword: not installed"
    return BrokerAnalysis(function.va, function.name, None, None, None, 0.0, notes=(note,))


def _packet(
    broker: AnalysisBroker | None, program: Program, function: Function, reference: Reference | None,
    facts: dict[str, object], vas: dict[str, int], header: tuple[str, ...],
) -> tuple[str, str, tuple[str, ...]]:  # fmt: skip
    """The dossier, the starter and what the analysis could not do."""
    analysis = _analyse(broker, function, reference)
    ref = reference.find(function.name) if reference else None
    starter, dossier = prepare_function(
        analysis, function.name, build_id=program.binary.build.id, arch=function.record.arch,
        code=function.record.raw_bytes, symbols=program.names,
        ref_build_id=ref.binary.build.id if ref else "", ref_name=ref.name if ref else None,
        reference_symbols=reference.program.names if reference else None,
        vas=vas, facts=facts, header=header,
    )  # fmt: skip
    return dossier.markdown, starter.source_code, analysis.notes


def _rewrites(index: IdiomIndex | None, compiler: str, tags: tuple[str, ...]) -> list[str]:
    """A rewrite that closed a function with such code, for whoever has a near miss."""
    found = next(index.recipes(compiler, tags), None) if index else None
    return [f"// {found.diff_shape}: `{found.before}` matched as `{found.after}`"] if found else []


def _prewarm(broker: AnalysisBroker, work: list, warnings: list[str]) -> None:
    """Start Ghidra for the programs with the most functions, one for each slot."""
    counts: dict[Path, int] = {}
    for _, function in work:
        counts[function.binary.path] = counts.get(function.binary.path, 0) + 1
    slots = load_config(REPO / "config.json").worker_limits.get("ghidra", 2)
    for path in sorted(counts, key=lambda p: -counts[p])[:slots]:
        try:
            broker.prewarm(path)
        except (FormatError, ZwordError, GhidraError, SlotTimeoutError) as error:
            warnings.append(f"{path.name}: not warmed: {error}")


def prepare(
    project_json: str | Path,
    unit: str | None = None,
    wave_id: str | None = None,
    *,
    ghidra: bool = True,
    broker_factory: BrokerFactory = open_broker,
) -> dict[str, Any]:
    """Write the clusters and the packets; returns a summary of the run. To read the programs takes
    minutes, so a host without the memory to analyse them is refused first. What can be told without
    reading them comes before that: a wrong name is wrong on any host."""
    project, root = load_project(project_json), Path(project_json).parent
    prefix = project.ignored_prefix(unit) if unit else None
    require(prefix is None, _refusal(unit, prefix))
    if wave_id is not None:
        frozen_wave(root, wave_id)
    require_files(root, project)
    broker = broker_factory(assert_clean_room_path(root / ".work" / "broker"), ghidra)
    try:
        if broker is not None:
            broker.ram_brake.admit()
        return _prepare(open_workspace(project_json), unit, wave_id, broker, ghidra)
    finally:
        if broker is not None:
            broker.close()


def _prepare(
    workspace: Workspace, unit: str | None, wave_id: str | None, broker: AnalysisBroker | None,
    ghidra: bool,
) -> dict[str, Any]:  # fmt: skip
    project = workspace.project
    folder = assert_clean_room_path(workspace.root / OUTPUT)
    warnings: list[str] = []
    roots, used_wave = type_roots(workspace, wave_id, warnings)
    ingested, _ = ingest(workspace)
    symbols = current_symbols(workspace, ingested["key"])
    programs = load_programs(workspace, symbols, warnings)
    clusters = cluster(programs, ingested)
    write_clusters(folder / "clusters.json", clusters)
    by_name = {c.symbol_id: c for c in clusters}
    primary = project.primary_build
    every = homes(programs, primary)
    ignored = {n: found for n, pair in every.items() if (found := project.ignored_prefix(pair[1].unit))}
    placed = {name: pair for name, pair in every.items() if name not in ignored}
    work = [
        pair
        for name, pair in sorted(placed.items())
        if unit is None or _matches_unit(pair[1], unit)
    ]
    if unit is not None and not work:
        for name, prefix in ignored.items():
            require(not _matches_unit(every[name][1], unit), _refusal(every[name][1].unit, prefix))
    require(unit is None or bool(work), f"no named function belongs to unit {unit!r}")
    require(bool(every), "no build has a named function: onboard found no symbols")
    require(bool(work), "every named function belongs to a unit of ignored_unit_prefixes")
    primary_build = next(b for b in project.builds if b.id == primary)
    types = Types(roots, flag_defines(primary_build.base_cflags))
    reference = Reference.of(programs)
    index = open_index(
        workspace, types.header_id, used_wave, placed, programs,
        lambda function: _verdict(ingested, function), folder,
    )  # fmt: skip
    units = {name: pair[1].unit for name, pair in placed.items()}
    neighbors = Neighbors(workspace.root, units, index)

    def job_of(program: Program, function: Function) -> tuple:
        compiler, mode_cap = _verdict(ingested, function)
        vas = {
            p.binary.build.id: p.functions[function.name].va
            for p in programs
            if p.binary.build.role == "target" and function.name in p.functions
        }
        found, seen = by_name.get(function.name), evidence(program, function)
        facts = {
            "twin_class": found.klass if found else "unclustered",
            "compiler": compiler,
            "mode_cap": mode_cap,
            "source_file": function.source_file,
            "callers": [pretty_name(n) for n in program.callers.get(function.va, ())],
            "neighbors": neighbors.of(function.name, seen.features),
            "types": types.of(function.name),  # read here: the tree is not for several threads
            "hints": (*types.hints(seen), *_rewrites(index, compiler, seen.features.tags)),
        }
        return program, function, facts, vas, types.header_of(function.name)

    if broker is None:
        warnings.append("Zword is not installed: drafts come from the disassembly")
    elif ghidra:
        _prewarm(broker, work, warnings)
    workers = load_config(REPO / "config.json").worker_limits.get("compile", 4)
    with ThreadPoolExecutor(workers) as pool:
        packets = _in_order(
            pool, lambda job: _packet(broker, job[0], job[1], reference, *job[2:]),
            (job_of(*pair) for pair in work), JOBS_AHEAD * workers,
        )  # fmt: skip
        rows, notes = _write_packets(folder, packets)

    written = {
        "schema": INDEX_SCHEMA,
        "project": project.name,
        "ingest_key": ingested["key"],
        "wave_id": used_wave,
        "unit": unit,
        "functions": rows,
    }
    with FileLock(lock_path_for(folder / "prepare")):
        write_json(folder / "index.json", written)
    return {
        "output": str(folder),
        "wave_id": used_wave,
        "functions": len(rows),
        "units": len({row["unit"] for row in rows}),
        "ignored_third_party": len(ignored),
        "clusters": {
            klass: sum(c.klass == klass for c in clusters)
            for klass in ("identical_twin", "compiler_variant_twin", "patch_delta")
        },
        "largest_dossier_bytes": max(row["dossier_bytes"] for row in rows),
        "notes": notes,
        "warnings": warnings,
    }


def _in_order(
    pool: ThreadPoolExecutor, work: Callable[[tuple], tuple], jobs: Iterable[tuple], ahead: int
) -> Iterator[tuple[tuple, tuple]]:
    """Each job with what `work` makes of it. A job has the text of whole headers, so no more than `ahead`
    of them are there at once, and each is made in this thread: the headers' tree is not for several."""
    waiting: deque[tuple[tuple, Future]] = deque()
    for job in jobs:
        waiting.append((job, pool.submit(work, job)))
        if len(waiting) >= ahead:
            first, future = waiting.popleft()
            yield first, future.result()
    while waiting:
        first, future = waiting.popleft()
        yield first, future.result()


def _write_packets(folder: Path, packets: Iterable[tuple]) -> tuple[list[dict], dict[str, int]]:
    """Each packet as it comes, and how often each source was missing."""
    rows, notes = [], {}
    for (program, function, facts, *_), (markdown, starter, missing) in packets:
        home = Path("units", slug(function.unit), slug(function.name))
        data = markdown.encode("utf-8")
        atomic_write_bytes(folder / home / "dossier.md", data)
        atomic_write_bytes(folder / home / "starter.cpp", starter.encode("utf-8"))
        rows.append({
            "name": function.name,
            "unit": function.unit,
            "build": program.binary.build.id,
            "va": f"0x{function.va:08X}",
            "twin_class": facts["twin_class"],
            "dossier": (home / "dossier.md").as_posix(),
            "starter": (home / "starter.cpp").as_posix(),
            "dossier_bytes": len(data),
        })
        for note in missing:
            source = note.partition(":")[0]
            notes[source] = notes.get(source, 0) + 1
    return rows, notes


def run_prepare(
    project: str, unit: str | None, wave_id: str | None, as_json: bool, *, ghidra: bool = True,
    broker_factory: BrokerFactory = open_broker,
) -> int:  # fmt: skip
    """0 when the packets are written, 2 when the project cannot be used, 4 when the host stays
    above the RAM brake."""
    try:
        summary = prepare(project, unit, wave_id, ghidra=ghidra, broker_factory=broker_factory)
    except RamBrakeTimeoutError as error:
        print(f"prepare: {error}", file=sys.stderr)
        return _EXIT_NO_VERDICT
    except (OSError, ValueError, ArchError) as error:
        print(f"prepare: {error}", file=sys.stderr)
        return _EXIT_BAD_INPUT
    if as_json:
        print(json.dumps(summary, indent=2))
        return 0
    counts = ", ".join(f"{name} {n}" for name, n in summary["clusters"].items())
    print(
        f"{summary['functions']} packets in {summary['units']} units under {summary['output']}; "
        f"largest dossier {summary['largest_dossier_bytes']} bytes\n"
        f"clusters: {counts}; types from {summary['wave_id'] or 'the live headers'}\n"
        f"ignored_third_party: {summary['ignored_third_party']} functions of ignored_unit_prefixes"
    )
    for source, count in summary["notes"].items():
        print(f"  {count} functions without {source}")
    for warning in summary["warnings"]:
        print(f"  warning: {warning}")
    return 0
