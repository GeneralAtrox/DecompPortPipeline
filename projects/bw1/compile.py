"""Whole units of bw1-decomp, compiled for all five Windows builds against one frozen snapshot.

The headers, their precompiled form and the sources are read once, when the wave begins. The
project may go on changing beside it.
"""
from __future__ import annotations

import hashlib
import ntpath
import threading
import time
from collections.abc import Callable, Collection, Mapping
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TypeVar

from core.header_compile import HeaderCompiler
from core.header_escape import include_folders
from core.header_snapshot import PchSource, create_snapshot, frozen, load_snapshot
from core.short_root import DEFAULT_SHORT_ROOT
from core.stamp import short_temp_dir
from core.unit_lines import aligned
from core.worker_expansion import expansion_refusal
from formats import FormatError, ObjectUnit, load_binary, load_object
from matching.bench_5ver import compile_job
from matching.bench_headers import mapped_job
from matching.linked_target import LinkedTarget
from matching.multi_ver import CompileError, CompileJob, run_compiler
from projects.bw1.coff_data import coff_findings
from projects.bw1.data_lint import header_places
from projects.bw1.mac_source import Source
from projects.bw1.layout import (
    WINDOWS_BUILDS,
    module_lists,
    source_trees,
)
from projects.bw1.ninja import Ninja, Recipe
from projects.dtk_files import Symbol, symbol_vas_of, symbols_of

_WORKERS = 10
_FUNCTION_ALIGN = 16
_NOP = b"\x90"
_Key, _Answer = TypeVar("_Key"), TypeVar("_Answer")


def _profile(recipe: Recipe) -> str:
    key = f"{recipe.compiler}:{recipe.executable}:{recipe.pch_path}:{recipe.pch.header.casefold()}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def freeze_headers(workspace: Path, root: Path, wave_id: str, units: Collection[str] | None = None) -> Path:
    """Freeze headers and producers for this wave's compile edges, across every build."""
    graph = Ninja(root, source_trees(root))
    project = (root / "src", root / "include")
    folders, profiles = set(), {}
    names = units if units is not None else {r.unit for edges in graph.edges.values() for r in edges.values()}
    for build in WINDOWS_BUILDS:
        recipes = [graph.for_unit(build, unit) for unit in sorted(names)] or [graph.for_unit(build)]
        for recipe in recipes:
            folders.update(recipe.real(path) for path in include_folders(recipe.flags))
            if recipe.pch:
                key = build, _profile(recipe)
                if key not in profiles:
                    producer = profiles[key] = graph.pch_builder(build, recipe)
                    folders.update(producer.real(path) for path in include_folders(producer.flags))
    system = sorted(p for p in folders if p.is_dir() and not any(p.is_relative_to(base) for base in project))
    roots = (*project, *system)
    sources = []
    for (build, profile), recipe in profiles.items():
        job = mapped_job(compile_job(build, recipe, prebuilt=False), roots)
        sources.append(PchSource(HeaderCompiler.of(job), profile))
    # The VC7 distribution also contains CLR-only headers with #using directives.
    # A native job must fail if it tries to read one, even through another header.
    clr = root / "build/compilers/MSVC/7.0/include"
    blocked = {clr / name: "#error Managed headers unavailable in a native BW1 wave\n"
               for name in ("gcroot.h", "vcclr.h") if clr in system}
    return create_snapshot(workspace, wave_id, roots, sources, system_roots=system, changed=blocked)


@dataclass(frozen=True)
class CompiledUnit:
    """`unit` is None if it did not compile, for the reason in `error`. `data` is the object file."""

    unit: ObjectUnit | None
    job: CompileJob
    error: str = ""
    compile_ms: float = 0.0
    data: bytes = field(default=b"", repr=False)


@dataclass(frozen=True)
class UnitRound:
    """One source, compiled in every build."""

    builds: Mapping[str, CompiledUnit]
    seconds: float


class UnitCompiler:
    """Compiles each source of a unit once, however many of its functions are asked for."""

    def __init__(self, root: Path, snapshot: Path, temp_root: str = DEFAULT_SHORT_ROOT) -> None:
        self.snapshot_folder = snapshot.absolute()
        self._manifest = load_snapshot(self.snapshot_folder)
        self._headers = header_places(self._manifest.project_folders(self.snapshot_folder))
        self._graph, self._temp_root = Ninja(root, source_trees(root)), temp_root
        self._jobs: dict[tuple[str, str], Future[CompileJob]] = {}
        self._targets: dict[tuple[str, str], Future[ObjectUnit | None]] = {}
        self._rounds: dict[tuple[str, str], Future[UnitRound]] = {}
        self._refused: dict[tuple[str, str, str, str], Future[dict[str, str]]] = {}
        self._lock = threading.Lock()
        self._pool = ThreadPoolExecutor(_WORKERS)
        self.compiles = 0

    def __enter__(self) -> UnitCompiler:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._pool.shutdown()

    @property
    def rounds(self) -> int:
        return len(self._rounds)

    @property
    def pch_writes(self) -> int:
        """Compiles whose flags would write a precompiled header."""
        flags = [flag for future in self._jobs.values() for flag in future.result().flags]
        return sum(flag.startswith(("/Yc", "/YX")) for flag in flags)

    def job_of(self, build: str, unit: str) -> CompileJob:
        """Use this edge's compiler, headers, and original source spelling."""
        def make():
            recipe = self._graph.for_unit(build, unit)
            manifest = self._manifest
            if recipe.pch:
                manifest = replace(manifest, pch=tuple(
                    entry for entry in manifest.pch if entry.compiler_profile == _profile(recipe)
                ))
            job = compile_job(build, recipe, prebuilt=False)
            mapped = mapped_job(job, tuple(manifest.places(self.snapshot_folder)))
            job = frozen(self.snapshot_folder, manifest, mapped)
            if not ntpath.isabs(recipe.source) or not recipe.path_map:
                return job
            env = {**job.env, "CL6_MAP": f"{{src}}={recipe.source}|{job.env['CL6_MAP']}"}
            flags = tuple(flag.replace("{src}", recipe.source) for flag in job.flags)
            return replace(job, env=env, flags=flags)

        return self._once(self._jobs, (build, unit), make)

    def _compile(self, build: str, unit: str, source: bytes) -> CompiledUnit:
        job = self.job_of(build, unit)
        # The original and line-aligned variants can be in flight together.
        key = f"{build}:{unit}:{self.snapshot_folder}:{hashlib.sha256(source).hexdigest()}"
        with short_temp_dir(key, self._temp_root) as folder:
            started = time.perf_counter()
            try:
                path = run_compiler(job, source, folder)
                spent = (time.perf_counter() - started) * 1000
                return CompiledUnit(load_object(path, build), job, "", spent, path.read_bytes())
            except (CompileError, FormatError) as error:
                return CompiledUnit(None, job, str(error), (time.perf_counter() - started) * 1000)

    def target(self, build: str, unit: str) -> ObjectUnit | None:
        def read():
            folder = self._graph.root / "build" / build
            path = Path(unit.removeprefix("src/")).with_suffix(".o")
            files = [folder / "obj" / path, *folder.glob(f"*/obj/{path.as_posix()}")]
            found = [p for p in files if p.is_file()]
            if len(found) > 1:
                raise FormatError(f"{build}/{unit}: ambiguous split object")
            return load_object(found[0], build) if found else None

        return self._once(self._targets, (build, unit), read)

    def _round(self, unit: str, source: bytes) -> UnitRound:
        started = time.perf_counter()
        futures = {b: self._pool.submit(self._compile, b, unit, source) for b in WINDOWS_BUILDS}
        builds = {build: future.result() for build, future in futures.items()}
        parsed = Source(unit, source.decode("utf-8", "replace"))
        for build, made in builds.items():
            if made.unit is not None and (faults := coff_findings(
                    made.unit, parsed, self._headers, target=self.target(build, unit))):
                builds[build] = replace(made, unit=None, error=" | ".join(f.text for f in faults))
        return UnitRound(builds, time.perf_counter() - started)

    def _once(
        self, known: dict[_Key, Future[_Answer]], key: _Key, make: Callable[[], _Answer]
    ) -> _Answer:
        """The answer to one question, which only the first of those who ask it works out. An error
        goes to those who wait for it, and whoever asks later tries again."""
        with self._lock:
            future = known.get(key)
            if is_mine := future is None:
                future = known[key] = Future()
        if is_mine:
            try:
                future.set_result(make())
            except BaseException as error:
                with self._lock:
                    del known[key]
                future.set_exception(error)
        return future.result()

    def compile(self, unit: str, source: bytes) -> UnitRound:
        def compiled() -> UnitRound:
            with self._lock:
                self.compiles += len(WINDOWS_BUILDS)
            return self._round(unit, source)

        return self._once(self._rounds, (unit, hashlib.sha256(source).hexdigest()), compiled)

    def refusals(self, unit: str, symbol: str, source: bytes, before: bytes) -> dict[str, str]:
        """Why a unit may not count, by build: whatever differs from the unit `before`, apart from
        the function `symbol`. Empty if nothing else does. The compilers and the headers are frozen,
        so the same question about the same two texts is only answered once."""
        if source == before:  # nobody wrote anything
            return {}
        texts = (hashlib.sha256(text).hexdigest() for text in (source, before))
        return dict(self._once(
            self._refused, (unit, symbol, *texts), lambda: self._refusals(unit, symbol, source, before)
        ))  # fmt: skip

    def _refusals(self, unit: str, symbol: str, source: bytes, before: bytes) -> dict[str, str]:
        new, old = (self.compile(unit, text).builds for text in (source, aligned(before, source)))

        def refusal(build: str) -> str | None:
            made, was = new[build], old[build]
            for made_of, one in (("the unit", made), ("the unit as it was before", was)):
                if one.unit is None:
                    return f"{made_of} does not compile: {one.error[-300:]}"
            with short_temp_dir(f"audit {build}:{unit}:{self.snapshot_folder}", self._temp_root) as folder:
                return expansion_refusal(
                    made.job, source, folder, unit=made.unit, symbol=symbol,
                    baseline_source=before, baseline_unit=was.unit,
                )  # fmt: skip

        found = zip(WINDOWS_BUILDS, self._pool.map(refusal, WINDOWS_BUILDS))
        return {build: why for build, why in found if why}


@dataclass(frozen=True)
class RetailBuild:
    """The original program of one build, with the names that the project gives its addresses."""

    target: LinkedTarget
    symbols: Mapping[str, Symbol]

    def extent(self, name: str) -> tuple[int, int]:
        """(address, size) of a function with all of the `nop`s that fill it up to 16 bytes, or with
        none. symbols.txt may stop within them, and 1.30 has patches written into some of them."""
        symbol, image = self.symbols[name], self.target.image
        rest = -(symbol.va + symbol.size) % _FUNCTION_ALIGN
        if not rest:
            return symbol.va, symbol.size
        if image.read_va(symbol.va + symbol.size, rest) == _NOP * rest:
            return symbol.va, symbol.size + rest
        return symbol.va, len(image.read_va(symbol.va, symbol.size).rstrip(_NOP))


def retail_builds(root: Path, binaries: Mapping[str, Path], *, module: str | None = None) -> dict[str, RetailBuild]:
    def load(build: str) -> RetailBuild:
        path = root / module_lists(root, build)[module].symbols
        symbols, names = symbols_of(path), symbol_vas_of(path)
        image = load_binary(binaries[build], build)
        # The protector of Creature Isle left its constants writable. By name they are not.
        constants = {s.name: (s.va, len(s.data)) for s in image.sections if s.name == ".rdata"}
        return RetailBuild(LinkedTarget(image, names, constants), symbols)

    with ThreadPoolExecutor(len(binaries)) as pool:
        return dict(zip(binaries, pool.map(load, binaries)))
