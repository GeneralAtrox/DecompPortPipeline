"""Whole units of bw1-decomp, compiled for all five Windows builds against one frozen snapshot.

The headers, their precompiled form and the sources are read once, when the wave begins. The
project may go on changing beside it.
"""
from __future__ import annotations

import hashlib
import re
import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TypeVar

from core.header_compile import HeaderCompiler
from core.header_snapshot import PchSource, frozen, load_snapshot
from core.short_root import DEFAULT_SHORT_ROOT
from core.stamp import short_temp_dir
from core.unit_lines import aligned
from core.worker_expansion import expansion_refusal
from formats import FormatError, ObjectUnit, load_binary, load_object
from matching.bench_headers import bw1_frozen_job, bw1_snapshot
from matching.linked_target import LinkedTarget
from matching.multi_ver import CompileError, CompileJob, run_compiler
from projects.bw1_layout import (
    WINDOWS_BUILDS,
    SourceTrees,
    read_symbols,
    source_trees,
)
from projects.dtk_files import Symbol, symbol_vas_of

_BENCH_BUILD = "BW1W120"  # whose spelling of the source folders `bw1_frozen_job` has
_WORKERS = 10
_FUNCTION_ALIGN = 16
_NOP = b"\x90"
_Key, _Answer = TypeVar("_Key"), TypeVar("_Answer")


def _respelled(text: str, old: SourceTrees, new: SourceTrees) -> str:
    """`text` with every original folder of one build in the spelling of another."""
    pairs = [(old.released_headers, new.released_headers)]
    pairs += [(path, new.folders[name]) for name, path in old.folders.items() if new.folders[name]]
    spelled = {before.lower(): after for before, after in pairs}
    longest = sorted(map(re.escape, spelled), key=len, reverse=True)
    pattern = rf"(?<![\w\\])(?:{'|'.join(longest)})(?![\w])"
    return re.sub(pattern, lambda match: spelled[match[0].lower()], text, flags=re.IGNORECASE)


def build_job(build: str, trees: Mapping[str, SourceTrees]) -> CompileJob:
    """The project's compile of a unit of the game, with `__FILE__` as that build has it."""
    job, old, new = bw1_frozen_job(build), trees[_BENCH_BUILD], trees[build]
    folder = new.game.replace("\\", "\\\\") + "\\\\"
    flags = [
        f'/DSOURCE_DIRECTORY="{folder}"' if flag.startswith("/DSOURCE_DIRECTORY=") else flag
        for flag in (_respelled(flag, old, new) for flag in job.flags)
    ]
    env = {**job.env, "CL6_MAP": _respelled(job.env["CL6_MAP"], old, new)}
    return replace(job, flags=tuple(flags), env=env)


def freeze_headers(workspace: Path, root: Path, wave_id: str) -> Path:
    """A snapshot whose precompiled headers are made from the frozen headers themselves. Those of
    the checkout's last build may be older than its headers."""
    trees = source_trees(root)
    sources = [
        PchSource(HeaderCompiler.of(build_job(build, trees)), "gamecode") for build in WINDOWS_BUILDS
    ]
    return bw1_snapshot(workspace, wave_id, sources)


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
        manifest = load_snapshot(self.snapshot_folder)
        self._trees, self._temp_root = source_trees(root), temp_root
        with ThreadPoolExecutor(len(WINDOWS_BUILDS)) as pool:
            jobs = pool.map(
                lambda build: frozen(self.snapshot_folder, manifest, build_job(build, self._trees)),
                WINDOWS_BUILDS,
            )
            self.jobs = dict(zip(WINDOWS_BUILDS, jobs))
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
        flags = [flag for job in self.jobs.values() for flag in job.flags]
        return sum(flag.startswith(("/Yc", "/YX")) for flag in flags) * self.rounds

    def job_of(self, build: str, unit: str) -> CompileJob:
        """The compile of one unit, which any temp folder can run. The compiler is told the path
        that the original developers had, and `CL6_MAP` leads it from there to the source."""
        job, name = self.jobs[build], Path(unit).name
        original = rf"{self._trees[build].game}\{name}"
        env = {**job.env, "CL6_MAP": f"{{src}}={original}|{job.env['CL6_MAP']}"}
        flags = tuple(flag.replace("{src}", original) for flag in job.flags)
        return replace(job, env=env, flags=flags, source_name=name)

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

    def _round(self, unit: str, source: bytes) -> UnitRound:
        started = time.perf_counter()
        futures = {b: self._pool.submit(self._compile, b, unit, source) for b in WINDOWS_BUILDS}
        builds = {build: future.result() for build, future in futures.items()}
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


def retail_builds(root: Path, binaries: Mapping[str, Path]) -> dict[str, RetailBuild]:
    def load(build: str) -> RetailBuild:
        symbols = read_symbols(root, build)
        names = symbol_vas_of(root / "config" / build / "symbols.txt")
        image = load_binary(binaries[build], build)
        # The protector of Creature Isle left its constants writable. By name they are not.
        constants = {s.name: (s.va, len(s.data)) for s in image.sections if s.name == ".rdata"}
        return RetailBuild(LinkedTarget(image, names, constants), symbols)

    with ThreadPoolExecutor(len(binaries)) as pool:
        return dict(zip(binaries, pool.map(load, binaries)))
