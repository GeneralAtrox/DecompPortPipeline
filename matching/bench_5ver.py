"""Time a real five-version compile and verify of bw1-decomp (`dp.py verify --bench-5ver`).

This is no part of the test suite, because the wall clock depends on what else the machine does.
The host's load is measured beside it, and under a heavy one no verdict is given.
"""
from __future__ import annotations

import ntpath
import statistics
import time
from pathlib import Path
from typing import Sequence

import psutil

from core.header_escape import absolute_folders
from core.stamp import hash_file
from formats import load_object
from matching.multi_ver import CompileJob, verify_builds
from projects.base import AdapterError
from projects.bw1_layout import BW1_ROOT as BW1, source_trees
from projects.bw1_ninja import DEFAULT_UNIT, VERSIONS as BW1_BUILDS, Ninja, Recipe

SOURCE = "src/Black/Alignment.cpp"
SYMBOL = "?Update@GAlignment@@QAEXAAVCreature@@@Z"

MIN_ROUNDS = 9
WALL_LIMIT_S = 1.5  # median of a round
OVERHEAD_LIMIT_MS = 50.0  # p95 of a build, in processor time
SATURATED_PCT = 60.0  # load from other programs above which the wall clock says nothing
_IDLE_SAMPLE_S = 0.5


def compile_job(build: str, recipe: Recipe, symbol: str = SYMBOL, *, prebuilt: bool = True) -> CompileJob:
    """A unit's command with all outputs redirected. The benchmark slice supplies
    the build identity for whole-unit compiles, which judge their own targets."""
    root = recipe.root
    target = load_object(root / "build" / build / "obj" / Path(DEFAULT_UNIT).with_suffix(".o"), build)
    pch = recipe.pch_path if prebuilt else None
    flags, source_name, cwd = recipe.job_flags(), Path(recipe.unit).name, root
    if not ntpath.isabs(recipe.source):
        # Keep the operand literal for __FILE__. Both CL and its preprocessor
        # run in the staging folder, so resolve the checkout's includes first.
        source_name, cwd = recipe.source, None
        parts = source_name.replace("\\", "/").split("/")
        if (any(part in ("", ".", "..") for part in parts) or ":" in source_name
                or source_name.startswith(("-", "@")) or not source_name.lower().endswith((".cpp", ".c", ".cxx"))):
            raise AdapterError(f"{build}/{recipe.unit}: unsupported relative source {source_name!r}")
        flags = tuple(source_name if f == "{src}" else f for f in absolute_folders(flags, root))
    return CompileJob(
        recipe.toolchain, flags, hash_file(pch) if pch else "", target.slice_symbol(symbol),
        source_name=source_name, env={"CL6_MAP": recipe.path_map}, working_dir=cwd,
        support_files=(pch.parent / recipe.pdb,) if pch else (),
    )


def bw1_job(build: str, symbol: str = SYMBOL) -> CompileJob:
    graph = Ninja(BW1, source_trees(BW1))
    return compile_job(build, graph.for_unit(build), symbol)


def _percentiles(values: Sequence[float]) -> dict[str, float]:
    cuts = statistics.quantiles(values, n=100, method="inclusive")
    return {"p50": statistics.median(values), "p95": cuts[94], "max": max(values)}


def judge(walls: Sequence[float], overheads: Sequence[float], host_load: Sequence[float]) -> dict:
    """The result of the measured rounds. `passed` is None where the host was too busy to tell.

    `overheads` are processor times. The builds share one Python interpreter, so the wall clock of
    each one also counts its waiting for the other four, which is no work of its own.
    """
    wall, overhead = _percentiles(walls), _percentiles(overheads)
    busy = statistics.median(host_load) > SATURATED_PCT
    met = wall["p50"] < WALL_LIMIT_S and overhead["p95"] < OVERHEAD_LIMIT_MS
    return {
        "rounds": len(walls),
        "wall_s": wall,
        "overhead_cpu_ms": {"mean": statistics.fmean(overheads), **overhead},
        "host_cpu_pct": {"median": statistics.median(host_load), "max": max(host_load)},
        "passed": None if busy else met,
    }


def run_bench(rounds: int = MIN_ROUNDS) -> dict:
    """Every round compiles all five builds again; nothing is remembered between rounds.

    The host's load is sampled before each round, when this program itself is idle.
    """
    if rounds < MIN_ROUNDS:
        raise ValueError(f"{rounds} rounds are too few; at least {MIN_ROUNDS} are needed")
    source = (BW1 / SOURCE).read_bytes()
    jobs = [bw1_job(build) for build in BW1_BUILDS]
    walls, overheads, waits, compiles, rest, idle, during = [], [], [], [], [], [], []
    for _ in range(rounds):
        idle.append(psutil.cpu_percent(interval=_IDLE_SAMPLE_S))
        started = time.perf_counter()
        outcomes = verify_builds(source, jobs)
        walls.append(time.perf_counter() - started)
        slowest = max(outcome.compile_ms for outcome in outcomes.values())
        rest.append(walls[-1] * 1000 - slowest)
        during.append(psutil.cpu_percent())
        for outcome in outcomes.values():
            if not outcome.verified:
                reason = outcome.error or outcome.report.reloc_mismatches
                raise RuntimeError(f"{outcome.build_id} does not match: {reason}")
            overheads.append(outcome.overhead_cpu_ms)
            waits.append(outcome.overhead_ms)
            compiles.append(outcome.compile_ms)
    result = judge(walls, overheads, idle)
    result["overhead_wall_ms"] = _percentiles(waits)
    result["compile_ms"] = _percentiles(compiles)
    result["round_overhead_ms"] = _percentiles(rest)
    result["host_cpu_pct"]["during_rounds"] = statistics.median(during)
    return result


def report_text(result: dict) -> str:
    def row(name: str, values: dict[str, float], unit: str, digits: int) -> str:
        shown = ", ".join(f"{key} {value:.{digits}f}" for key, value in values.items())
        return f"  {name}: {shown} {unit}"

    verdict = {True: "PASS", False: "FAIL", None: "NO VERDICT: the host is too busy"}
    return "\n".join(
        [
            f"bench-5ver {verdict[result['passed']]} ({result['rounds']} rounds of 5 builds)",
            row("round, wall clock", result["wall_s"], f"s (p50 limit {WALL_LIMIT_S:g})", 2),
            row("compiler per build", result["compile_ms"], "ms", 0),
            row(
                "pipeline overhead per build, processor time",
                result["overhead_cpu_ms"],
                f"ms (p95 limit {OVERHEAD_LIMIT_MS:g})",
                1,
            ),
            row("pipeline overhead per build, wall clock", result["overhead_wall_ms"], "ms", 1),
            row("round without its slowest compiler", result["round_overhead_ms"], "ms", 1),
            row("host CPU between rounds", result["host_cpu_pct"], "%", 0),
        ]
    )
