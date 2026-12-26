"""Time a real five-version compile and verify of bw1-decomp (`dp.py verify --bench-5ver`).

This is no part of the test suite, because the wall clock depends on what else the machine does.
The host's load is measured beside it, and under a heavy one no verdict is given.
"""
from __future__ import annotations

import re
import statistics
import time
from pathlib import Path
from typing import Sequence

import psutil

from core.stamp import hash_file
from formats import load_object
from matching.multi_ver import CompileJob, Toolchain, verify_builds
from projects.bw1_layout import source_trees

BW1 = Path("D:/bw1-decomp")
BW1_BUILDS = dict(BW1W100="6.4", BW1W110="6.4", BW1W120="6.5", BW1W130="6.5", BW1WCI="6.5")
SPELLED_AS = "BW1W120"  # the build whose original source folders the flags of `bw1_job` name
SOURCE = "src/Black/Alignment.cpp"
SYMBOL = "?Update@GAlignment@@QAEXAAVCreature@@@Z"

MIN_ROUNDS = 9
WALL_LIMIT_S = 1.5  # median of a round
OVERHEAD_LIMIT_MS = 50.0  # p95 of a build, in processor time
SATURATED_PCT = 60.0  # load from other programs above which the wall clock says nothing
_IDLE_SAMPLE_S = 0.5


def original_path_map(ninja: str) -> str:
    """The CL6_MAP of build.ninja, with the original folders as `SPELLED_AS` has them. configure.py
    writes those of the build that it ran for last, and in another build's the flags' folders lead
    nowhere: the compiler does not find BlackPCH.h."""
    written = re.search(r"^cl6_map = (.*?)\n(?! )", ninja, re.DOTALL | re.MULTILINE)[1]
    tree = source_trees(BW1)[SPELLED_AS]
    originals = {BW1 / "src" / folder: path for folder, path in tree.folders.items()}
    originals[BW1 / "src/LHALL/Released/Headers"] = tree.released_headers
    entries = []
    for entry in re.sub(r" ?\$\n\s*", " ", written).strip().split("|"):
        real, _, shown = entry.partition("=")
        entries.append(f"{real}={originals.get(Path(real), shown)}")
    return "|".join(entries)


def bw1_job(build: str, symbol: str = SYMBOL) -> CompileJob:
    """The project's own command for Black/Alignment.cpp, with every output moved to the temp
    folder. The compiler maps the original developers' paths to the checkout through CL6_MAP."""
    version, compiler = list(BW1_BUILDS).index(build), BW1_BUILDS[build]
    ninja = (BW1 / "build.ninja").read_text(encoding="utf-8")
    home = BW1 / "build/compilers/MSVC" / compiler
    folder = BW1 / "build" / build / "src/Black"
    includes = [
        r"C:\dev\MP\Black", r"C:\Black\include", r"C:\Black\orig\directx7.0\include",
        r"C:\Black\src", rf"C:\Black\build\{build}\include",
        r"C:\DEV\MP\LIBS\LHALL\RELEASED\HEADERS", r"C:\DEV\Libs\LIONHEAD\LH3DLIB\DEVELOPMENT",
        rf"C:\Black\build\compilers\MSVC\{compiler}\include",
    ]  # fmt: skip
    flags = ["/nologo", "/W0", "/O2", "/Og", "/Ob1", "/MT", "/GR"]
    flags += [word for path in includes for word in ("/I", path)]
    flags += [f"/DBUILD_VERSION={version}", f"/DVERSION_{build}", "/DNDEBUG=1", "/Zi"]
    flags += ["/D_GOLD", "/D_GOLD_", "/G6", *(["/Gy"] if version == 0 else [])]
    # The compiler takes the PCH only with the defines and the kind of path it was made with.
    flags += [r'/DSOURCE_DIRECTORY="C:\\dev\\MP\\Black\\"', "/FIBlackPCH.h", "/YuBlackPCH.h"]
    flags += [rf"/Fpbuild\{build}\src\Black\BlackPCH.pch"]
    flags += ["/c", "{src}", "/Fo{obj}", r"/Fd{tmp}\blackpch.pdb"]
    target = load_object(BW1 / "build" / build / "obj/Black/Alignment.o", build)
    return CompileJob(
        Toolchain(tuple(home / name for name in ("cl.exe", "c1xx.dll", "c2.dll"))),
        tuple(flags),
        hash_file(folder / "BlackPCH.pch"),
        target.slice_symbol(symbol),
        source_name="Alignment.cpp",
        env={"CL6_MAP": original_path_map(ninja)},
        working_dir=BW1,
        support_files=(folder / "blackpch.pdb",),
    )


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
