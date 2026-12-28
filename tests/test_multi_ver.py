"""The multi-version runner: shared compiles, PASS-only memory, twins, and a real MSVC run."""
from __future__ import annotations

import dataclasses
import re
import shutil
import threading
import time
from pathlib import Path

import pytest

from core.cleanroom import CleanRoomViolation
from core.filelock import LockTimeout
from core.wave.verdict_memo import VerdictMemo
from matching import bench_5ver
from matching.bench_5ver import BW1, BW1_BUILDS, bw1_job
from matching.identical_twins import cluster_twins
from matching.multi_ver import (
    CompileError,
    CompileJob,
    Toolchain,
    compiler_environment,
    run_compiler,
    verify_builds,
)
from matching.plants import ppc_sample, x86_sample
from tests.test_formats_and_arch import coff_unit, load, needs

BUILDS = ("A", "B", "C")


class FakeCompiler:
    """Writes an object made by `coff_unit`; the source names the function it calls."""

    def __init__(self) -> None:
        self.folders: list[Path] = []
        self.lock = threading.Lock()

    def __call__(self, job: CompileJob, source: bytes, folder: Path) -> Path:
        with self.lock:
            self.folders.append(folder)
        if source == b"syntax error" or "/broken" in job.flags:
            raise CompileError("exit code 2: work.cpp(1): error C2143")
        path = folder / "work.obj"
        path.write_bytes(coff_unit(callee=source.decode()))
        return path


@pytest.fixture
def jobs(work):
    """Three builds with the same target; only their defines differ."""
    compiler = work / "cl.exe"
    compiler.write_bytes(b"not a real compiler")
    target = load(work, coff_unit()).slice_symbol("_f")
    return [
        CompileJob(
            Toolchain((compiler,)),
            (f"/DVERSION_{build}",),
            "headers",
            dataclasses.replace(target, build_id=build),
        )
        for build in BUILDS
    ]


def test_only_a_pass_is_remembered(work, jobs):
    memo, compiler = VerdictMemo(work / "memo"), FakeCompiler()
    for _ in range(2):
        outcomes = verify_builds(b"_wrong", jobs, memo=memo, compiler=compiler)
        assert [o.how for o in outcomes.values()] == ["compiled"] * 3
        assert not any(o.verified for o in outcomes.values())
    assert len(compiler.folders) == 6
    first = verify_builds(b"_callee", jobs, memo=memo, compiler=compiler)
    again = verify_builds(b"_callee", jobs, memo=memo, compiler=compiler)
    assert tuple(again) == BUILDS and len(compiler.folders) == 9
    assert all(o.how == "compiled" and o.verified for o in first.values())
    assert all(o.how == "memo" and o.verified for o in again.values())
    assert all(re.fullmatch(r"dp-[0-9a-f]{8}", folder.name) for folder in compiler.folders)
    assert not any(folder.exists() for folder in compiler.folders)


def test_twins_share_a_compile_only_when_nothing_differs(jobs):
    compiler = FakeCompiler()
    same = [dataclasses.replace(job, flags=jobs[0].flags) for job in jobs[:2]]
    outcomes = verify_builds(b"_callee", [*same, jobs[2]], compiler=compiler)
    assert [o.how for o in outcomes.values()] == ["compiled", "twin", "compiled"]
    assert all(o.verified for o in outcomes.values()) and len(compiler.folders) == 2


def test_one_failed_build_does_not_stop_the_others(jobs):
    jobs[1] = dataclasses.replace(jobs[1], flags=("/broken",))
    outcomes = verify_builds(b"_callee", jobs, compiler=FakeCompiler())
    assert [o.verified for o in outcomes.values()] == [True, False, True]
    assert outcomes["B"].how == "error" and "C2143" in outcomes["B"].error


@pytest.mark.plant
def test_plant_program_that_is_not_a_compiler_is_never_started(work, jobs):
    with pytest.raises(ValueError, match="not a known compiler"):
        Toolchain((work / "runblack.exe",))
    with pytest.raises(CompileError, match="cannot start"):  # `cl.exe` here is a text file
        run_compiler(jobs[0], b"", work)


@pytest.mark.plant
@pytest.mark.parametrize("wrapper", ["wibo", "wibo.exe", "wine"])
def test_plant_wrapper_does_not_start_a_game(work, wrapper):
    good = Toolchain((work / wrapper, work / "cl.exe"))
    assert good.command == [str(work / wrapper), str(work / "cl.exe")]
    for binaries in (
        (work / wrapper,),
        (work / wrapper, work / "orig" / "game.exe"),
        (work / wrapper, work / "Orig" / "BW1W120" / "cl.exe"),
        (work / "orig" / wrapper, work / "cl.exe"),
        (work / "orig" / "cl.exe",),
    ):
        with pytest.raises(ValueError):
            Toolchain(binaries)
    with pytest.raises(CleanRoomViolation):
        Toolchain((work / wrapper, work / "melee" / "mwcceppc.exe"))


@pytest.mark.plant
def test_plant_host_variables_do_not_reach_the_compiler(work, jobs, monkeypatch):
    for name in ("CL", "_CL_", "INCLUDE"):
        monkeypatch.setenv(name, "/Od")
    job = dataclasses.replace(jobs[0], env={"INCLUDE": "its own"})
    names = {name.upper(): value for name, value in compiler_environment(job, work).items()}
    assert names["INCLUDE"] == "its own" and names["TMP"] == str(work)
    assert "CL" not in names and "_CL_" not in names and "PATH" in names
    assert job.key(b"") != jobs[0].key(b"")


@pytest.mark.plant
def test_plant_file_system_error_stops_one_build_only(work, jobs):
    """A lock held elsewhere, an unreadable support file, a memo that cannot be written."""
    compiler = FakeCompiler()

    def locked(job: CompileJob, source: bytes, folder: Path) -> Path:
        if job.build_id == "B":
            raise LockTimeout("could not lock")
        return compiler(job, source, folder)

    jobs[2] = dataclasses.replace(jobs[2], support_files=(work / "missing.pdb",))
    outcomes = verify_builds(b"_callee", jobs, compiler=locked)
    assert [o.how for o in outcomes.values()] == ["compiled", "error", "error"]
    assert "could not lock" in outcomes["B"].error and "missing.pdb" in outcomes["C"].error

    class ReadOnlyMemo:
        def lookup(self, key):
            return None

        def record(self, key, report):
            raise PermissionError("read-only")

    kept = verify_builds(b"_callee", jobs[:1], memo=ReadOnlyMemo(), compiler=compiler)["A"]
    assert kept.verified and "not remembered" in kept.error


def test_pipeline_overhead_per_build(work, jobs):
    """Processor time, which other programs do not change; the real wall clock is measured by
    `dp.py verify --bench-5ver`. Five builds at a time, as there."""
    prebuilt = work / "prebuilt.obj"
    prebuilt.write_bytes(coff_unit())

    def copy(job: CompileJob, source: bytes, folder: Path) -> Path:
        return Path(shutil.copyfile(prebuilt, folder / "work.obj"))

    five = [
        dataclasses.replace(
            jobs[0], flags=(f"/D{i}",), target=dataclasses.replace(jobs[0].target, build_id=str(i))
        )
        for i in range(5)
    ]
    rounds, started = 20, time.process_time()
    for _ in range(rounds):
        assert all(o.verified for o in verify_builds(b"", five, compiler=copy).values())
    per_build_ms = (time.process_time() - started) * 1000 / (rounds * len(five))
    print(f"\n{per_build_ms:.1f} ms of processor time per build")
    assert per_build_ms < bench_5ver.OVERHEAD_LIMIT_MS


@pytest.mark.plant
def test_plant_benchmark_gives_no_verdict_on_a_busy_host():
    fast, slow, overhead = [1.0] * 9, [2.0] * 9, [5.0] * 45
    assert bench_5ver.judge(fast, overhead, [10.0] * 9)["passed"] is True
    assert bench_5ver.judge(slow, overhead, [10.0] * 9)["passed"] is False
    assert bench_5ver.judge(fast, [60.0] * 45, [10.0] * 9)["passed"] is False
    assert bench_5ver.judge(fast, overhead, [95.0] * 9)["passed"] is None
    with pytest.raises(ValueError, match="too few"):
        bench_5ver.run_bench(3)


def test_twins_are_grouped_by_content():
    def built(build: str, record):
        return dataclasses.replace(record, build_id=build)

    other = dataclasses.replace(ppc_sample(), symbol_id="g")
    slices = {
        "A": [built("A", x86_sample()), built("A", other)],
        "B": [built("B", x86_sample(table="$L7"))],  # another made-up name for the same table
        "C": [built("C", x86_sample(callee="_other"))],
        "D": [built("D", x86_sample(cases=(16, 24)))],
    }
    clusters = cluster_twins(slices)
    assert [(c.symbol_id, c.build_ids) for c in clusters] == [
        ("f", ("A", "B")), ("f", ("C",)), ("f", ("D",)), ("g", ("A",)),
    ]  # fmt: skip


@pytest.mark.plant
def test_plant_addresses_do_not_make_twins():
    """The same address in two builds need not be the same function."""
    slices = {
        build: [dataclasses.replace(x86_sample(callee="fn_00401000"), build_id=build)]
        for build in BUILDS
    }
    assert [len(cluster.members) for cluster in cluster_twins(slices)] == [1, 1, 1]


# --- real compiler, writing only to the temp folder -------------------------------------------


@needs(BW1 / "build/BW1WCI/src/Black/BlackPCH.pch")
def test_real_five_version_compile_and_verify():
    source = (BW1 / "src/Black/Alignment.cpp").read_bytes()
    jobs = [bw1_job(build) for build in BW1_BUILDS]
    outcomes = verify_builds(source, jobs)
    assert all(o.how == "compiled" and o.verified for o in outcomes.values()), outcomes
    print([cluster.build_ids for cluster in cluster_twins({j.build_id: [j.target] for j in jobs})])

    wrong = source.replace(b"0.5f", b"0.25f") + b"\nint planted( { return 0; }\n"
    outcomes = verify_builds(wrong, jobs[:1])
    assert outcomes["BW1W100"].how == "error" and "error C" in outcomes["BW1W100"].error
