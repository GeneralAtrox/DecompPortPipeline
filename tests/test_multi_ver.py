"""The multi-version runner: shared compiles, PASS-only memory, twins, and a real MSVC run."""
from __future__ import annotations

import dataclasses
import re
import statistics
import threading
import time
from pathlib import Path

import pytest

from core.stamp import hash_file
from core.verdict_memo import VerdictMemo
from formats import load_object
from matching.multi_ver import (
    CompileError,
    CompileJob,
    Toolchain,
    cluster_twins,
    run_compiler,
    verify_builds,
)
from matching.plants import ppc_sample, x86_sample
from tests.test_formats_and_arch import coff_unit, load, needs

BW1 = Path("D:/bw1-decomp")
BW1_BUILDS = dict(BW1W100="6.4", BW1W110="6.4", BW1W120="6.5", BW1W130="6.5", BW1WCI="6.5")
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


def bw1_job(build: str, symbol: str) -> CompileJob:
    """The project's own command for Black/Alignment.cpp, with every output moved to the temp
    folder. The compiler maps the original developers' paths to the checkout through CL6_MAP."""
    version, compiler = list(BW1_BUILDS).index(build), BW1_BUILDS[build]
    ninja = (BW1 / "build.ninja").read_text(encoding="utf-8")
    path_map = re.search(r"^cl6_map = (.*?)\n(?! )", ninja, re.DOTALL | re.MULTILINE)[1]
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
        env={"CL6_MAP": re.sub(r" ?\$\n\s*", " ", path_map).strip()},
        working_dir=BW1,
        support_files=(folder / "blackpch.pdb",),
    )


@needs(BW1 / "build/BW1WCI/src/Black/BlackPCH.pch")
def test_real_five_version_compile_and_verify():
    source = (BW1 / "src/Black/Alignment.cpp").read_bytes()
    jobs = [bw1_job(build, "?Update@GAlignment@@QAEXAAVCreature@@@Z") for build in BW1_BUILDS]
    walls = []
    for _ in range(7):
        started = time.perf_counter()
        outcomes = verify_builds(source, jobs)
        walls.append(time.perf_counter() - started)
        assert all(o.verified for o in outcomes.values()), outcomes
    print(f"\n5 builds: median {statistics.median(walls):.2f} s, best {min(walls):.2f} s")
    print([cluster.build_ids for cluster in cluster_twins({j.build_id: [j.target] for j in jobs})])
    assert min(walls) < 1.5  # the median depends on what else the machine is running

    wrong = source.replace(b"0.5f", b"0.25f") + b"\nint planted( { return 0; }\n"
    outcomes = verify_builds(wrong, jobs[:1])
    assert outcomes["BW1W100"].how == "error" and "error C" in outcomes["BW1W100"].error
