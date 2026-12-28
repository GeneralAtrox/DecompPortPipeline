"""The faults that the review of Phase 3 found. Each test fails on the code of that review."""
from __future__ import annotations

import json
import shutil
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path

import psutil
import pytest

from compilers.registry import CompilerRegistry, RemoteMachine
from core.broker import BrokerAnalysis
from core.broker_ghidra import GhidraSlotPool, HeadlessBackend
from core.broker_zword import ToolRefusedError
from core.codec import SchemaError
from core.headers.compile import HeaderCompiler
from core.headers.mock import run_mock
from core.headers.header_plants import _Project, request
from core.headers.requests import apply_batch_canary, enqueue_request, list_requests
from core.headers.snapshot import (
    SnapshotError,
    compile_against_snapshot,
    load_snapshot,
    snapshot_root,
    verify_snapshot_intact,
)
from core.headers.layout_plants import CONTROLS, FAULTS, LayoutProject
from core.onboard.onboard import ingest, open_workspace
from core.onboard.headers import freeze_headers, header_roots, pch_sources
from core.ram_brake import RamBrake, RamBrakeTimeoutError
from core.stamp import short_temp_dir
from formats import load_object
from matching.broker_plants import FakeBackend, fake_factory, pressure
from matching.dossier import prepare_function
from matching.multi_ver import CompileJob, Toolchain
from tests.test_formats_and_arch import needs
from tests.test_prepare_cli import HEADER, NAMES, done, run, workspace

pytestmark = pytest.mark.plant
MSVC = Path(r"D:\bw1-decomp\build\compilers\MSVC\6.5")
COMPILER = ("cl.exe", "c1.dll", "c1xx.dll", "c2.dll", "mspdb60.dll")
real = needs(MSVC / "cl.exe")


# --- a real compiler: B1 to B5 ------------------------------------------------------------------


@real
def test_onboard_and_prepare_with_a_compiler_that_is_there(work):
    """B1: `mode_cap` is None then, and JSON leaves out what is None."""
    project = workspace(work, "msvc6.5_sp5")
    home = project.parent
    tools = home / "build/compilers/MSVC/6.5"
    tools.mkdir(parents=True)
    for name in COMPILER:
        shutil.copyfile(MSVC / name, tools / name)
    data = json.loads(project.read_text(encoding="utf-8"))
    data["builds"][0]["base_cflags"] = ["/nologo", "/I", "extra", "/I", str(MSVC / "include")]
    project.write_text(json.dumps(data), encoding="utf-8")
    (home / "extra").mkdir()
    (home / "extra/Extra.h").write_text("struct Extra { int A; };\n", encoding="utf-8")
    text = '#include <stddef.h>\n#include "Extra.h"\n' + HEADER
    (home / "include/Pch.h").write_text(text, encoding="utf-8")
    content = done(run("onboard", "--project", str(project), "--until", "headers", "--json"))
    assert content["skipped"] == [] and content["header_roots"] == ["include"]
    folder = snapshot_root(home) / content["wave_id"]
    pch = folder / load_snapshot(folder).pch[0].pch.path
    assert pch.read_bytes().startswith(b"VCPCH0") and pch.stat().st_size > 50_000
    assert verify_snapshot_intact(folder)
    summary = done(run("prepare", "--project", str(project), "--no-ghidra", "--json"))
    assert summary["wave_id"] == content["wave_id"] and summary["functions"] >= len(NAMES)


def _msvc(folder: Path, build: str, roots: tuple[Path, ...], pch: str, msvc=MSVC) -> HeaderCompiler:
    includes = [flag for root in roots for flag in ("/I", str(root))]
    use = (f"/FI{pch}", f"/Yu{pch}", rf"/Fp{folder}\none.pch", "/c", "{src}", "/Fo{obj}")
    tools = Toolchain(tuple(msvc / name for name in ("cl.exe", "c1xx.dll", "c2.dll")))
    return HeaderCompiler(build, tools, ("/nologo", *includes, *use))


@pytest.fixture(scope="module")
def layout():
    with short_temp_dir("real layout plants") as folder:
        yield LayoutProject(folder, _msvc)


@real
@pytest.mark.parametrize("fault", FAULTS)
def test_real_compiler_shows_the_fault(layout, fault):
    """B2, B4 and B5."""
    assert not FAULTS[fault](layout)


@real
def test_real_compiler_accepts_the_controls(layout):
    assert [name for name, check in CONTROLS.items() if not check(layout)] == []


# --- B3: folders that only the flags name -----------------------------------------------------

LATE = "class Late\n{\npublic:\n\tvirtual void A();\n\tvirtual void B();\n};\n"


@pytest.fixture
def flagged(work):
    """A workspace whose flags name a folder beside `header_roots`, and what freezes it."""
    project = workspace(work, "msvc6.5_sp5")
    data = json.loads(project.read_text(encoding="utf-8"))
    data["builds"][0]["base_cflags"] = ["/nologo", "/I", "extra"]
    project.write_text(json.dumps(data), encoding="utf-8")
    (project.parent / "extra").mkdir()
    (project.parent / "extra/Extra.h").write_text(LATE, encoding="utf-8")
    tools = work / "cl"
    tools.mkdir()
    for name in COMPILER:
        (tools / name).write_bytes(b"not a program")  # only read, for the stamp
    loaded, registry = open_workspace(project), CompilerRegistry({"msvc6.5_sp5": tools})
    key = ingest(loaded)[0]["key"]
    freeze = lambda: freeze_headers(loaded, key, registry=registry, runner=run_mock)[0]  # noqa: E731
    return loaded, registry, freeze


def test_a_flag_folder_is_frozen_with_the_wave(flagged, work):
    loaded, registry, freeze = flagged
    extra = loaded.root / "extra/Extra.h"
    (source, ), _ = pch_sources(loaded, header_roots(loaded), registry, run_mock)
    compiler = source[1].compiler
    text = b'#include "Extra.h"\nvoid dp_slot_of_0() { dp_sink(0, &Late::A); }\n'
    unit = load_object(run_mock(compiler.without_pch(), text, work), "V1")
    job = CompileJob(compiler.toolchain, compiler.flags, "", unit.slice_symbol("_dp_slot_of_0"))
    first = freeze()["wave_id"]
    extra.write_text(LATE.replace("A()", "C()").replace("B()", "A()"), encoding="utf-8")
    frozen = compile_against_snapshot(snapshot_root(loaded.root) / first, text, [job], compiler=run_mock)
    assert frozen.verified  # it read the copy, in which A is still the first function
    assert freeze()["wave_id"] != first


def test_a_header_may_not_lead_out_of_the_snapshot(flagged, work):
    loaded, _, freeze = flagged
    (work / "Outside.h").write_text("struct Outside { int A; };\n", encoding="utf-8")
    text = f'#include "{work.as_posix()}/Outside.h"\n{HEADER}'
    (loaded.root / "include/Pch.h").write_text(text, encoding="utf-8")
    with pytest.raises(SnapshotError, match="Outside.h"):
        freeze()


# --- B6, N1: dossiers and twins ---------------------------------------------------------------


def test_distances_from_a_register_are_no_addresses():
    code = bytes.fromhex("80610024" "90010010" "4e800020")  # lwz r3,0x24(r1); stw r0,0x10(r1); blr
    analysis = BrokerAnalysis(0x80003100, "f", None, None, None, 0.0)
    symbols = {0x80003100: "f", 0x24: "wrong", 0x10: "wrong"}
    _, packet = prepare_function(analysis, "f", build_id="G", arch="ppc_32_be", code=code, symbols=symbols)
    assert "0x24(r1)" in packet.markdown and "wrong" not in packet.markdown


def test_calls_of_different_functions_make_no_identical_twin(work):
    """The code of F3 is the same in both builds once the call's distance is masked."""
    project = workspace(work)
    program = project.parent / "V2.exe"
    data = bytearray(program.read_bytes())
    call = data.index(b"\xe8", data.index((0x11000000 + 3 * 0x100).to_bytes(4, "little")) + 4) + 1
    distance = int.from_bytes(data[call : call + 4], "little") + 2 * 48  # F6 in the place of F4
    data[call : call + 4] = distance.to_bytes(4, "little")
    program.write_bytes(data)
    done(run("prepare", "--project", str(project), "--no-ghidra", "--json"))
    path = project.parent / ".work/prepare/clusters.json"
    found = {c["symbol_id"]: c["klass"] for c in json.loads(path.read_bytes())["clusters"]}
    assert found[NAMES[3]] == "patch_delta" and found[NAMES[5]] == "identical_twin"


# --- B7, N2, N3: warm workers -----------------------------------------------------------------

_SCRIPT = """import pathlib, sys, time
pathlib.Path(sys.argv[1]).with_name("child.pid").write_text(str(__import__("os").getpid()))
print("DPSERVE READY ", flush=True)
time.sleep(120)
"""


def _script(folder: Path) -> tuple[Path, Path]:
    """A program, and in the place of Ghidra a script that starts another process, as that does."""
    folder.mkdir(exist_ok=True)
    (folder / "serve.py").write_text(_SCRIPT, encoding="utf-8")
    script, program = folder / "analyzeHeadless.bat", folder / "good.exe"
    script.write_text(f'@"{sys.executable}" "%~dp0serve.py" %*\n', encoding="utf-8")
    program.write_bytes(b"MZ" + bytes(62))
    return program, script


def test_close_ends_the_child_of_a_script_that_died_first(work):
    backend = HeadlessBackend(*_script(work / "tools"), start_timeout_s=30)
    backend.start()
    folder, script = backend._folder, backend._process
    child = psutil.Process(int((folder / "child.pid").read_text()))
    try:
        script.kill()
        script.wait(10)
        assert child.is_running() and not backend.alive()
        backend.close()
        assert not child.is_running() and not folder.exists()
        assert backend._folder is None and backend._process is None
    finally:
        if child.is_running():
            child.kill()


class _Stubborn(FakeBackend):
    def close(self) -> None:
        super().close()
        raise OSError("planted: it does not close")


def test_one_worker_that_fails_to_close_strands_no_other():
    used, made = [10.0], []
    normal = fake_factory()

    def factory(key: str) -> FakeBackend:
        made.append(normal(key))
        if key == "a":
            made[-1].__class__ = _Stubborn
        return made[-1]

    brake = RamBrake(85, lambda: used[0], first_delay_s=0.001, timeout_s=0.05)
    pool = GhidraSlotPool(factory, 3, ram_brake=brake)
    with pool.acquire_slot("a", 1), pool.acquire_slot("b", 1), pool.acquire_slot("c", 1):
        pass
    used[0] = 90.0
    with pytest.warns(RuntimeWarning, match="did not close"), pytest.raises(RamBrakeTimeoutError):
        brake.admit()
    assert [backend.running for backend in made] == [False] * 3
    used[0] = 10.0
    with pool.acquire_slot("d", 1), pool.acquire_slot("e", 1), pool.acquire_slot("f", 1):
        pass
    assert pool.slot_leaks == pool.active_slots == 0


def test_a_slot_that_does_not_come_back_is_a_leak():
    pool, go_on = GhidraSlotPool(fake_factory(), 1, ram_brake=RamBrake(85, lambda: 10.0)), threading.Event()
    with pool.acquire_slot("a", 1) as backend:
        backend.close = lambda: go_on.wait(10)
    closing = threading.Thread(target=pool.evict_idle)
    closing.start()
    try:
        time.sleep(0.05)
        assert pool.slot_leaks == 1
    finally:
        go_on.set()
        closing.join(10)
    assert pool.slot_leaks == 0


def test_memory_is_looked_at_again_before_a_worker_starts():
    brake = RamBrake(85, pressure(40.0, 99.0), first_delay_s=0.001, max_delay_s=0.01)
    pool = GhidraSlotPool(fake_factory(), 1, ram_brake=brake)
    with pytest.raises(RamBrakeTimeoutError):
        pool.decompile("a", 1, timeout=0.1)
    assert pool.starts == 0 and pool.slot_leaks == pool.active_slots == 0


@pytest.mark.parametrize("mark", "(),;=")
def test_a_script_gets_no_argument_that_cmd_would_split(work, mark):
    backend = HeadlessBackend(*_script(work / f"a{mark}b"), start_timeout_s=5)
    try:
        with pytest.raises(ToolRefusedError):
            backend.start()
    finally:
        backend.close()


# --- N5, N7 -----------------------------------------------------------------------------------


@pytest.mark.parametrize("part", ["cmd(whoami)", "a(b", "a)b", "$(x)", "$x", "`x`", "a;b", "a&b",
                                  "a|b", "a<b", "a>b", "a'b", 'a"b', "a\nb"])  # fmt: skip
def test_a_remote_python_path_holds_nothing_for_a_shell(part):
    with pytest.raises(SchemaError):
        RemoteMachine("laptop2", python=f"C:/Windows/System32/{part}/python.exe")


def test_a_batch_has_one_deadline_for_all_its_requests(work):
    def slowly(job, source: bytes, folder: Path) -> Path:
        time.sleep(0.25)
        return run_mock(job, source, folder)

    project = _Project(work)
    sources = [replace(s, compiler=replace(s.compiler, runner=slowly)) for s in project.sources]
    for index in range(16):
        enqueue_request(work, request(f"bad{index}", "int Dirty", "0x9"), matched=True)
    started = time.perf_counter()
    result = apply_batch_canary(work, project.snapshot, sources, limit_s=3.0)
    assert not result.passed and time.perf_counter() - started <= 3.5
    assert result.rejected and list_requests(work, "queued")  # the others wait for the next batch
