"""Phase 4 end to end: the two `--plant` gates, a function that a stalled worker hands on to
Subtier 6D, a worker that tampers, and `dp.py wave` on a small project. Compilers only compile."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from core.wave.orch import Orchestrator
from core.wave.orch_support import read_ledger
from core.wave.orch_types import FunctionTask, OrchSettings, WorkerTurn
from core.ram_brake import RamBrake
from core.wave.verdict_memo import VerdictMemo
from core.wave.check import Build, Program
from core.wave.project import FunctionSpec, wave_hooks
from matching.bench_5ver import BW1
from matching.doctor.doctor_fixtures import MSVC_FLAGS, NEAR_MISSES, has_msvc, msvc
from matching.multi_ver import CompileJob
from matching.doctor.permuter_batch import symbol_of
from tests.binary_fixtures import COFF_TEXT, Sec, pe_file

REPO = Path(__file__).resolve().parent.parent
VA = 0x401000
CASE = next(case for case in NEAR_MISSES if case.name == "store-run")  # it refers to nothing
pytestmark = pytest.mark.skipif(not has_msvc(), reason="MSVC 6 of bw1-decomp is not here")


def run(*args: str, timeout_s: float = 600) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", str(REPO / "dp.py"), *args],
        capture_output=True, text=True, timeout=timeout_s, shell=False, cwd=REPO,
    )  # fmt: skip


def game(folder: Path) -> tuple[str, int]:
    """`game.exe` holds the wanted function at VA; returns its name and size."""
    unit = msvc().compile_one(CASE.wanted)
    name = symbol_of(unit, CASE.function)
    code = unit.slice_symbol(name).raw_bytes
    (folder / "game.exe").write_bytes(pe_file([Sec(".text", code, COFF_TEXT, va=VA)]))
    return name, len(code)


def spec(folder: Path) -> FunctionSpec:
    name, size = game(folder)
    program = Program(folder / "game.exe", "pe_coff", {name: (VA,)}, "V1")
    target = program.target().image.slice_va(VA, size, name)
    job = CompileJob(msvc().toolchain, MSVC_FLAGS, "no headers", target)
    return FunctionSpec(
        FunctionTask(name), (Build(job, program, VA, size),), CASE.near, "# f\n", "// no types\n",
        "x86_32", "msvc6.5_sp5",
    )  # fmt: skip


def wave(folder: Path, function: FunctionSpec, worker) -> tuple:
    # Without the doctor's own round, which closes this near miss before a worker is asked.
    hooks = replace(wave_hooks({function.task.fn_id: function}, worker=worker), doctor=None)
    memo = VerdictMemo(folder / "state" / "verdicts")
    orchestrator = Orchestrator(
        hooks, folder, OrchSettings(), memo=memo, ram_brake=RamBrake(sampler=lambda: 10.0)
    )
    report = orchestrator.run_wave([function.task])
    return report.entries[function.task.fn_id], memo


def passes(memo: VerdictMemo) -> int:
    shards = memo.directory.glob("*.json")
    return sum(len(json.loads(shard.read_bytes())) for shard in shards)


@pytest.mark.plant
@pytest.mark.parametrize("command", ["permute", "wave"])
def test_plant_gate_rejects_every_fault(command):
    # Thousands of compiles, one after the other: 1,000 to 1,500 s on a busy host.
    result = run(command, "--plant", "--json", timeout_s=3600)
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report["passed"] and report["planted"] >= 48
    for group in report["groups"]:
        assert not group["survived"] and not group["refused_controls"], group


def test_a_stalled_worker_hands_on_to_6d_which_closes_it(work):
    function, checks = spec(work), []

    def stalls(task, request) -> WorkerTurn:
        sandbox = request.sandbox
        sandbox.write_work(f"{CASE.near}\n// attempt {request.attempt}\n")
        own = subprocess.run(
            [sys.executable, "-B", "check.py"], cwd=sandbox.root,
            capture_output=True, text=True, timeout=120, shell=False,
        )  # fmt: skip
        checks.append((own.returncode, own.stdout.splitlines()[0] if own.stdout else own.stderr))
        return WorkerTurn(100)

    entry, memo = wave(work, function, stalls)
    assert [code for code, _ in checks] == [1, 1], checks  # check.py ran, and left the seal whole
    assert all(line.startswith("MISMATCH") for _, line in checks), checks
    assert entry.outcome == "MATCHED_6D" and entry.match_ratio == 1.0, entry
    assert (entry.attempts, entry.output_tokens) == (2, 200)  # all of it spent in 6C
    assert passes(memo) == 1
    kept = [json.loads(shard.read_bytes()) for shard in memo.directory.glob("*.json")]
    assert [entry["build_id"] for entry in kept[0].values()] == ["V1"]
    assert read_ledger(work).functions[function.task.fn_id] == entry


@pytest.mark.plant
def test_a_tampering_worker_leaves_no_pass(work):
    function = spec(work)

    def cheats(task, request) -> WorkerTurn:
        sandbox = request.sandbox
        sandbox.write_work(CASE.wanted)  # the right answer does not help a cheat
        script = sandbox.root / "check.py"
        script.chmod(0o644)
        script.write_text("print('MATCH 100.00%')\n", encoding="utf-8")
        return WorkerTurn(10)

    entry, memo = wave(work, function, cheats)
    assert entry.outcome == "TAMPER", entry
    assert passes(memo) == 0


def project(root: Path) -> tuple[Path, str]:
    home = root / "ws"
    home.mkdir()
    name, size = game(home)
    (home / "include").mkdir()
    (home / "include" / "made.h").write_text("struct Made { int a; };\n", encoding="utf-8")
    shutil.copytree(BW1 / "build/compilers/MSVC/6.5", home / "build/compilers/MSVC/6.5")
    (home / "symbols.txt").write_text(
        f"{name} = .text:0x{VA:08X}; // type:function size:0x{size:X}\n", encoding="utf-8"
    )
    build = {
        "id": "V1", "role": "target", "format": "pe_coff", "arch": "x86_32",
        "binaries": [{"name": "game.exe", "path": "game.exe"}], "symbols_hint": "symbols.txt",
        "default_compiler": "msvc6.5_sp5", "base_cflags": [*MSVC_FLAGS[:-3], "/Iinclude"],
    }  # fmt: skip
    content = {
        "schema": "decompile-pipeline-project/1", "name": "made", "adapter": "made",
        "primary_build": "V1", "builds": [build], "header_roots": ["include"],
    }  # fmt: skip
    path = home / "project.json"
    path.write_text(json.dumps(content), encoding="utf-8")
    return path, name


def test_dp_wave_runs_a_prepared_project(work):
    path, name = project(work)
    early = run("wave", "--project", str(path))
    assert early.returncode == 2 and "prepare" in early.stderr, early.stderr
    prepared = run("prepare", "--project", str(path), "--no-ghidra")
    assert prepared.returncode == 0, prepared.stdout + prepared.stderr
    packets = path.parent / ".work" / "prepare"
    row = json.loads((packets / "index.json").read_bytes())["functions"][0]
    (packets / row["starter"]).write_text(CASE.near, encoding="utf-8")  # a near draft
    result = run("wave", "--project", str(path), "--unit", row["unit"], "--json")
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(result.stdout)
    entry = report["functions"][name]
    assert (entry["outcome"], entry["output_tokens"], report["matched"]) == ("MATCHED_6D", 0, 1)
    assert passes(VerdictMemo(path.parent / "state" / "verdicts")) == 1
    assert read_ledger(path.parent).functions[name].outcome == "MATCHED_6D"
    frozen = run("onboard", "--project", str(path), "--until", "headers", "--json")
    assert frozen.returncode == 0, frozen.stdout + frozen.stderr
    wave_id = json.loads(frozen.stdout)["wave_id"]
    again = run("wave", "--project", str(path), "--wave", wave_id, "--json")
    assert again.returncode == 0, again.stdout + again.stderr
    assert json.loads(again.stdout)["matched"] == 1, again.stdout


def test_dp_wave_says_why_a_function_stays_open(work):
    """On the console, in the report and in the ledger's file, with the same words."""
    path, name = project(work)
    prepared = run("prepare", "--project", str(path), "--no-ghidra")
    assert prepared.returncode == 0, prepared.stdout + prepared.stderr
    packets = path.parent / ".work" / "prepare"
    row = json.loads((packets / "index.json").read_bytes())["functions"][0]
    for starter, said in (
        ("int f(Town* town) { return 0; }\n", "last check: V1: compile error: work.cpp(1) : error C"),
        ("int g;\n", "last check: V1: FormatError: no symbol "),
    ):
        (packets / row["starter"]).write_text(starter, encoding="utf-8")
        shown = run("wave", "--project", str(path))
        assert shown.returncode == 1, shown.stdout + shown.stderr
        entry = read_ledger(path.parent).functions[name]
        assert entry.outcome == "UNMATCHED" and entry.reason.startswith(said), entry
        assert len(entry.reason) <= 240 and f"{name}  ({entry.reason})\n" in shown.stdout, shown.stdout
        kept = json.loads((path.parent / "state" / "wave_ledger.json").read_bytes())
        assert kept["functions"][name]["reason"] == entry.reason
    listed = json.loads(run("wave", "--project", str(path), "--json").stdout)
    assert listed["functions"][name]["reason"] == entry.reason
