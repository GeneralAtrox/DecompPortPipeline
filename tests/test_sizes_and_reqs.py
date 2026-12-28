"""Repository hygiene: line cap, declared dependencies, no shell execution, CLI behaviour."""
from __future__ import annotations

import ast
import functools
import importlib.metadata
import subprocess
import sys
from pathlib import Path

import pytest

import dp
from core.exec_lint import dynamic_imports, execution_faults, shell_calls
from core.run_scope import TEMP_SCOPE, own_key
from core.stamp import short_temp_dir, short_temp_path


def run_dp(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(dp.REPO / "dp.py"), *args],
        capture_output=True,
        text=True,
        timeout=60,
        shell=False,
    )


def third_party_imports(tree: ast.AST) -> set[str]:
    names = {name.partition(".")[0] for name in dynamic_imports(tree).values()} - {""}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {alias.name.partition(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            names.add(node.module.partition(".")[0])
    local = {path.stem for path in dp.REPO.iterdir() if path.is_dir() or path.suffix == ".py"}
    return names - local - set(sys.stdlib_module_names)


@functools.cache
def package_providers() -> dict[str, list[str]]:
    return dict(importlib.metadata.packages_distributions())


def undeclared_imports(tree: ast.AST) -> set[str]:
    pins = dp.read_requirements()
    providers = package_providers()
    return {
        name
        for name in third_party_imports(tree)
        if not any(dp.normalise_package(dist) in pins for dist in providers.get(name, [name]))
    }


def parsed_files() -> dict[Path, ast.AST]:
    return {path: ast.parse(path.read_bytes(), str(path)) for path in dp.python_files()}


def test_sizes_command_passes():
    result = run_dp("sizes")
    assert result.returncode == 0, result.stdout + result.stderr


def test_doctor_command_passes():
    result = run_dp("doctor")
    assert result.returncode == 0, result.stdout + result.stderr


def test_no_command_is_a_stub():
    assert dp.STUBS == {}
    listed = run_dp("--help")
    assert listed.returncode == 0 and "not implemented" not in listed.stdout
    for command in ("audit", "serve"):  # without a project there is nothing to report on
        result = run_dp(command)
        assert result.returncode == dp.EXIT_BAD_INPUT and "--project" in result.stderr


def test_every_third_party_import_is_declared():
    found = {str(path): undeclared_imports(tree) for path, tree in parsed_files().items()}
    assert not {path: names for path, names in found.items() if names}


def test_all_launches_and_temp_paths_are_safe():
    found = {
        str(path): execution_faults(path.relative_to(dp.REPO).as_posix(), tree)
        for path, tree in parsed_files().items()
    }
    assert not {path: lines for path, lines in found.items() if lines}


@pytest.mark.plant
def test_plant_same_test_in_another_run_gets_its_own_folder(request, work, monkeypatch):
    key = request.node.nodeid
    scoped = short_temp_path(key)
    with short_temp_dir(key) as other_work:
        assert other_work != work
    monkeypatch.delenv(TEMP_SCOPE)
    assert scoped != short_temp_path(key)
    monkeypatch.setenv(TEMP_SCOPE, own_key("pytest"))
    assert scoped == short_temp_path(key)
    with monkeypatch.context() as other:
        other.setattr("core.run_scope.__file__", "other/core/run_scope.py")
        other.setenv(TEMP_SCOPE, own_key("pytest"))
        assert scoped != short_temp_path(key)
    monkeypatch.setattr("os.getpid", lambda: 1)
    monkeypatch.setenv(TEMP_SCOPE, own_key("pytest"))
    assert scoped != short_temp_path(key)


@pytest.mark.plant
def test_plant_file_over_the_cap_is_rejected():
    with short_temp_dir("sizes-plant") as root:
        planted = root / "big.py"
        planted.write_text("x = 1\n" * 400, encoding="utf-8")
        assert dp.check_sizes(root)[0]
        planted.write_text("x = 1\n" * 401, encoding="utf-8")
        passed, report = dp.check_sizes(root)
        assert not passed and "big.py: 401" in report


UNDECLARED_IMPORTS = """
import planted.sub
from planted.sub import name
import importlib; importlib.import_module("planted.sub")
import importlib as i; i.import_module(name="planted")
from importlib import import_module as load; load("planted")
__import__("planted")
import importlib; importlib.import_module(chosen)
""".strip().splitlines()

UNSAFE_CALLS = r"""
import subprocess; subprocess.run("x", shell=True)
import subprocess; subprocess.run(["x"])
import subprocess; subprocess.Popen(["x"], timeout=3)
import subprocess; subprocess.call(["x"])
import subprocess; subprocess.check_call(["x"])
import subprocess; subprocess.check_output(["x"])
import subprocess; subprocess.run(["x"], **options)
import subprocess; subprocess.run(["x"], shell=False, **options)
import subprocess; subprocess.Popen("x", -1, None, None, None, None, None, True, True)
import subprocess as sp; sp.Popen("x", shell=flag)
from subprocess import check_output as co; co("x", shell=1)
from subprocess import getoutput; getoutput("x")
import subprocess; go = subprocess.run
import subprocess, functools; functools.partial(subprocess.run, shell=False)
import subprocess; getattr(subprocess, "run")(["x"])
import importlib; importlib.import_module("subprocess").run(["x"])
import os; os.system("x")
import os; os.popen("x")
import os; os.startfile("x")
import os; os.spawnl(os.P_WAIT, "x")
import os; os.spawnvpe(os.P_WAIT, "x", [], {})
import os; go = os.system
import nt; nt.system("x")
from os import system as go; go("x")
from os import *
from subprocess import *
import asyncio; asyncio.create_subprocess_shell("x")
from asyncio import create_subprocess_shell as go; go("x")
import subprocess; subprocess.run(["cmd", "/c", "x"], shell=False)
import subprocess; subprocess.run(["cmd.exe", "/c", "x"], shell=False)
import subprocess; subprocess.run([r"C:\Windows\System32\CMD.EXE", "/C", "x"], shell=False)
import subprocess; subprocess.run("cmd /c x", shell=False)
import subprocess; subprocess.run(args=["bash", "-c", "x"], shell=False)
import subprocess; subprocess.run(["x"], executable="cmd.exe", shell=False)
import asyncio; asyncio.create_subprocess_exec("cmd", "/c", "x")
command = ["cmd", "/c", "x"]
""".strip().splitlines()


@pytest.mark.plant
@pytest.mark.parametrize("source", UNDECLARED_IMPORTS)
def test_plant_undeclared_import_is_rejected(source):
    assert undeclared_imports(ast.parse(source)) in ({"planted"}, {"<dynamic>"})
    assert not undeclared_imports(ast.parse("import os, pytest, dp\nfrom core import stamp"))


@pytest.mark.plant
@pytest.mark.parametrize("source", UNSAFE_CALLS)
def test_plant_shell_call_is_rejected(source):
    assert shell_calls(ast.parse(source)) == [1]


def test_harmless_calls_are_not_flagged_as_shell():
    source = """
import importlib, os, platform, subprocess
platform.system()
subprocess.run(["x"], shell=False)
subprocess.run([tool, "/c"], 0, shell=False, timeout=5)
def start(old: subprocess.Popen) -> subprocess.Popen[str]: ...
os.path.join("cmd", "/c")
importlib.import_module("json")
modes = ["sh", "bash"]
"""
    assert shell_calls(ast.parse(source)) == []


@pytest.mark.plant
def test_four_workers_timeout_without_temp_or_process_leaks():
    from core.exec_plants import contention_report

    report = contention_report()
    assert report.passed, report


def test_sandbox_brakes_before_starting_a_tool(work):
    from core.ram_brake import RamBrake, RamBrakeTimeoutError
    from core.worker.sandbox_exec import SandboxExec

    brake = RamBrake(sampler=lambda: 99, timeout_s=0)
    with pytest.raises(RamBrakeTimeoutError):
        SandboxExec.run([sys.executable, "-c", "open('ran', 'w').close()"], cwd=work,
                        timeout=2, ram_brake=brake)
    assert not (work / "ran").exists()


@pytest.mark.parametrize("command", [
    ["link.exe"], ["lld-link"], ["dtk.exe", "coff", "split"], ["cl.exe", "/LTCG"],
    ["wibo", "link.exe"], ["ninja"], ["dtk-windows-x86_64.exe"],
])
def test_heavy_tools_take_a_permit(command):
    from core.worker.sandbox_exec import _is_heavy

    assert _is_heavy(command)
    assert not _is_heavy(["cl.exe", "/c", "unit.cpp"])
