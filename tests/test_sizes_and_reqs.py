"""Repository hygiene: line cap, declared dependencies, no shell execution, CLI behaviour."""
from __future__ import annotations

import ast
import functools
import importlib.metadata
import re
import subprocess
import sys
from pathlib import Path

import pytest

import dp
from core.run_scope import TEMP_SCOPE, own_key
from core.stamp import short_temp_dir, short_temp_path

RUNNER = re.compile(r"(?:^|\.)subprocess\.(run|Popen|call|check_call|check_output)$")
EXEC_RUNNER = re.compile(r"(?:^|\.)create_subprocess_exec$")
SHELL_FUNCTION = re.compile(
    r"(?:^|\.)(?:os\.(?:system|popen|startfile|spawn\w+|posix_spawnp?|exec[lv]\w*)"
    r"|subprocess\.(?:getoutput|getstatusoutput)|create_subprocess_shell|subprocess_shell)$"
)
DYNAMIC_IMPORT = re.compile(r"(?:^|\.)(?:import_module|__import__)$")
PROCESS_MODULES = {"os", "nt", "posix", "subprocess", "asyncio"}
SHELL_PROGRAMS = set("cmd command powershell pwsh sh bash dash zsh ksh csh wsl".split())
SHELL_SWITCHES = set("/c /k /r -c -lc -command -encodedcommand -file".split())


def run_dp(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(dp.REPO / "dp.py"), *args],
        capture_output=True,
        text=True,
        timeout=60,
        shell=False,
    )


def dotted(node: ast.AST) -> str:
    """`a.b.c` for such an expression; anything that is not a plain name becomes `?`."""
    if isinstance(node, ast.Attribute):
        return f"{dotted(node.value)}.{node.attr}"
    return node.id if isinstance(node, ast.Name) else "?"


def names_in(tree: ast.AST) -> dict[int, str]:
    """The dotted name behind every Name and Attribute, with import aliases undone, by node id."""
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            aliases |= {a.asname: a.name for a in node.names if a.asname}
        elif isinstance(node, ast.ImportFrom):
            aliases |= {a.asname or a.name: f"{node.module}.{a.name}" for a in node.names}
    names = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.Name, ast.Attribute)):
            head, _, rest = dotted(node).partition(".")
            name = aliases.get(head, head) + (f".{rest}" if rest else "")
            names[id(node)] = re.sub(r"^(nt|posix)\.", "os.", name)
    return names


def dynamic_imports(tree: ast.AST) -> dict[ast.Call, str]:
    """Module named by each `import_module` or `__import__` call; `<dynamic>` if not a literal."""
    names, found = names_in(tree), {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and DYNAMIC_IMPORT.search(names.get(id(node.func), "")):
            values = [*node.args[:1], *(k.value for k in node.keywords if k.arg == "name")]
            literal = values and isinstance(values[0], ast.Constant)
            found[node] = str(values[0].value) if literal else "<dynamic>"
    return found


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


def command_words(node: ast.AST) -> list[str]:
    """The literal words of a command given as a string, list or tuple."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value.split()
    items = node.elts if isinstance(node, (ast.List, ast.Tuple)) else []
    values = [getattr(item, "value", None) for item in items]
    return [value if isinstance(value, str) else "" for value in values]


def starts_shell(words: list[str], *, needs_switch: bool) -> bool:
    program = re.split(r"[\\/]", words[0].strip("\"'"))[-1] if words else ""
    if program.casefold().removesuffix(".exe") not in SHELL_PROGRAMS:
        return False
    return not needs_switch or any(word.casefold() in SHELL_SWITCHES for word in words[1:])


def runs_unsafely(call: ast.Call, name: str) -> bool:
    """A process call that omits a literal `shell=False` or names a shell as its program."""
    shell = [k.value for k in call.keywords if k.arg == "shell"]
    is_false = [isinstance(value, ast.Constant) and value.value is False for value in shell]
    if not all(is_false):
        return True
    if RUNNER.search(name):
        if not is_false or any(k.arg is None for k in call.keywords):
            return True
    elif not EXEC_RUNNER.search(name):
        return False
    commands = call.args[:1] + [k.value for k in call.keywords if k.arg in {"args", "executable"}]
    return any(starts_shell(command_words(command), needs_switch=False) for command in commands)


def shell_calls(tree: ast.AST) -> list[int]:
    """Lines that run a shell, may run one, or start a process without a literal `shell=False`."""
    names = names_in(tree)
    lines = {
        call.lineno
        for call, module in dynamic_imports(tree).items()
        if module.partition(".")[0] in PROCESS_MODULES
    }
    allowed = set()  # where a runner may be named without being an escaping reference
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            allowed.add(id(node.func))
        for field in ("annotation", "returns"):
            if note := getattr(node, field, None):
                allowed |= {id(inner) for inner in ast.walk(note)}
    for node in ast.walk(tree):
        name = names.get(id(node), "")
        if isinstance(node, ast.Call):
            called = names.get(id(node.func), "")
            hidden = called == "getattr" and names.get(id(node.args[0])) in PROCESS_MODULES
            bad = hidden or runs_unsafely(node, called)
        elif isinstance(node, ast.ImportFrom):
            bad = node.module in PROCESS_MODULES and any(a.name == "*" for a in node.names)
        elif isinstance(node, (ast.List, ast.Tuple)):
            bad = starts_shell(command_words(node), needs_switch=True)
        else:
            escapes = id(node) not in allowed and RUNNER.search(name)
            bad = bool(escapes or SHELL_FUNCTION.search(name))
        if bad:
            lines.add(node.lineno)
    return sorted(lines)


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


def test_no_file_runs_a_shell():
    found = {str(path): shell_calls(tree) for path, tree in parsed_files().items()}
    assert not {path: lines for path, lines in found.items() if lines}


@pytest.mark.plant
def test_plant_same_test_in_another_run_gets_its_own_folder(request, work, monkeypatch):
    key = request.node.nodeid
    assert work == short_temp_path(key)
    monkeypatch.delenv(TEMP_SCOPE)
    assert work != short_temp_path(key)
    monkeypatch.setenv(TEMP_SCOPE, own_key("pytest"))
    assert work == short_temp_path(key)
    with monkeypatch.context() as other:
        other.setattr("core.run_scope.__file__", "other/core/run_scope.py")
        other.setenv(TEMP_SCOPE, own_key("pytest"))
        assert work != short_temp_path(key)
    monkeypatch.setattr("os.getpid", lambda: 1)
    monkeypatch.setenv(TEMP_SCOPE, own_key("pytest"))
    assert work != short_temp_path(key)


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
