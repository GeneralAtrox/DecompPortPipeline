"""Repository hygiene: line cap, declared dependencies, no shell execution, CLI behaviour."""
from __future__ import annotations

import ast
import importlib.metadata
import subprocess
import sys
from pathlib import Path

import pytest

import dp
from core.stamp import short_temp_dir

SHELL_FUNCTIONS = {
    "os.system",
    "os.popen",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
}


def run_dp(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(dp.REPO / "dp.py"), *args],
        capture_output=True,
        text=True,
        timeout=60,
        shell=False,
    )


def third_party_imports(tree: ast.AST) -> set[str]:
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {alias.name.partition(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            names.add(node.module.partition(".")[0])
    local = {path.stem for path in dp.REPO.iterdir() if path.is_dir() or path.suffix == ".py"}
    return names - local - set(sys.stdlib_module_names)


def undeclared_imports(tree: ast.AST) -> set[str]:
    pins = dp.read_requirements()
    providers = importlib.metadata.packages_distributions()
    return {
        name
        for name in third_party_imports(tree)
        if not any(dp.normalise_package(dist) in pins for dist in providers.get(name, [name]))
    }


def shell_calls(tree: ast.AST) -> list[int]:
    """Lines that run a shell: a known shell function, or any call with shell= not False."""
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            aliases |= {a.asname or a.name: a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            aliases |= {a.asname or a.name: f"{node.module}.{a.name}" for a in node.names}
    lines = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        head, _, rest = ast.unparse(node.func).partition(".")
        name = aliases.get(head, head) + (f".{rest}" if rest else "")
        shell = [k.value for k in node.keywords if k.arg == "shell"]
        uses_shell = any(not (isinstance(v, ast.Constant) and v.value is False) for v in shell)
        if name in SHELL_FUNCTIONS or uses_shell:
            lines.append(node.lineno)
    return lines


def parsed_files() -> dict[Path, ast.AST]:
    return {path: ast.parse(path.read_bytes(), str(path)) for path in dp.python_files()}


def test_sizes_command_passes():
    result = run_dp("sizes")
    assert result.returncode == 0, result.stdout + result.stderr


def test_doctor_command_passes():
    result = run_dp("doctor")
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("command", sorted(dp.STUBS))
def test_stub_commands_do_not_report_success(command):
    result = run_dp(command, "--until", "ingest")
    assert result.returncode == dp.EXIT_NOT_IMPLEMENTED
    assert "not implemented" in result.stderr


def test_every_third_party_import_is_declared():
    found = {str(path): undeclared_imports(tree) for path, tree in parsed_files().items()}
    assert not {path: names for path, names in found.items() if names}


def test_no_file_runs_a_shell():
    found = {str(path): shell_calls(tree) for path, tree in parsed_files().items()}
    assert not {path: lines for path, lines in found.items() if lines}


@pytest.mark.plant
def test_plant_file_over_the_cap_is_rejected():
    with short_temp_dir("sizes-plant") as root:
        planted = root / "big.py"
        planted.write_text("x = 1\n" * 400, encoding="utf-8")
        assert dp.check_sizes(root)[0]
        planted.write_text("x = 1\n" * 401, encoding="utf-8")
        passed, report = dp.check_sizes(root)
        assert not passed and "big.py: 401" in report


@pytest.mark.plant
def test_plant_undeclared_import_is_rejected():
    tree = ast.parse("import os\nimport pytest\nimport not_a_declared_package.sub\n")
    assert undeclared_imports(tree) == {"not_a_declared_package"}


@pytest.mark.plant
@pytest.mark.parametrize(
    "source",
    [
        "import subprocess\nsubprocess.run('x', shell=True)",
        "import subprocess as sp\nsp.Popen('x', shell=flag)",
        "from subprocess import check_output as co\nco('x', shell=1)",
        "from subprocess import getoutput\ngetoutput('x')",
        "import os\nos.system('x')",
        "from os import system as go\ngo('x')",
    ],
)
def test_plant_shell_call_is_rejected(source):
    assert shell_calls(ast.parse(source)) == [2]


def test_harmless_calls_are_not_flagged_as_shell():
    source = "import platform, subprocess\nplatform.system()\nsubprocess.run(['x'], shell=False)"
    assert shell_calls(ast.parse(source)) == []
