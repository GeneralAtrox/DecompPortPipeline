"""The bundled Mac cross-check of bw1-decomp: on a small checkout made here, and on the real one.

The small checkout has the symbol lines that the cases need and no `.work/tools`, as a public clone
has none. The real one is only read: its cases are put into a clone in a temp folder.
"""
from __future__ import annotations

import os
import re
import struct
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import pytest

from modes.mode_a_linked import _hook_command
from modes.mode_a_linked import run_tool as run_hook
from projects.bw1_gates import BUNDLED, run_tool, static_checks, wave_hooks
from projects.bw1_layout import BW1_ROOT
from projects.bw1_mac_symbols import MAC_BINARY, code_base
from tests.bw1_mac_fixtures import DECLARED, FALSE_LABELS, FALSIFIED, GUARD, LEGITIMATE, PLACEHOLDER, SYMBOLS

SCRIPT = BUNDLED["mac-crosscheck.py"]
ORIGINAL = BW1_ROOT / ".work/tools/mac-crosscheck.py"
FOLDERS = ["config/BW1M119", "config/BW1MCI119", "config/BW1W120", "config/BW1WCI", "src", "include", "tools"]
CASES = "src/Black/MacCrosscheckCases.h"


def git(repo: Path, *words: str) -> str:
    who = ["-c", "user.name=test", "-c", "user.email=test@invalid", "-c", "core.autocrlf=false"]
    done = subprocess.run(["git", *who, *words], cwd=repo, capture_output=True, timeout=120, shell=False)
    assert done.returncode == 0, done.stderr.decode(errors="replace")
    return done.stdout.decode().strip()


def write(repo: Path, name: str, text: str) -> None:
    (repo / name).parent.mkdir(parents=True, exist_ok=True)
    (repo / name).write_text(text, encoding="utf-8", newline="")


def python(cwd: Path, *words: object) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0"}
    return subprocess.run(
        [sys.executable, "-B", *map(str, words)], cwd=cwd, env=env, capture_output=True, encoding="utf-8",
        errors="replace", timeout=240, shell=False,
    )  # fmt: skip


def check(repo: Path, *flags: str, base: str = "case-base") -> tuple[subprocess.CompletedProcess[str], set[tuple[str, str, int]]]:
    """The run, and (kind, file, line) of each error."""
    done = python(repo, SCRIPT, "--repo", repo, "--base", base, *flags)
    assert "Traceback" not in done.stderr, done.stderr
    block = re.search(r"^ERROR \(.*\n((?:  .*\n)*)", done.stdout, re.MULTILINE)
    rows = re.findall(r"^  (\S+):(\d+): ([\w-]+): ", block[1] if block else "", re.MULTILINE)
    return done, {(kind, path, int(line)) for path, line, kind in rows}


def symbol_lines(rows: list) -> str:
    text, kind, section = "", "function", "text"
    for row in rows:
        if row is None:
            kind, section = "object", "data0"
            continue
        name, address, size = row
        where = "code0" if name.startswith(".") else section
        text += f"{name} = .{where}:0x{address:08X}; // type:{kind} size:0x{size:X} scope:local\n"
    return text


@pytest.fixture
def small(work):
    """A checkout without `.work/tools`. All its comments are right, and `case-base` is its commit."""
    for name, rows in SYMBOLS.items():
        write(work, name, symbol_lines(rows))
    for name, (scope, members) in DECLARED.items():
        body = "".join(f"\t// {comment}\n\t{text}\n" for comment, text in members)
        write(work, name, f"class {scope}\n{{\n{body}}};\n" if scope else body)
    write(work, "src/Black/Guard.cpp", GUARD)
    git(work, "init", "-q")
    git(work, "add", ".")
    git(work, "commit", "-q", "-m", "start")
    git(work, "branch", "case-base")
    git(work, "update-ref", "refs/remotes/origin/main", "HEAD")
    return work


@pytest.fixture
def cloned(work):
    """The folders of the real checkout that the check reads, in a clone that shares its objects."""
    if not BW1_ROOT.exists():
        pytest.skip(f"{BW1_ROOT} is not on this machine")
    ref = git(BW1_ROOT, "--no-optional-locks", "rev-parse", "--verify", "origin/main^{commit}")
    target = work / "clone"
    git(work, "clone", "-q", "--shared", "--no-checkout", str(BW1_ROOT), str(target))
    git(target, "sparse-checkout", "set", *FOLDERS)
    git(target, "checkout", "-q", "--detach", ref)
    git(target, "branch", "-f", "case-base")
    return target


def labels(text: str) -> set[tuple[str, str, int]]:
    lines = enumerate(text.split("\n"), 1)
    return {("false-null", CASES, n) for n, line in lines if re.match(r"\s*// BW1W", line)}


def falsify(repo: Path) -> set[tuple[str, str, int]]:
    wanted = set()
    for file, old, new in FALSIFIED:
        text = (repo / file).read_text(encoding="utf-8")
        (found,) = re.findall(old, text)
        if new == found:  # it has to be an edited line, whichever of the two words the tree has by now
            new = new[:-7] + "null" if new.endswith("inlined") else new[:-4] + "inlined"
        write(repo, file, text.replace(found, new))
        wanted.add(("false-null", file, text[: text.index(found)].count("\n") + 1))
    return wanted


def line_with(text: str) -> tuple[str, str, int]:
    """The label above a line of FALSE_LABELS."""
    return "false-null", CASES, next(n for n, line in enumerate(FALSE_LABELS.split("\n")) if text in line)


def judge_labels(repo: Path, owned: set[tuple[str, str, int]] = frozenset()) -> None:
    """Every false label is an error, with the Windows name and without it, and no right one is.
    `owned` are those of file-scope data whose Mac address another comment of the tree gives."""
    write(repo, CASES, LEGITIMATE)
    done, errors = check(repo, "--no-callees")
    assert (errors, done.returncode) == (set(), 0), done.stdout
    wanted = (falsify(repo) | labels(FALSE_LABELS)) - owned
    write(repo, CASES, FALSE_LABELS)
    done, errors = check(repo, "--no-callees")
    assert (errors, done.returncode) == (wanted, 1), done.stdout
    file, old, new = PLACEHOLDER
    text = (repo / file).read_text(encoding="utf-8")
    assert old + " " in text
    write(repo, file, text.replace(old + " ", new + " "))
    done, errors = check(repo, "--no-callees")
    assert (errors, done.returncode) == (wanted - {line_with("fn_00423DA1")}, 1), done.stdout


@pytest.mark.plant
def test_plant_false_labels_in_a_small_checkout(small):
    judge_labels(small)


@pytest.mark.plant
def test_plant_false_labels_in_the_real_tree(cloned):
    sources = [path for folder in ("src", "include") for path in (cloned / folder).rglob("*") if path.suffix in (".h", ".cpp")]
    claims = re.compile(rb"BW1M119 012b3728 \(LHCombined Release\)")
    owned = any(claims.search(path.read_bytes()) for path in sources)
    judge_labels(cloned, {line_with("g_mat_p4")} if owned else set())


def in_class(name: str, comment: str, text: str) -> str:
    return f"class {name}\n{{\n\t// {comment}\n\t{text}\n}};\n"


FAULTS = {
    "missing-slot": in_class("Villager", "BW1W120 00423da0", "uint32_t FootballCrowdGoalScored();"),
    "bad-address": in_class("Villager", "BW1W120 inlined BW1M119 0badc0d0", "void Nothing();"),
    "name": in_class("Villager", "BW1W120 inlined BW1M119 010ac2c0", "void SomethingElse();"),
    "signature": in_class("Villager", "BW1W120 0055c9a0 BW1M119 0114fd60", "bool32_t IsTouching(Object* other);"),
    "false-null": in_class("Villager", "BW1W120 00423da0 BW1M119 null", "uint32_t FootballCrowdGoalScored();"),
}
DOUBTS = {
    "unparsed": "// BW1W120 inlined BW1M119 null\ntypedef int Number;\n",
    "moved": in_class("Guards", "BW1W120 inlined BW1M119 null", "void Helper();"),
}


@pytest.mark.plant
@pytest.mark.parametrize("kind", FAULTS)
def test_plant_each_fault_is_an_error_until_nobody_edits_it(small, kind):
    write(small, CASES, FAULTS[kind])
    done, errors = check(small)
    assert ({(one, path) for one, path, _ in errors}, done.returncode) == ({(kind, CASES)}, 1), done.stdout
    git(small, "add", ".")
    git(small, "commit", "-q", "-m", "fault")
    ways = [["--commit", "HEAD"], ["--range", "case-base..HEAD"], ["--range", "case-base...HEAD"], ["--all"]]
    with ThreadPoolExecutor(4) as pool:
        runs = list(pool.map(lambda flags: python(small, SCRIPT, *flags), ways))
    for done in runs:
        assert done.returncode == 1 and f": {kind}: " in done.stdout, done.stdout
    write(small, CASES, FAULTS[kind] + "\n#define ANSWER 42\n")
    done, errors = check(small, "-v", base="HEAD")
    assert (errors, done.returncode) == (set(), 0) and "UNTOUCHED faults" in done.stdout, done.stdout
    assert "CHECKLIST" in done.stdout and "#define   ANSWER 42" in done.stdout


@pytest.mark.parametrize("kind", DOUBTS)
def test_a_doubt_only_fails_when_strict(small, kind):
    write(small, CASES, DOUBTS[kind])
    done, errors = check(small)
    assert (errors, done.returncode) == (set(), 0) and f": {kind}: " in done.stdout, done.stdout
    assert check(small, "--strict")[0].returncode == 1


def mac_program() -> bytes:
    """A PEF container with one code section: Guard::Caller calls Guard::Helper and returns."""
    code = struct.pack(">6I", 0x48000011, 0x4E800020, 0x60000000, 0x60000000, 0x4E800020, 0x4E800020)
    header = b"Joy!peffpwpc".ljust(0x20, b"\0") + struct.pack(">HHI", 1, 1, 0)
    section = struct.pack(">iIIIIIBBBB", -1, 0, len(code), len(code), len(code), 68, 0, 0, 0, 0)
    return header + section + code


def test_callees_of_the_mac_body(small):
    program = small / MAC_BINARY["BW1M119"]
    write(small, "src/Black/Guard.cpp", GUARD.replace("Helper();", "Other();"))
    assert "SKIPPED: callee check of 1 function(s)" in check(small)[0].stdout
    program.parent.mkdir(parents=True)
    program.write_bytes(mac_program())
    done, errors = check(small)
    assert not errors and "Mac calls, ours does not: Guard::Helper()" in done.stdout, done.stdout
    assert "ours calls, Mac does not: Other" in done.stdout
    assert "callees" not in check(small, "--no-callees")[0].stdout
    write(small, "src/Black/Guard.cpp", GUARD.replace("\tHelper();", "\tthis->Helper();"))
    assert "callees" not in check(small)[0].stdout


def test_it_runs_as_a_module_and_writes_nothing(small):
    write(small, "tools/mac-disasm.py", "CODE_BASE = 0x02000000  # moved\nraise SystemExit('it was run')\n")
    assert code_base(small) == 0x02000000 and code_base(small / "src") == 0x01000000
    git(small, "add", ".")
    git(small, "commit", "-q", "-m", "tool")
    done = python(SCRIPT.parents[1], "-m", "projects.bw1_mac_crosscheck", "--repo", small, "--all")
    assert done.returncode == 0 and "whole tree: 7 file(s), 0 error(s)" in done.stdout, done.stdout + done.stderr
    assert git(small, "status", "--porcelain", "--ignored") == "" and not list(small.rglob("__pycache__"))
    done = python(small, SCRIPT, "--repo", small / "src")
    assert done.returncode == 1 and "Not a bw1-decomp checkout" in done.stderr


# --- the gates that run it ---------------------------------------------------------------------


def hook_result(root: Path) -> tuple[int, str]:
    (hook,) = (one for one in wave_hooks("case-base", [CASES]) if one.name == "mac-crosscheck")
    command = _hook_command(root, hook)
    assert hook.required and command is not None
    return run_hook(command, root, hook.timeout_s)


@pytest.mark.plant
@pytest.mark.parametrize("kind", ["false-null", "missing-slot"])
def test_plant_gates_catch_a_fault_without_the_checkouts_own_script(small, kind):
    assert run_tool(small, "mac-crosscheck.py", ["--no-callees"]).passed is True
    assert hook_result(small)[0] == 0
    write(small, CASES, FAULTS[kind])
    found = run_tool(small, "mac-crosscheck.py", ["--no-callees"])
    assert found.passed is False and f"{kind}: Villager" in found.detail, found.detail
    code, output = hook_result(small)
    assert code == 1 and f"{kind}: Villager" in output, output
    checks = {one.name: one.passed for one in static_checks(small)}
    assert checks["mac-crosscheck.py"] is False and checks["review-lint.py"] is None


@pytest.mark.parametrize("folder", [".work/tools", "tools"])
def test_gates_prefer_the_checkouts_own_script(small, folder):
    write(small, f"{folder}/mac-crosscheck.py", "print('its own')\n")
    assert run_tool(small, "mac-crosscheck.py").detail == "its own"
    assert hook_result(small) == (0, "its own" + os.linesep)


@pytest.mark.plant
def test_plant_a_bundled_hook_from_elsewhere_is_refused(small):
    write(small, "elsewhere/mac-crosscheck.py", "")
    hook = next(one for one in wave_hooks("case-base", []) if one.name == "mac-crosscheck")
    for bundled in (None, small / "elsewhere/mac-crosscheck.py", SCRIPT.with_name("no-such-script.py")):
        assert _hook_command(small, replace(hook, bundled=bundled)) is None


def test_same_answer_as_the_checkouts_own_script():
    if not ORIGINAL.is_file():
        pytest.skip(f"{ORIGINAL} is not on this machine")
    flags = ["--repo", BW1_ROOT, "--all", "--no-callees"]
    with ThreadPoolExecutor(2) as pool:
        old, new = pool.map(lambda script: python(BW1_ROOT, script, *flags), (ORIGINAL, SCRIPT))
    untimed = [re.sub(r"\(\d+\.\d+s\)", "", done.stdout) for done in (old, new)]
    assert untimed[0] == untimed[1] and "whole tree" in untimed[0]
    assert (old.returncode, old.stderr) == (new.returncode, new.stderr)
