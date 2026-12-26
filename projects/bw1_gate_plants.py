"""Planted faults and controls for bw1-decomp's gates: min/max, the format, the Mac check, stale objects, and variables
without an address. The checkouts are made up; no compiler and no linker runs."""
from __future__ import annotations

import os
import shutil
from collections.abc import Callable
from pathlib import Path

from core.broker_zword import TOOL_ROOTS, ToolRefusedError, vet_tool
from core.stamp import short_temp_dir
from modes.mode_a_lint import LintPolicy, UnitManifest, lint_change
from modes.mode_a_linked import LINK_TOOLS, LINT_ROOTS, _hook_command, lint_tool, run_tool
from projects.base import GateCheck, LinkGateResult
from projects.bw1_data_lint import check_wave_members, lint_bw1_data, placed_in_headers
from projects.bw1_gates import CLANG_FORMAT, static_checks, wave_hooks
from projects.bw1_layout import WINDOWS_BUILDS
from projects.bw1_link_inputs import newer_headers, stale_config, stale_objects
from projects.bw1_project_copy import unpack
from projects.bw1_relink import MODULES, BuildLink, relink_checkout
from projects.bw1_split_plants import _git
from projects.ninja_graph import read_graph
from symbols.plant_report import PlantReport, judge_plants

type Table = tuple[dict[str, bool], dict[str, bool]]

_CLAMP = "int Clamp(int a, int b)\n{\n    if (a < b) a = b;\n    return a;\n}\n"
_NONE = "int Same(int a)\n{\n    return a;\n}\n"
# As much of the project's tool as the check asks for: `scan` lists, and `main` never fails.
_SCAN_TOOL = '''"""Lists hand-written min/max."""
import re
from pathlib import Path
from types import SimpleNamespace


def scan(path):
    text = Path(path).read_text()
    return text, [
        SimpleNamespace(kind="clamp", original=m[0], line=text.count("\\n", 0, m.start()) + 1, replacements=[])
        for m in re.finditer(r"if \\((\\w+) < (\\w+)\\) \\1 = \\2;", text)
    ]
'''
_FORMAT = "BasedOnStyle: LLVM\nIndentWidth: 4\nBreakBeforeBraces: Allman\nAllowShortIfStatementsOnASingleLine: Always\n"


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8", newline="\n")


def gate_repository(root: Path) -> None:
    """A checkout with an old hand-written max, whose working tree has a second one in another file."""
    _write(root, {
        "tools/minmax-scan.py": _SCAN_TOOL, ".clang-format": _FORMAT, "configure.py": "", ".gitignore": "build/\n",
        "src/Black/Old.cpp": _CLAMP, "src/Black/New.cpp": _NONE, "src/Black/New.h": "int Same(int a);\n",
        "src/Black/Gone.cpp": _NONE, "src/GameSpy/src/GameSpy/Bad.c": "int   f( ){return 1 ;}\n",
    })  # fmt: skip
    _git(root, "init", "-q")
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "start")
    _git(root, "update-ref", "refs/remotes/origin/main", "HEAD")
    _write(root, {"src/Black/New.cpp": _NONE + "\n" + _CLAMP})
    (root / "src/Black/Gone.cpp").unlink()


def _hook(root: Path, name: str, *paths: str) -> int | None:
    """The exit code of a hook of a wave over these files; None where the wave has no such hook, -1 where it is refused."""
    hook = next((one for one in wave_hooks("origin/main", paths) if one.name == name), None)
    if hook is None:
        return None
    command = _hook_command(root, hook)
    return -1 if command is None else run_tool(command, root, hook.timeout_s)[0]


def _static(root: Path, name: str, *changed: str) -> GateCheck | None:
    return next((check for check in static_checks(root, changed) if check.name == name), None)


def minmax(root: Path) -> Table:
    before = sorted(path for path in root.rglob("*") if ".git" not in path.parts)
    old, new = "src/Black/Old.cpp", "src/Black/New.cpp"
    faults = {
        "static check over a file with a hand-written max": _static(root, "minmax-scan", old).passed is not False,
        "wave that adds a hand-written max": _hook(root, "minmax-scan", new) != 1,
        "wave with a header beside such a source": _hook(root, "minmax-scan", "src/Black/New.h", new) != 1,
        "hook that would write into the checkout": any("--verify" in one.command for one in wave_hooks("origin/main", (new,))),
        "hook that names no file": any(one.name == "minmax-scan" for one in wave_hooks("origin/main", ("src/Black/New.h",))),
        "optional hook": not all(one.required for one in wave_hooks("origin/main", (new,))),
    }
    controls = {
        "old hand-written max that the wave left": _hook(root, "minmax-scan", old) == 0,
        "header alone": _hook(root, "minmax-scan", "src/Black/New.h") is None,
        "static check over a header and a deleted file": _static(root, "minmax-scan", "src/Black/New.h", "src/Black/Gone.cpp") is None,
    }
    faults["file that the check wrote"] = sorted(path for path in root.rglob("*") if ".git" not in path.parts) != before
    return faults, controls


def form(root: Path) -> Table:
    """Without clang-format here, only what a machine that has it would refuse is judged."""
    ragged, listed = "src/Black/Ragged.cpp", "config/BW1W100/symbols.txt"
    planted = root / "bin" / CLANG_FORMAT
    _write(root, {ragged: "int   f( ){return 1 ;}\n", listed: "a = .text:0x1;\n", f"bin/{CLANG_FORMAT}": "never started"})
    beside = LINT_ROOTS[0] / "lld-link.exe"

    def is_vetted(tool: Path, names: frozenset[str]) -> bool:
        try:
            return bool(vet_tool(tool, names, (*TOOL_ROOTS, root / "build/tools")))
        except ToolRefusedError:
            return False

    commands = [one.command for one in wave_hooks("origin/main", (ragged, listed)) if one.name == "clang-format"]
    faults = {
        "clang-format from the checkout's own folder": lint_tool(str(planted), root) is not None,
        "clang-format by a way out of its folder": lint_tool(f"../{planted.name}", root) is not None,
        "another tool of the Scripts folder": lint_tool("python.exe", root) is not None or lint_tool("ninja.exe", root) is not None,
        "Scripts folder for the linker": LINT_ROOTS[0] in TOOL_ROOTS or is_vetted(beside, LINK_TOOLS),
        "symbols.txt given to clang-format": any(listed in command for command in commands) or not commands,
        "vendored source given to clang-format": _hook(root, "clang-format", "src/GameSpy/src/GameSpy/Bad.c") is not None,
    }
    controls = {"wave without a source": _hook(root, "clang-format", listed) is None}
    if lint_tool(CLANG_FORMAT, root) is not None:
        faults["wave with a ragged source"] = _hook(root, "clang-format", ragged) in (0, None)
        faults["static check over a ragged source"] = _static(root, "clang-format", ragged).passed is not False
        controls["well-formed source"] = _hook(root, "clang-format", "src/Black/New.h") == 0
        controls["static check over a well-formed source"] = _static(root, "clang-format", "src/Black/New.h", listed).passed is True
    (root / ragged).unlink()
    shutil.rmtree(root / "bin")
    shutil.rmtree(root / "config")
    return faults, controls


def mac_check() -> Table:
    """The flags alone: `BW1 Mac change check` has the faults that they make fail."""
    (hook,) = (one for one in wave_hooks("origin/main", ()) if one.name == "mac-crosscheck")
    faults = {"review items that the wave's Mac check lets through": "--strict" not in hook.command}
    return faults, {"no comparison of callees, which only ever gives review items": "--no-callees" in hook.command}


# --- the relink --------------------------------------------------------------------------------

_BUILD = "BW1W120"
_LINKS = "".join(f"build build/{_BUILD}/{name}: link build/{_BUILD}/src/{name[:6]}.o\n  ldscript = x\n" for name in MODULES[:-1])
_NINJA = f"""\
build build\\{_BUILD}\\src\\Black\\GJPersistent.o: cl src\\Black\\GJPersistent.cpp | build\\BlackPCH.pch
build build\\{_BUILD}\\src\\Black\\Folded.o: cl src\\Black\\Folded.cpp
build build\\{_BUILD}\\src\\Black\\Folded.fold.o: fold build\\{_BUILD}\\src\\Black\\Folded.o
build build\\{_BUILD}\\obj\\Black\\Split.fold.o: fold build\\{_BUILD}\\obj\\Black\\Split.o
{_LINKS}build build/{_BUILD}/{MODULES[-1]}: link build\\{_BUILD}\\src\\Black\\GJPersistent.o build\\{_BUILD}\\src\\Black\\Folded.fold.o $
    build\\{_BUILD}\\obj\\Black\\Split.fold.o
  ldscript = x
"""
_OBJECTS = [f"build/{_BUILD}/{name}.o" for name in (
    "src/Black/GJPersistent", "src/Black/Folded", "src/Black/Folded.fold", "obj/Black/Split", "obj/Black/Split.fold")]
_INPUTS = [_OBJECTS[0], _OBJECTS[2], _OBJECTS[4]]


def _built_repository(root: Path) -> None:
    sources = {"src/Black/GJPersistent.cpp": _NONE, "src/Black/Folded.cpp": _NONE, "src/Black/Any.h": ""}
    config = {f"config/{build}/symbols.txt": "old\n" for build in WINDOWS_BUILDS}
    made = {name: "" for name in _OBJECTS} | {f"build/{build}/config.json": "{}" for build in WINDOWS_BUILDS}
    _write(root, sources | config | {"configure.py": "", "tools/t.py": "", ".gitignore": "build/\n.ninja_log\n"} | made)
    _git(root, "init", "-q")
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "old")
    for name in (*sources, *config):
        os.utime(root / name, (1000, 1000))
    for name in made:
        os.utime(root / name, (2000, 2000))


def _while(root: Path, name: str, at: int | None, ask: Callable[[], object]) -> bool:
    """Whether `ask` says anything while a file has another time, or is gone with None."""
    path = root / name
    was = path.stat().st_mtime
    if at is None:
        path.rename(path.with_suffix(".away"))
    else:
        os.utime(path, (at, at))
    found = bool(ask())
    if at is None:
        path.with_suffix(".away").rename(path)
    os.utime(path, (was, was))
    return found


def stale(root: Path) -> Table:
    _built_repository(root)
    graph, symbols = read_graph(_NINJA), f"config/{_BUILD}/symbols.txt"

    def objects() -> object:
        return stale_objects(root, _BUILD, graph, _INPUTS)

    def split() -> object:
        return stale_config(root, _BUILD)

    link = BuildLink(root, _BUILD, root / "build/copy")
    _write(root, {"build/copy/build.ninja": _NINJA})
    link.commands(root / "build/out", root / "never-started.exe")
    linked = (root / f"build/out/build/{_BUILD}/{MODULES[-1]}.rsp").read_text(encoding="utf-8").replace("\\", "/")
    faults = {
        "source newer than its object": not _while(root, "src/Black/GJPersistent.cpp", 3000, objects),
        "source newer than an object that is folded": not _while(root, "src/Black/Folded.cpp", 3000, objects),
        "object that was not built": not _while(root, _OBJECTS[0], None, objects),
        "object newer than its fold": not _while(root, _OBJECTS[1], 3000, objects),
        "symbols.txt newer than the split": not _while(root, symbols, 3000, split),
        "build that was never split": not _while(root, f"build/{_BUILD}/config.json", None, split),
        "header newer than an object, and nothing said": not _while(
            root, "src/Black/Any.h", 3000, lambda: newer_headers(root, graph, _INPUTS)),
        "split original in place of a compiled object": "/obj/Black/GJPersistent.o" in linked,
    }
    controls = {
        "objects newer than their sources": objects() is None and split() is None and not newer_headers(root, graph, _INPUTS),
        "split object, as old as the split": not _while(root, _OBJECTS[3], 3000, objects),
        "compiled object that is linked": "/src/Black/GJPersistent.o" in linked,
    }
    late = 1_800_000_000  # when ninja ran the split again: it changed nothing, so config.json is as old as it was
    _write(root, {".ninja_log": f"# ninja log v7\n1\t2\t{(late - 978_296_800) * 10**7}\tbuild/{_BUILD}/config.json\tabc\n"})
    controls["split that ran after the edit"] = not _while(root, symbols, late - 5, split)
    faults["edit after the last split"] = not _while(root, symbols, late + 5, split)
    (root / ".ninja_log").unlink()
    return faults, controls


def copies(root: Path) -> Table:
    """What the link's copy of the project holds. The build was configured before the last commit."""
    name = f"config/{_BUILD}/symbols.txt"
    _write(root, {name: "new\n", "tools/gone.py": ""})
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "new")
    paths, folder = ("configure.py", "tools", "config", "src"), root / "build"
    head, clean = unpack(root, None, folder / "head", paths)
    old, _ = unpack(root, "HEAD~1", folder / "old", paths)
    _write(root, {name: "edited\n", "tools/untracked.py": ""})
    (root / "tools/gone.py").unlink()
    _, edited = unpack(root, None, folder / "edited", paths)
    unpack(root, "HEAD", folder / "commit", paths)

    def text(copy: str) -> str:
        return (folder / copy / name).read_text(encoding="utf-8")

    for build in WINDOWS_BUILDS:  # every split is older than the edit
        _write(root, {f"config/{build}/splits.txt": "edited\n"})
        os.utime(root / f"build/{build}/config.json", (2000, 2000))
    relinked = relink_checkout(root)
    names = {check.name for check in relinked.checks if check.passed is False}
    faults = {
        "project files of the time when the build was configured": text("head") != "new\n",
        "edit that no commit has, left out": text("edited") != "edited\n" or not (folder / "edited/tools/untracked.py").is_file(),
        "deleted file that is still copied": (folder / "edited/tools/gone.py").exists(),
        "edit of the working tree in the copy of a commit": text("commit") != "new\n",
        "stale builds that pass": not {f"{build} is up to date" for build in WINDOWS_BUILDS} <= names or bool(relinked.sha1),
        "gate over stale builds and one good file": LinkGateResult("", {"a": True}, relinked.checks, True).passed,
    }
    controls = {
        "clean checkout": (head, clean) == (_git(root, "rev-parse", "HEAD"), 0),
        "commit by its name": text("old") == "old\n" and old == _git(root, "rev-parse", "HEAD~1"),
        "edited, new and deleted files counted": edited == 3,
        "remedy in the report": all("ninja" in check.detail for check in relinked.checks if check.name in names),
    }
    return faults, controls


# --- variables ---------------------------------------------------------------------------------

_BW1 = LintPolicy(extra_checks=(lint_bw1_data,), wave_checks=(check_wave_members,))
_CPP, _HEADER = "src/Black/Room.cpp", "src/Black/Room.h"
_ROOM = "class Room\n{{\npublic:\n{}    static int Count;\n}};\n"
_ADDRESS = "// BW1W120 0x00c4f1a0\n"
BARE = {
    "variable": "int Count;\n",
    "static with a value": "static int Count = 5;\n",
    "pointer": "char* Name = 0;\n",
    "table": "static int Table[] = { 1, 2 };\n",
    "const float, which has a place": "static const float Step = 0.5f;\n",
    "const table": "const int Table[2] = { 1, 2 };\n",
    "second variable below one address": _ADDRESS + "int Count;\nint Other;\n",
    "variable in a namespace": "namespace\n{\nint Count;\n}\n",
    "extern with a value": "extern int Count = 3;\n",
}
PLACED = {
    "variable with its address": _ADDRESS + "int Count;\n",
    "address with a colon": "// BW1W120: 0x00c4f1a0\nstatic const float Step = 0.5f;\n",
    "extern": "extern int Count;\n",
    "macro": "#define COUNT 5\n",
    "const int that the compiler folds": "static const int kCount = 5;\n",
    "types": "struct Pair;\nstruct Point\n{\n    int x;\n    int y;\n};\nenum Kind\n{\n    One,\n};\ntypedef int Id;\n",
    "function and its locals": "int Get(int k)\n{\n    static int last;\n    int next = k;\n    return last + next;\n}\n",
    "member that its header has the address of": "int Room::Count = 0;\n",
}


def variables(root: Path) -> Table:
    manifest = UnitManifest(frozenset({"black/room.cpp", "black/room.h"}))

    def passes(files: dict[str, str], before: dict[str, str] | None = None, policy: LintPolicy = _BW1) -> bool:
        return all(one.passed for one in lint_change(files, manifest, policy, before).values())

    member = "#include \"Room.h\"\nint Room::Count;\n"
    _write(root, {"src/Black/Globals.h": _ADDRESS + "extern int Count;\nextern int Bare;\n"})
    placed = LintPolicy(extra_checks=(lint_bw1_data,), excuse=placed_in_headers(root))
    faults = {f"no address: {name}": passes({_CPP: text}) for name, text in BARE.items()}
    faults |= {
        "no address, in the header neither": passes({_CPP: member, _HEADER: _ROOM.format("")}),
        "no address, and the header's extern has none": passes({_CPP: "int Bare;\n"}, policy=placed),
        "address taken away": passes({_CPP: "int Count;\n"}, {_CPP: _ADDRESS + "int Count;\n"}),
        "variable added below old ones": passes({_CPP: "int Count;\nint Other;\n"}, {_CPP: "int Count;\n"}),
    }
    controls = {name: passes({_CPP: text}) for name, text in PLACED.items()}
    controls |= {
        "address in the wave's header": passes({_CPP: member, _HEADER: _ROOM.format("    " + _ADDRESS)}),
        "address at the header's extern": passes({_CPP: "int Count;\n"}, policy=placed),
        "old variable in a changed file": passes({_CPP: "int Count;\n" + _NONE}, {_CPP: "int Count;\n"}),
        "header": passes({_HEADER: "extern int Count;\nconst int kCount = 5;\n"}),
    }
    return faults, controls


def run_bw1_gate_plants() -> PlantReport:
    faults, controls = mac_check()
    with short_temp_dir("dp-plants:bw1-gates") as root:
        gate_repository(root)
        parts = [minmax(root), form(root)]
        faults["change in the checkout's files"] = _git(root, "status", "--porcelain").splitlines() != [
            "D src/Black/Gone.cpp", " M src/Black/New.cpp"]
    with short_temp_dir("dp-plants:bw1-stale") as root:
        parts += [stale(root), copies(root)]
    with short_temp_dir("dp-plants:bw1-data") as root:
        parts.append(variables(root))
    for own_faults, own_controls in parts:
        faults, controls = faults | own_faults, controls | own_controls
    return judge_plants(faults, controls)
