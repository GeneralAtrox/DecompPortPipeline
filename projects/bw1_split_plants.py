"""Planted faults and controls for `bw1_split_check.py`: outputs and symbols.txt of splits, without dtk itself.

The fault is that of PR #2314: `CreateSaveGameFiles` shrunk to 0x2B leaves 5 stale bytes at 0x0079726B.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import tarfile
from collections.abc import Callable
from pathlib import Path

from core.sandbox_exec import SandboxExec
from core.stamp import short_temp_dir
from projects.base import AdapterError, GateCheck
from projects.bw1_split_check import (
    BAD_INPUT,
    check_build,
    fill_sandbox,
    is_inherited,
    merge_base,
    problems_of,
    read_pass,
    run,
    sandbox_config,
)
from projects.bw1_split_edits import edits_of
from projects.bw1_split_inputs import changed_builds, lib_objects
from symbols.plant_report import PlantReport, judge_plants

BUILD = "BW1W130"
SYMBOLS = f"config/{BUILD}/symbols.txt"
_CREATE = "?CreateSaveGameFiles@SaveGameRoom@@SAHPAD@Z = .text:0x00797240; // type:function size:0x{}\n"
_COPY = "?CopyTemporarySavePicture@SaveGameRoom@@SAXK@Z = .text:0x00797270; // type:{}\n"
_STALE = "fn_0079726B = .text:0x0079726B; // type:function size:0x5\n"
CLEAN, STALE = _CREATE.format("30") + _COPY.format("function size:0x276"), _CREATE.format("2B") + _COPY.format("function size:0x276")
_CONFIG = f"object_base: orig/{BUILD}\nname: runblack\nobject: ../../build/{BUILD}/pre.exe\nsymbols: {SYMBOLS}\nmodules:\n- object: L.dll\n  name: LHLog\n"
# What configure.py writes: the config with the library objects that this commit names, and how each file is made.
CONFIGURE = '''"""Configures one build."""
import sys
from pathlib import Path

NAMES, build = ["{}"], sys.argv[sys.argv.index("--version") + 1]
folder = Path("build") / build
folder.mkdir(parents=True, exist_ok=True)
rows = "".join(f"- unit: lib/{{name}}.obj\\n  object: build/lib/{{name}}.obj\\n" for name in NAMES)
folder.joinpath("config.yml").write_text(Path(f"config/{{build}}/config.yml").read_text().replace("modules:", "lib_objects:\\n" + rows + "modules:"))
edges = "".join(f"build build/lib/{{name}}.obj: copy_lib orig/libs/{{name}}.lib\\n" for name in NAMES)
Path("build.ninja").write_text(edges + f"build build/{{build}}/pre.exe: predtk orig/{{build}}/game.exe\\n")
'''
_PATCH = "import shutil, sys\nshutil.copyfile(sys.argv[1], sys.argv[2])\n"
_GENERATED = _CONFIG.replace("modules:", "lib_objects:\n- unit: lib/a.obj\n  object: build/lib/a.obj\nmodules:") + (
    "  lib_objects:\n  - unit: lib/b.obj\n    object: build/lib/b.obj\n")


def output(found: int = 0, wrote: bool = False, module: str = "runblack") -> str:
    """What dtk 0.0.39 prints, without what does not matter here."""
    text = " INFO Loading and analyzing COFF/PE binary\n"
    text += f" INFO {module}: x86 analysis: {found} functions discovered, 85799 rel32 relocations added, 145840 abs32 candidates collected\n"
    text += f" INFO Writing updated config\\{BUILD}\\symbols.txt\n" if wrote else ""
    return text + " INFO LHLog: x86 analysis: 0 functions discovered, 1648 rel32 relocations added\n INFO Splitting completed in 6.738s\n"


def like_dtk(sandbox: Path) -> str:
    """A pass that takes the stale bytes for code and never settles, but leaves a clean file alone."""
    file = sandbox / SYMBOLS
    old = file.read_text(encoding="utf-8")
    new = old
    if "size:0x2B" in old:
        new = old.replace(_STALE, "") if _STALE in old else old.replace(_COPY.format("function size:0x276"), _STALE + _COPY.format("function size:0x276"))
    if "late" in old:  # it settles, but only in the pass after the one that found it
        new = new.replace("late1", "done").replace("late2", "late1")
    file.write_text(new, encoding="utf-8", newline="\n")
    return output(2 if "size:0x2B" in old else 0, new != old)


def tells(first: str, second: str, before: str = CLEAN, after: str = CLEAN) -> bool:
    """Whether two passes with these outputs show an idempotent split; the second one takes `before` to `after`."""
    old, new = ({"symbols.txt": text.encode()} for text in (before, after))
    return not problems_of([read_pass(first, old, old), read_pass(second, old, new)])


_LIST, _SPLITS = "A\nB\nC\nD\n", "s1\n\ns2\n\ns3\n"
# A pass that adds a section to u1 and drops the unit u2, over the base's splits.txt and over one with a unit more.
_DROP = {"splits.txt": "u1:\n  .text a\n  .rdata r\n\nu3:\n"}, {"splits.txt": "u1:\n  .text a\n\nu2:\n  .text b\n\nu3:\n"}
_DROP_PR = ({"splits.txt": "u1:\n  .text a\n  .rdata r\n\nu_mid:\n  .text m\n\nu3:\n"},
            {"splits.txt": "u1:\n  .text a\n\nu_mid:\n  .text m\n\nu2:\n  .text b\n\nu3:\n"})
_LATE = {"s.txt": "A2\nB\nC\nD\n"}  # what the second pass of the merge base makes of `_LIST`: A -> A2


def excuses(change: dict[str, str], base: dict[str, str] = _LATE, before: dict[str, str] | None = None, wrote: bool = True,
            base_before: dict[str, str] | None = None, found: int = 0) -> bool:
    """Whether the base's second pass excuses the change's. Both name the files that the pass changed, and what to.
    `found` are the functions that only the change's discovers."""
    def passes(files: dict[str, str], own: dict[str, str], found: int = 0) -> list:
        old = {name: text.encode() for name, text in ({"s.txt": _LIST, "splits.txt": _SPLITS} | own).items()}
        new = old | {name: text.encode() for name, text in files.items()}
        return [read_pass(output(), old, old), read_pass(output(found, wrote), old, new)]

    return is_inherited(passes(change, before or {}, found), passes(base, base_before or {}))


def _kind(before: bytes, after: bytes) -> str:
    return edits_of(before, after).kind


def coupled() -> tuple[dict[str, bool], dict[str, bool]]:
    """Edits that share a line or a neighbour with one of the base, and blank lines that many places have."""
    tail = {"splits.txt": "s1\n\ns2\n\nPrUnit.cpp:\n  .text 2\n"}
    unit = {"splits.txt": "u1:\n  .text a\n\nPr:\n  .text p\n\nu3:\n"}
    section = {"splits.txt": "u1:\n  .text a\n  .rdata r\n\nu3:\n"}, {"splits.txt": "u1:\n  .text a\n\nu3:\n"}
    faults = {
        "A and A2, where the base has A2 for A": excuses({"s.txt": "A\nA2\nB\nC\nD\n"}),
        "A2 above A, where the base has A2 for A": excuses({"s.txt": "A2\nA\nB\nC\nD\n"}),
        "A gone, where the base has A2 for it": excuses({"s.txt": "B\nC\nD\n"}),
        "one of two replaced lines gone": excuses({"s.txt": "A2\nC\nD\n"}, {"s.txt": "A2\nB2\nC\nD\n"}),
        "A2 for A, where the base only adds A2": excuses(_LATE, {"s.txt": "A\nA2\nB\nC\nD\n"}),
        "A2 for A, where the base only drops A": excuses(_LATE, {"s.txt": "B\nC\nD\n"}),
        "a blank line at the end, where the base adds a unit": excuses(
            {"splits.txt": tail["splits.txt"] + "\n"}, {"splits.txt": "s1\n\ns2\n\nBaseUnit.cpp:\n  .text 1\n"}, tail),
        "a blank line at the end, where the base adds one below another unit": excuses(
            {"splits.txt": tail["splits.txt"] + "\n"}, {"splits.txt": _SPLITS + "\n"}, tail),
        "the base's new end, below other lines": excuses({"s.txt": "O1\nO2\nN\n"}, {"s.txt": _LIST + "N\n"}, {"s.txt": "O1\nO2\n"}),
        "the base's new start, above other lines": excuses({"s.txt": "A2\nO1\nO2\n"}, before={"s.txt": "O1\nO2\n"}),
        "the base's added start, above other lines": excuses({"s.txt": "N\nO1\nO2\n"}, {"s.txt": "N\n" + _LIST}, {"s.txt": "O1\nO2\n"}),
        "the base's edit of the start, above other lines": excuses({"s.txt": "A2\nO1\n"}, before={"s.txt": "A\nO1\n"}),
        "the base's new line among lines of the change": excuses(
            {"s.txt": "A\nX\nN\nY\nB\nC\nD\n"}, {"s.txt": "A\nN\nB\nC\nD\n"}, {"s.txt": "A\nX\nY\nB\nC\nD\n"}),
        "the base's new section in a unit of the change": excuses(
            {"splits.txt": "u1:\n  .text a\n\nPr:\n  .text p\n  .rdata r\n\nu3:\n"}, section[0], unit, base_before=section[1]),
        "the head of the base's new unit alone": excuses(
            {"splits.txt": "s1\n\nN:\ns2\n\ns3\n"}, {"splits.txt": "s1\n\nN:\n  .text n\n\ns2\n\ns3\n"}),
        "the base's new line below a blank one": excuses({"splits.txt": "s1\n\nN\ns2\n\ns3\n"}, {"splits.txt": "s1\nN\n\ns2\n\ns3\n"}),
        "an empty file, where the base makes a full one": excuses({"new.txt": ""}, {"new.txt": "N\n"}),
        "swapped units that share a blank line's bytes": _kind(b"u1:\n  a\n\nu2:\n  b\n\n", b"u2:\n  b\n\nu1:\n  a\n\n") != "reordered",
        "a line moved past a blank one and another": _kind(b"A\n\nB\nC\n", b"\nB\nA\nC\n") != "reordered",
        "a blank line that moved": _kind(b"\nA\n", b"A\n\n") != "reordered",
    }
    controls = {
        "a new line above a blank one, and a unit less": excuses(_DROP_PR[0], _DROP[0], _DROP_PR[1], base_before=_DROP[1]),
        "the same passes on both sides": excuses(_DROP_PR[0], _DROP_PR[0], _DROP_PR[1], base_before=_DROP_PR[1]),
        "a blank line less below, a line more above": _kind(b"\ns1\n\n", b"s0\n\ns1\n") == "edited",
        "a unit less at one place, a unit more at another": _kind(b"a:\n\nb:\n\nc:\n", b"a:\n\nc:\n\nd:\n") == "edited",
        "the base's new section above a unit of the change": excuses(
            {"splits.txt": "u1:\n  .text a\n  .rdata r\n\nPr:\n  .text p\n\nu3:\n"}, section[0], unit, base_before=section[1]),
        "the base's new end, below its last line": excuses({"s.txt": "X\n" + _LIST + "N\n"}, {"s.txt": _LIST + "N\n"}, {"s.txt": "X\n" + _LIST}),
        "a whole file that both replace": excuses({"s.txt": "Z\n"}, {"s.txt": "Z\n"}),
        "bytes that are no UTF-8": edits_of(b"\xff\n\xfe\n", b"\xff\n\x80\n").is_part_of(edits_of(b"\xff\n\xfe\n", b"\xff\n\x80\n")),
    }
    return faults, controls


def inheritance() -> tuple[dict[str, bool], dict[str, bool]]:
    swapped = "s2\n\ns1\n\ns3\n"
    faults = {
        "splits.txt swapped and s.txt reordered beside the base's own edit": excuses({"s.txt": "A2\nC\nB\nD\n", "splits.txt": swapped}),
        "s.txt reordered beside the base's own edit": excuses({"s.txt": "A2\nC\nB\nD\n"}),
        "splits.txt swapped beside the base's own edit": excuses({**_LATE, "splits.txt": swapped}),
        "splits.txt swapped, which dtk keeps quiet about": excuses({**_LATE, "splits.txt": swapped}, wrote=False),
        "other line endings beside the base's own edit": excuses({"s.txt": "A2\r\nB\r\nC\r\nD\r\n"}),
        "one other line ending": excuses({"s.txt": "A2\nB\nC\r\nD\n"}),
        "other line endings in splits.txt": excuses({**_LATE, "splits.txt": _SPLITS.replace("\n", "\r\n")}),
        "the last line without its end": excuses({"s.txt": "A2\nB\nC\nD"}),
        "a blank line more": excuses({**_LATE, "splits.txt": _SPLITS + "\n"}),
        "the base's line at another place": excuses({"s.txt": "B\nA2\nC\nD\n"}),
        "the base's edit in another file": excuses({"splits.txt": "A2\ns2\n\ns3\n"}, before={"splits.txt": "A\ns2\n\ns3\n"}),
        "the base's edit twice": excuses({"s.txt": "A2\nB\nC\nA2\nB\n"}, before={"s.txt": "A\nB\nC\nA\nB\n"}),
        "the base's new lines in another order": excuses({"s.txt": "A\nY\nX\nB\nC\nD\n"}, {"s.txt": "A\nX\nY\nB\nC\nD\n"}),
        "a new empty file": excuses({**_LATE, "new.txt": ""}),
        "functions discovered and a line of its own beside the base's edit": excuses({"s.txt": "A2\nX\nB\nC\nD\n"}, found=2),
        "the order that the base changes too": excuses({"s.txt": "A2\nC\nB\nD\n"}, {"s.txt": "A2\nC\nB\nD\n"}),
    }
    controls = {
        "the base's own edit": excuses(_LATE),
        "the base's own edit, and functions discovered that nothing writes": excuses(_LATE, found=2),
        "the base's own edit beside a line of the change": excuses({"s.txt": "A2\nX\nB\nC\nD\n"}, before={"s.txt": "A\nX\nB\nC\nD\n"}),
        "one of the base's two new lines": excuses({"s.txt": "A\nY\nB\nC\nD\n"}, {"s.txt": "A\nX\nY\nB\nC\nD\n"}),
        "two edits of the base with a line of the change between": excuses(
            {"s.txt": "A2\nX\nB2\nC\nD\n"}, {"s.txt": "A2\nB2\nC\nD\n"}, {"s.txt": "A\nX\nB\nC\nD\n"}),
        "nothing, where the base edits": excuses({}, wrote=False),
    }
    return faults, controls


def _is_refused(call: Callable[[], object]) -> bool:
    try:
        call()
    except AdapterError:
        return True
    except (OSError, tarfile.TarError):  # git took the option and gave no archive
        return False
    return False


def options(repo: Path, commit: str) -> dict[str, bool]:
    """Options where a revision belongs. Those with --output would make git write the file, wherever it stands."""
    evil = repo / "build/written-by-git"
    calls = {}
    for flag in (f"--output={evil}", "--fork-point", "-h", "^HEAD", ""):
        calls |= {
            f"check_build(ref={flag[:9]!r})": lambda flag=flag: check_build(repo, BUILD, flag, like_dtk),
            f"check_build(base={flag[:9]!r})": lambda flag=flag: check_build(repo, BUILD, commit, like_dtk, flag),
            f"fill_sandbox(ref={flag[:9]!r})": lambda flag=flag: fill_sandbox(repo / "build/sandbox", repo, BUILD, flag),
            f"changed_builds(old={flag[:9]!r})": lambda flag=flag: changed_builds(repo, flag),
            f"changed_builds(ref={flag[:9]!r})": lambda flag=flag: changed_builds(repo, commit, flag),
            f"merge_base(base={flag[:9]!r})": lambda flag=flag: merge_base(repo, flag),
            f"merge_base(ref={flag[:9]!r})": lambda flag=flag: merge_base(repo, commit, flag),
        }
    found = {name: not _is_refused(call) for name, call in calls.items()}
    for flag, value in (("base", "--fork-point"), ("base", f"--output={evil}"), ("ref", f"--output={evil}"), ("base", ""), ("ref", "")):
        args = argparse.Namespace(repo=str(repo), build=[BUILD], json=False, **{"base": None, "ref": None, flag: value})
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            found[f"bw1-split --{flag}={value[:9]}"] = run(args) != BAD_INPUT
    return found | {"a file that git wrote for an option": evil.exists()}


def _git(repo: Path, *words: str) -> str:
    who = ["-c", "user.name=plant", "-c", "user.email=plant@invalid", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false"]
    done = SandboxExec.run(["git", *who, *words], cwd=repo, capture_output=True, timeout=60, check=True)
    return done.stdout.decode().strip()


def split_repository(repo: Path) -> dict[str, str]:
    """A checkout with a commit for each symbols.txt: {name: commit}. The working tree has the stale one. The library
    object is b.obj in the first commit and a.obj after it. The host's build/ was configured for neither."""
    texts = {"clean": CLEAN, "settles": CLEAN + "late1 = .text:0x1;\n", "late": CLEAN + "late2 = .text:0x1;\n",
             "late too": CLEAN + "late2 = .text:0x1;\nNew = .text:0x2;\n", "late and stale": STALE + "late2 = .text:0x1;\n", "stale": STALE}
    host = _GENERATED.replace("lib/a.obj", "lib/host.obj")
    originals = {f"orig/{BUILD}/game.exe": "never started", "orig/libs/a.lib": "a", "orig/libs/b.lib": "b"}
    for name, text in {
        f"config/{BUILD}/config.yml": _CONFIG, ".gitignore": "build/\norig/\n", f"build/{BUILD}/config.yml": host,
        "tools/pre_dtk_patch.py": _PATCH, **originals}.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text, encoding="utf-8", newline="\n")
    _git(repo, "init", "-q")
    commits = {}
    for name, text in texts.items():
        (repo / SYMBOLS).write_text(text, encoding="utf-8", newline="\n")
        (repo / "configure.py").write_text(CONFIGURE.format("a" if commits else "b"), encoding="utf-8", newline="\n")
        _git(repo, "add", ".")
        _git(repo, "commit", "-q", "-m", name)
        commits[name] = _git(repo, "rev-parse", "HEAD")
    return commits


def _of_the_commit(repo: Path, commits: dict[str, str]) -> tuple[dict[str, bool], dict[str, bool]]:
    """What dtk is given: the library objects of the commit that is checked, and not those of the host's last build."""
    def given(ref: str | None) -> tuple[bool | None, str, list[str]]:
        texts, held = [], []

        def split(sandbox: Path) -> str:
            texts.append((sandbox / "split.yml").read_text(encoding="utf-8"))
            held.extend(Path(line.split(": ", 1)[1]).read_text(encoding="utf-8") for line in texts[-1].splitlines()
                        if line.strip().startswith("object: ") and line.endswith((".obj", ".exe")))
            return like_dtk(sandbox)

        return check_build(repo, BUILD, commits[ref] if ref else None, split).passed, "".join(texts), held

    first, later = given("clean"), given("settles")
    (repo / f"build/{BUILD}/config.yml").unlink()
    without = given("clean")
    (repo / "configure.py").write_text(CONFIGURE.format("b"), encoding="utf-8", newline="\n")
    tree = given(None)
    (repo / "configure.py").write_text("raise SystemExit('broken')\n", encoding="utf-8", newline="\n")
    broken = check_build(repo, BUILD, None, like_dtk)
    (repo / "configure.py").write_text(CONFIGURE.format("a"), encoding="utf-8", newline="\n")
    faults = {
        "the library objects of the host's build": any("host.obj" in text for _, text, _ in (first, later, without)),
        "the library objects of another commit": "lib/b.obj" not in first[1] or "lib/a.obj" in first[1] or "lib/b.obj" in later[1],
        "a configure.py that fails, and a verdict": broken.passed is not None,
        "an original that is not here, and a verdict": check_build(repo, "BW1W100", None, like_dtk).passed is not None,
    }
    controls = {
        "a checkout that never ran configure.py": without[0] is True,
        "the working tree's own configure.py": "lib/b.obj" in tree[1],
        "objects and program made from the originals": sorted(set(first[2])) == ["b", "never started"],
    }
    return faults, controls


def _checked(repo: Path, commits: dict[str, str]) -> tuple[dict[str, bool], dict[str, bool]]:
    def check(ref: str | None, base: str | None = None, split: Callable[[Path], str] = like_dtk) -> GateCheck:
        return check_build(repo, BUILD, commits[ref] if ref else None, split, commits[base] if base else None)

    def silent(_: Path) -> str:
        return ""

    faults = {
        "stale padding in a commit": check("stale").passed,
        "stale padding in the working tree": check(None).passed,
        "a split that settles one pass late": check("late").passed,
        "stale padding, against a clean base": check("stale", "clean").passed,
        "stale padding, against a base that settles late": check("late and stale", "late").passed,
        "a late split, against a clean base": check("late", "clean").passed,
        "a dtk that prints nothing": check("clean", split=silent).passed,
        "stale padding that the check wrote into the checkout": (repo / SYMBOLS).read_text(encoding="utf-8") != STALE,
        "a change in the checkout's index or files": bool(_git(repo, "status", "--porcelain")),
    }
    controls = {
        "a clean commit beside a stale working tree": check("clean").passed,
        "only the first pass writes": check("settles").passed,
        "late as its base is": check("late too", "late").passed,
    }
    return {name: passed is not False for name, passed in faults.items()}, {name: passed is True for name, passed in controls.items()}


def run_bw1_split_plants() -> PlantReport:
    done = output()
    faults = {
        "functions discovered and written in the second pass": tells(output(14, True), output(2, True)),
        "functions discovered in the second pass, and changed bytes that dtk keeps quiet about": tells(done, output(2), STALE, STALE + _STALE),
        "functions discovered in a second pass that broke off": tells(done, output(2).replace("Splitting completed", "Splitting")),
        "`Writing updated` in the second pass": tells(done, output(wrote=True)),
        "coloured output": tells(done, output(wrote=True).replace("Writing", "\x1b[32mWriting\x1b[0m").replace("0 functions", "\x1b[1m3\x1b[0m functions")),
        "changed bytes that dtk keeps quiet about": tells(done, done, STALE, STALE + _STALE),
        "a changed line ending": tells(done, done, CLEAN, CLEAN.replace("\n", "\r\n")),
        "lines in another order": tells(done, done, "a\nb\n", "b\na\n"),
        "a second pass that broke off": tells(done, done.replace("Splitting completed", "Splitting")),
        "a first pass without an analysis": tells("Splitting completed", done),
        "one pass alone": not problems_of([read_pass(done, {}, {})]),
    }
    moved = sandbox_config(_CONFIG, lib_objects(_GENERATED), Path("C:/checkout"))
    controls = {
        "nothing discovered, nothing written": tells(done, done),
        "the first pass tidies up": tells(output(14, True), done),
        "functions discovered in the second pass, nothing written": tells(output(14, True), output(2)),
        "one function discovered in a DLL, nothing written": tells(done, output(1, module="LHAudio")),
        "the library objects of the program and of a DLL": lib_objects(_GENERATED) == {
            None: [("lib/a.obj", "build/lib/a.obj")], "LHLog": [("lib/b.obj", "build/lib/b.obj")]},
        "only symbols and splits stay relative": moved.count("/checkout/") == 4 and f"\nsymbols: {SYMBOLS}\n" in moved,
    }
    with short_temp_dir("dp-plants:bw1-split") as repo:
        commits = split_repository(repo)
        more_faults, more_controls = _checked(repo, commits)
        more_faults |= options(repo, commits["stale"])
        own_faults, own_controls = _of_the_commit(repo, commits)
        more_faults, more_controls = more_faults | own_faults, more_controls | own_controls
        more_controls["the build whose config changed"] = changed_builds(repo, commits["settles"], commits["stale"]) == (BUILD,)
    for own_faults, own_controls in (inheritance(), coupled()):
        faults, controls = faults | own_faults, controls | own_controls
    return judge_plants(faults | more_faults, controls | more_controls)
