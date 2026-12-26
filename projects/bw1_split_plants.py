"""Planted faults and controls for `bw1_split_check.py`: outputs and symbols.txt of splits, without dtk itself.

The fault is that of PR #2314: `CreateSaveGameFiles` shrunk to 0x2B leaves 5 stale bytes at 0x0079726B.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import subprocess
import tarfile
from collections.abc import Callable
from pathlib import Path

from core.stamp import short_temp_dir
from projects.base import AdapterError, GateCheck
from projects.bw1_split_check import (
    BAD_INPUT,
    changed_builds,
    check_build,
    fill_sandbox,
    is_inherited,
    lib_objects,
    merge_base,
    problems_of,
    read_pass,
    run,
    sandbox_config,
)
from symbols.plant_report import PlantReport, judge_plants

BUILD = "BW1W130"
SYMBOLS = f"config/{BUILD}/symbols.txt"
_CREATE = "?CreateSaveGameFiles@SaveGameRoom@@SAHPAD@Z = .text:0x00797240; // type:function size:0x{}\n"
_COPY = "?CopyTemporarySavePicture@SaveGameRoom@@SAXK@Z = .text:0x00797270; // type:{}\n"
_STALE = "fn_0079726B = .text:0x0079726B; // type:function size:0x5\n"
CLEAN, STALE = _CREATE.format("30") + _COPY.format("function size:0x276"), _CREATE.format("2B") + _COPY.format("function size:0x276")
_CONFIG = f"object_base: orig/{BUILD}\nname: runblack\nobject: ../../build/{BUILD}/pre.exe\nsymbols: {SYMBOLS}\nmodules:\n- object: L.dll\n  name: LHLog\n"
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
_LATE = {"s.txt": "A2\nB\nC\nD\n"}  # what the second pass of the merge base makes of `_LIST`: A -> A2


def excuses(change: dict[str, str], base: dict[str, str] = _LATE, before: dict[str, str] | None = None, wrote: bool = True) -> bool:
    """Whether the base's second pass excuses the change's. Both name the files that the pass changed, and what to."""
    def passes(files: dict[str, str], own: dict[str, str]) -> list:
        old = {name: text.encode() for name, text in ({"s.txt": _LIST, "splits.txt": _SPLITS} | own).items()}
        new = old | {name: text.encode() for name, text in files.items()}
        return [read_pass(output(), old, old), read_pass(output(wrote=wrote), old, new)]

    return is_inherited(passes(change, before or {}), passes(base, {}))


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
        "the order that the base changes too": excuses({"s.txt": "A2\nC\nB\nD\n"}, {"s.txt": "A2\nC\nB\nD\n"}),
    }
    controls = {
        "the base's own edit": excuses(_LATE),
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
    done = subprocess.run(["git", *who, *words], cwd=repo, capture_output=True, timeout=60, check=True, shell=False)
    return done.stdout.decode().strip()


def split_repository(repo: Path) -> dict[str, str]:
    """A checkout with a commit for each symbols.txt: {name: commit}. The working tree has the stale one."""
    texts = {"clean": CLEAN, "settles": CLEAN + "late1 = .text:0x1;\n", "late": CLEAN + "late2 = .text:0x1;\n",
             "late too": CLEAN + "late2 = .text:0x1;\nNew = .text:0x2;\n", "late and stale": STALE + "late2 = .text:0x1;\n", "stale": STALE}
    for name, text in {f"config/{BUILD}/config.yml": _CONFIG, ".gitignore": "build/\n", f"build/{BUILD}/config.yml": _GENERATED}.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text, encoding="utf-8", newline="\n")
    _git(repo, "init", "-q")
    commits = {}
    for name, text in texts.items():
        (repo / SYMBOLS).write_text(text, encoding="utf-8", newline="\n")
        _git(repo, "add", ".")
        _git(repo, "commit", "-q", "-m", name)
        commits[name] = _git(repo, "rev-parse", "HEAD")
    return commits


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
        "functions discovered in the second pass": tells(output(14, True), output(2)),
        "one function discovered in a DLL": tells(done, output(1, module="LHAudio")),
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
        "the library objects of the program and of a DLL": lib_objects(_GENERATED) == {
            None: [("lib/a.obj", "build/lib/a.obj")], "LHLog": [("lib/b.obj", "build/lib/b.obj")]},
        "only symbols and splits stay relative": moved.count("/checkout/") == 4 and f"\nsymbols: {SYMBOLS}\n" in moved,
    }
    with short_temp_dir("dp-plants:bw1-split") as repo:
        commits = split_repository(repo)
        more_faults, more_controls = _checked(repo, commits)
        more_faults |= options(repo, commits["stale"])
        more_controls["the build whose config changed"] = changed_builds(repo, commits["clean"], commits["stale"]) == (BUILD,)
    own_faults, own_controls = inheritance()
    return judge_plants(faults | more_faults | own_faults, controls | more_controls | own_controls)
