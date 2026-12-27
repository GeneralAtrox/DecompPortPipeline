"""Planted faults and controls for what `dp.py bw1-split` does around dtk: whose symbols a change may edit, where a worktree
without build/ and orig/ finds them, and which passes are not run again. The checkouts are made up; dtk does not run."""
from __future__ import annotations

import argparse
import contextlib
import gzip
import io
import json
import os
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from core.stamp import short_temp_dir
from projects.bw1.change import Change
from projects.bw1.split_cache import cache_folder, read_entry, write_entry
from projects.bw1.split_check import check_build, run, split_passes
from projects.bw1.split_inputs import DTK, first_with, lib_objects
from projects.bw1.split_plants import BUILD, CONFIGURE, SYMBOLS, _git, like_dtk, split_repository
from projects.bw1.split_scope import scope_checks

type Table = tuple[dict[str, bool], dict[str, bool]]
type Edits = dict[str, tuple[str, str]]


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8", newline="\n")


# --- whose symbols ------------------------------------------------------------------------------

_ROOM, _HALL, _FAR = "Black/Room.cpp", "Black/Hall.cpp", "Black/Far.cpp"
_IN_ROOM = "?Get@Room@@QAEHXZ = .text:0x00000210; // type:function size:0x10\n"
_IN_HALL = "?Hold@Hall@@QAEXH@Z = .text:0x00000120; // type:function size:0x20\n"
_IN_FAR = "?Go@Far@@QAEXPAVTown@@@Z = .text:0x00000320; // type:function size:0x20\n"
_LABEL = "lbl_00000360 = .rdata:0x00000360; // type:object size:0x4\n"
_SPLITS = "Sections:\n\t.text type:code\n\n" + "\n".join(
    f"{unit}:\n\t.text start:0x{at:08X} end:0x{at + 0x100:08X}\n" for unit, at in ((_HALL, 0x100), (_ROOM, 0x200), (_FAR, 0x300)))
_UNITS = 'libs = [{"lib": "Black", "objects": [\n' + "".join(f'    Object(NonMatching, "{unit}"),\n' for unit in (_HALL, _ROOM, _FAR)) + "]}]\n"
_LOG = f"config/{BUILD}/LHLog"
_FILES = {
    "configure.py": _UNITS, ".gitignore": "build/\norig/\n", f"config/{BUILD}/splits.txt": _SPLITS, SYMBOLS: _IN_HALL + _IN_ROOM + _IN_FAR + _LABEL,
    f"{_LOG}/splits.txt": _SPLITS.replace("Black/", "LHLog/"), f"{_LOG}/symbols.txt": _LABEL, "tools/lint.py": "",
    f"src/{_ROOM}": "int Room::Get()\n{\n    return 1;\n}\n", f"src/{_HALL}": "", f"src/{_FAR}": "",
    "src/Black/ROOM.h": "class HelpWidget { public: void Ping(); };\n",
}
_WORK: Edits = {f"src/{_ROOM}": ("return 1;", "return 2;")}
_CALLS: Edits = {f"src/{_ROOM}": ("return 1;", "Hall::Hold(1);\n    return 2;")}
_MOVED = "?Late@Later@@QAEXXZ"
_END = "lbl_000002F0 = .text:0x000002F0; // type:object size:0x10\n"
_NEXT = "lbl_00000300 = .text:0x00000300; // type:object size:0x10\n"
_LAST = "lbl_00000310 = .text:0x00000310; // type:object size:0x10\n"


def _rows(old: str, new: str) -> Edits:
    return {SYMBOLS: (old, new)}


# What the change edits beside the source of Room.cpp. None of it has to do with that.
_STRAY: dict[str, Edits] = {
    "zero-width label at the next unit's start": _rows(_IN_ROOM, _IN_ROOM + _END + _NEXT.replace("0x10", "0x0")),
    "zero-width label inside a resized span": _rows(_IN_ROOM, _IN_ROOM + _END.replace("0x10", "0x18") + _NEXT.replace("0x10", "0x0")),
    "label that dtk made up": _rows(_LABEL, _LABEL + "lbl_00000370 = .rdata:0x00000370; // type:object size:0x4\n"),
    "label that is gone": _rows(_LABEL, ""),
    "function that dtk found": _rows(_LABEL, "fn_00000340 = .text:0x00000340; // type:function size:0x8\n" + _LABEL),
    "name that the compiler counts": _rows(_LABEL, _LABEL + "_$E12 = .text:0x00000380; // type:function size:0x5\n"),
    "function that the change does not speak of": _rows("?Go@Far@@QAEXPAVTown@@@Z", "?Run@Far@@QAEXPAVTown@@@Z"),
    "other size of such a function": _rows(_IN_FAR, _IN_FAR.replace("size:0x20", "size:0x24")),
    "folded copy that gets another name too": _rows(_IN_FAR, "?Run@Far@@QAEXXZ = .text:0x00000320; // type:function size:0x20 comdat\n"),
    "literal in place of a name": _rows(_IN_FAR, "??_C@_03ABCD@abc?$AA@ = .text:0x00000320; // type:object size:0x4\n"),
    "label of a DLL's unit": {f"{_LOG}/symbols.txt": (_LABEL, _LABEL.replace("360", "364"))},
}  # fmt: skip
_OWN: dict[str, Edits] = {
    "last bytes of a claimed unit": _rows(_IN_ROOM, _IN_ROOM + _END),
    "zero-width label at the claimed start": _rows(_IN_ROOM, "lbl_00000200 = .text:0x00000200; // size:0x0\n" + _IN_ROOM),
    "symbol of its own unit": _rows(_IN_ROOM, _IN_ROOM + "lbl_00000230 = .text:0x00000230; // type:object size:0x4\n"),
    "folded copy": _rows(_IN_FAR, _IN_FAR.replace("0x20\n", "0x20 scope:global comdat\n")),
    "alignment": _rows(_IN_FAR, _IN_FAR.replace("0x20\n", "0x20 align:4\n")),
    "one more name of a folded function": _rows(_IN_FAR, _IN_FAR + "?Set@Yard@@QAEXH@Z = .text:0x00000320; // type:function size:0x20 alias\n"),
    "string by its value": _rows("lbl_00000360 =", "??_C@_03ABCD@abc?$AA@ ="),
    "constant by its value": _rows("lbl_00000360 =", "__real@4@3fff8000000000000000 ="),
    "place that no unit has": _rows(_LABEL, _LABEL + "lbl_00000900 = .data:0x00000900; // type:object size:0x4\n"),
    "rows in another order": _rows(_IN_HALL + _IN_ROOM, _IN_ROOM + _IN_HALL),
}  # fmt: skip


def _scope(root: Path) -> Table:
    _write(root, _FILES)
    _git(root, "init", "-q")
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "start")
    base = _git(root, "rev-parse", "HEAD")

    @contextlib.contextmanager
    def changed(edits: Edits, is_committed: bool, start: str = base):
        _git(root, "reset", "-q", "--hard", start)
        for name, (old, new) in edits.items():
            text = (root / name).read_text(encoding="utf-8")
            if old not in text:
                raise ValueError(f"{name} has no {old!r}")
            _write(root, {name: text.replace(old, new, 1) if old else new})
        try:
            if is_committed:
                _git(root, "commit", "-q", "--allow-empty", "-a", "-m", "change")
            yield _git(root, "rev-parse", "HEAD") if is_committed else None
        finally:
            _git(root, "reset", "-q", "--hard", base)

    def judged(edits: Edits, is_committed: bool = True, start: str = base) -> tuple[list[bool | None], str]:
        with changed(edits, is_committed, start) as ref:
            checks = scope_checks(Change(root, start, ref), (BUILD,))
        return [one.passed for one in checks], " ".join(one.detail for one in checks)

    def exit_code(edits: Edits) -> int:
        with changed(edits, True) as ref, contextlib.redirect_stdout(io.StringIO()):
            return run(argparse.Namespace(repo=str(root), build=None, base=base, ref=ref, json=False))

    stray = _STRAY["label that dtk made up"]
    flip: Edits = {"configure.py": (f'NonMatching, "{_ROOM}"', f'Matching, "{_ROOM}"')}
    ping = "?Ping@HelpWidget@@QAEXXZ = .text:0x00000380; // type:function size:0x10\n"
    label = _LABEL + "lbl_00000370 = .rdata:0x00000370; // type:object size:0x4\n"
    beside = _rows(_IN_ROOM + _IN_FAR + _LABEL, _IN_ROOM.replace("0x10", "0x14") + _IN_FAR + label)
    _, told = judged(_WORK | beside)
    adjacent, detail = judged(_WORK | _rows(_IN_ROOM, _IN_ROOM + _END + _NEXT + _LAST))
    chain = _END.replace("0x10", "0x18") + _NEXT.replace("0x10", "0x18") + _LAST
    overlap, tail = judged(_WORK | _rows(_IN_ROOM, _IN_ROOM + chain))
    faults = {f"stray edit: {name}": judged(_WORK | edits)[0] != [False] for name, edits in _STRAY.items()}
    faults |= {
        "contiguous edits in the next unit": adjacent != [False] or not all(name in detail for name in ("lbl_00000300", "lbl_00000310")),
        "indirect overlap through an unclaimed edit": overlap != [False] or "lbl_00000310" not in tail,
        "stray edit in the working tree": judged(_WORK | stray, False)[0] != [False],
        "stray edit beside a unit that now matches": judged(flip | stray)[0] != [False],
        "method absent from mixed-case header": judged(flip | _rows(_LABEL, _LABEL + ping.replace("Ping", "Drop")))[0] != [False],
        "stray edit that is not told, or an own one that is": "+lbl_00000370" not in told or _FAR not in told or "Get@Room" in told,
        "exit code of the command for a stray edit": exit_code(_WORK | stray) != 1,
        "function of a class that the change names, by another name": judged(_CALLS | _rows("?Hold@Hall@@", "?Drop@Hall@@"))[0] == [False],
    }
    # A name that Far.cpp has at the start, and that Room.cpp takes.
    with changed(_rows("?Go@Far@@QAEXPAVTown@@@Z", _MOVED), True) as start:
        pass
    far = "?Go@Far@@QAEXPAVTown@@@Z"
    taken = _rows(_IN_ROOM + _IN_FAR.replace(far, _MOVED), _IN_ROOM.replace("?Get@Room@@QAEHXZ", _MOVED) + _IN_FAR.replace(far, "fn_00000320"))
    typed: Edits = {f"src/{_ROOM}": ("return 1;", "Town town;\n    return 2;")}
    controls = {f"edit of the change: {name}": judged(_WORK | edits)[0] == [True] for name, edits in _OWN.items()}
    controls |= {
        "method declared only in mixed-case header": judged(flip | _rows(_LABEL, _LABEL + ping))[0] == [True],
        "edit of the change: name that dtk keeps once": judged(_WORK | taken, start=start)[0] == [True],
        "edit of the change: function that its source calls": judged(_CALLS | _rows("0x20\n", "0x28\n"))[0] == [True],
        "edit of the change: signature with its class": judged(typed | _rows("PAVTown", "PAUTown"))[0] == [True],
        "edit of the change: room for such an edit": judged(_CALLS | _rows(
            _IN_HALL, _IN_HALL.replace("0x20\n", "0x18\n") + "lbl_00000138 = .text:0x00000138; // type:object size:0x8\n"))[0] == [True],
        "symbols alone": judged(stray)[0] == [],
        "symbols and a tool": judged(stray | {"tools/lint.py": ("", "print()\n")})[0] == [],
        "unit without symbols": judged(_WORK)[0] == [],
        "exit code of the command without a stray edit, and without dtk": exit_code(_WORK | _OWN["folded copy"]) == 4,
    }
    return faults, controls


# --- the worktree -------------------------------------------------------------------------------


def _fresh(repo: Path, tree: Path, commits: dict[str, str]) -> Table:
    """`tree` is a worktree of `repo` as git makes it: without what git ignores."""
    _write(repo, {DTK: "never started"})
    _git(repo, "worktree", "add", "-q", "--detach", str(tree), commits["stale"])

    def check(name: str | None) -> bool | None:
        return check_build(tree, BUILD, commits[name] if name else None, like_dtk).passed

    bare = check("clean"), check("stale"), check(None)
    dtk = first_with(tree, repo, DTK)
    _write(tree, {f"orig/{BUILD}/game.exe": "never started"})  # as many a worktree has it: the program, and nothing else
    with_original = check("clean"), check("stale")
    dtk_beside = first_with(tree, tree, DTK)
    faults = {
        "stale padding in a worktree without build/ and orig/": bare[1] is not False,
        "stale padding in the files of such a worktree": bare[2] is not False,
        "stale padding in a worktree with the original alone": with_original[1] is not False,
        "file that the check wrote into the worktree": (tree / "build").exists() or bool(_git(tree, "status", "--porcelain")),
    }
    controls = {
        "clean commit in a worktree without build/ and orig/": bare[0] is True,
        "clean commit in a worktree with the original alone": with_original[0] is True,
        "dtk of the checkout that the worktree belongs to": dtk == dtk_beside == repo / DTK,
    }
    _git(repo, "worktree", "remove", "--force", str(tree))
    return faults, controls


# --- the passes that are kept -------------------------------------------------------------------


def _cached(repo: Path, folder: Path, commits: dict[str, str]) -> Table:
    ran: list[int] = []

    def split(sandbox: Path) -> str:
        ran.append(1)
        return like_dtk(sandbox)

    def check(ref: str | None, base: str | None = None, own: Callable[[Path], str] = split, cache: Path = folder) -> tuple[bool | None, int]:
        ran.clear()
        found = check_build(repo, BUILD, commits.get(ref, ref) if ref else None, own, commits[base] if base else None, cache)
        return found.passed, len(ran)

    def entries(ref: str) -> list[Path]:
        return sorted(folder.glob(f"{BUILD}-{commits.get(ref, ref)[:12]}-*.json.gz"))

    first, again = check("clean"), check("clean")
    (entry,) = entries("clean")
    good, late = entry.read_bytes(), (check("late too", "late"), check("late too", "late"))
    stale = check("stale", "clean"), check("stale", "clean")
    before = split_passes(repo, repo, BUILD, commits["late too"], split)
    kept = split_passes(repo, repo, BUILD, commits["late too"], split, folder)
    data = json.loads(gzip.decompress(good))
    other = dict(data, passes=[dict(one, changed=["x"]) for one in data["passes"]])
    damaged = {
        "empty": b"", "cut off": good[: len(good) // 2], "no archive": b"passes", "no JSON": gzip.compress(b"{"), "a list": gzip.compress(b"[]"),
        "no pass": _packed(data, passes=[]), "one pass": _packed(data, passes=data["passes"][:1]), "passes of another kind": _packed(data, passes=[1, 2]),
        "pass that broke off": _packed(data, passes=[dict(one, complete=False) for one in data["passes"]]),
        "that of another commit": _packed(other, entry=entries("late")[0].name),
    }
    faults, controls = {}, {}
    for name, content in damaged.items():
        entry.write_bytes(content)
        found = check("clean")
        faults[f"damaged entry that is believed or not replaced: {name}"] = found != (True, 2) or entry.read_bytes() != good
    _write(repo, {DTK: "another dtk"})
    faults["passes of another dtk"] = check("clean")[1] == 0
    _write(repo, {f"orig/{BUILD}/game.exe": "another program"})
    faults["passes of another original"] = check("clean")[1] == 0
    _write(repo, {"orig/libs/b.lib": "another library"})
    faults["passes of another library"] = check("clean")[1] == 0
    size = len(list(folder.iterdir()))
    faults["passes of the working tree that are kept"] = check(None) != (False, 3) or check(None) != (False, 3)
    faults["passes of a dtk that says nothing"] = check("settles", own=lambda _: "")[0] is not False or bool(entries("settles"))
    faults["passes that raised an error"] = check("settles", own=_fails)[0] is not None or bool(entries("settles"))
    faults["passes without a file that somebody else deleted"] = check("settles", own=_robbed)[0] is not None or bool(entries("settles"))
    faults["entry without a commit"] = len(list(folder.iterdir())) != size
    entry = entries("clean")[0]
    previous = entry.read_bytes()
    with patch.object(os, "replace", side_effect=OSError("cannot publish")):
        write_entry(entry, kept)
    faults["failed cache write damages the entry or leaves debris"] = entry.read_bytes() != previous or any(folder.glob("*.tmp"))
    if os.name == "nt":
        replace = os.replace
        attempts = []

        def busy(source, target):
            if target == entry:
                attempts.append(source)
                if len(attempts) == 1:
                    raise PermissionError("a reader still has the entry open")
            replace(source, target)

        with patch.object(os, "replace", busy):
            write_entry(entry, kept)
        faults["cache replacement abandoned during a read"] = len(attempts) < 2 or read_entry(entry) != kept
        controls["cache replacement after the reader closes"] = len(set(attempts)) == 1 and not any(folder.glob("*.tmp"))
        with patch.object(os, "utime", side_effect=[PermissionError("busy"), None]) as touch:
            faults["cache hit lost or timestamp not retried"] = read_entry(entry) != kept or touch.call_count != 2
    with ThreadPoolExecutor(8) as pool:
        read = list(pool.map(lambda n: write_entry(entry, kept) if n % 2 else read_entry(entry), range(64)))
    is_whole = all(one is None or one == kept or one[1].is_clean for one in read)
    faults["half an entry, or one that broke off"] = not is_whole or read_entry(entry) != kept or any(folder.glob("*.tmp"))
    faults["cache in the checkout"] = cache_folder(Path(os.environ.get("LOCALAPPDATA") or cache_folder(repo).anchor)) is not None
    controls |= {
        "the same commit again": (first, again) == ((True, 2), (True, 0)),
        "fault of the merge base, from the entries of both": late == ((True, 6), (True, 0)),
        "stale padding, from its entry": stale == ((False, 3), (False, 0)),
        "passes as they were, to the last line": kept == before,
        "cache beside the checkout": cache_folder(repo) is not None,
        "folder that cannot be written": check("clean", cache=entry) == (True, 2),
    }
    return faults, controls


def _packed(data: dict, **other: object) -> bytes:
    return gzip.compress(json.dumps(data | other).encode())


def _fails(_: Path) -> str:
    raise OSError("dtk is gone")


def _robbed(sandbox: Path) -> str:
    (sandbox / f"config/{BUILD}/config.yml").unlink()
    return like_dtk(sandbox)


def _left_over(repo: Path, folder: Path) -> Table:
    """An object that configure.py lists without a rule for it, of which the host's build/ has a copy."""
    listed = CONFIGURE.format("a").replace('for name in NAMES)\nfolder', 'for name in [*NAMES, "left"])\nfolder')
    _git(repo, "reset", "-q", "--hard")
    given: list[str] = []

    def split(sandbox: Path) -> str:
        given.append((sandbox / "split.yml").read_text(encoding="utf-8"))
        return like_dtk(sandbox)

    def check(splits: str) -> tuple[bool | None, bool, int]:
        _write(repo, {"configure.py": listed, f"config/{BUILD}/splits.txt": splits, SYMBOLS: "a = .text:0x1;\n"})
        _git(repo, "add", ".")
        _git(repo, "commit", "-q", "-m", "left over")
        before = len(list(folder.iterdir()))
        found = check_build(repo, BUILD, _git(repo, "rev-parse", "HEAD"), split, None, folder)
        return found.passed, "left.obj" in given.pop(), len(list(folder.iterdir())) - before

    unused = check("lib/a.obj:\n")
    missing = check_build(repo, BUILD, None, split).passed
    _write(repo, {"build/lib/left.obj": "of another build"})
    named = check("lib/a.obj:\n\nlib/left.obj:\n")
    faults = {
        "object of another build that dtk is given": unused[1],
        "stale host object named by splits.txt without a rule": named[1],
    }
    controls = {
        "object that this build does not link, and that is not here": unused == (True, False, 1) and missing is True,
        "split from originals despite a stale host object": named == (True, False, 1),
    }
    return faults, controls


def _scope_table() -> Table:
    with short_temp_dir("dp-plants:bw1-split-scope") as root:
        return _scope(root)


def _crt(repo: Path) -> Table:
    """The same LHLog list for two versions, one of whose libraries lacks ftol2.obj."""
    names = ("new.obj", "ftol2.obj")
    rows = "  lib_objects:\n" + "".join(f"  - unit: LHLog/lib/crt/{name}\n    object: build/lib/crt/{name}\n" for name in names)
    graph = "build build/lib/crt.lib: copy_lib orig/libs/crt.lib\n"
    graph += "".join(f"build build/lib/crt/{name}: extract_lib_obj build/lib/crt.lib\n  member = {name}\n" for name in names)
    script = CONFIGURE.format("a") + f"""
with (folder / "config.yml").open("a") as config:
    config.write({rows!r})
with Path("build.ninja").open("a") as ninja:
    ninja.write({graph!r})
"""
    _write(repo, {"configure.py": script, "build/lib/crt/ftol2.obj": "stale"})
    received = []

    def split(sandbox: Path) -> str:
        objects = lib_objects((sandbox / "split.yml").read_text(encoding="utf-8"))
        received.append({Path(path).name: Path(path).read_bytes() for _, path in objects.get("LHLog", ())})
        return like_dtk(sandbox)

    def check(members: tuple[str, ...]) -> bool:
        received.clear()
        data = b"!<arch>\n" + b"".join(f"{name:<48}{2:<10}`\nok".encode() for name in members)
        (repo / "orig/libs/crt.lib").write_bytes(data)
        return check_build(repo, BUILD, None, split).passed is True and received == [dict.fromkeys(members, b"ok")] * 2

    older = check(names[:1])
    faults = {"LHLog gets a member absent from this CRT": any("ftol2.obj" in one for one in received)}
    controls = {"LHLog with only this CRT's members": older, "LHLog with the newer CRT": check(names)}
    return faults, controls


def _run_tables() -> list[Table]:
    parts = []
    with short_temp_dir("dp-plants:bw1-split-run") as repo, short_temp_dir("dp-plants:bw1-split-kept") as folder:
        commits = split_repository(repo)
        parts.append(_fresh(repo, folder / "tree", commits))
        parts.append(_cached(repo, folder / "cache", commits))
        is_changed = bool(_git(repo, "status", "--porcelain")) or any(repo.rglob("*.json.gz"))
        parts.append(({"file that the cache left in the checkout": is_changed}, {}))
        parts.append(_left_over(repo, folder / "cache"))
        parts.append(_crt(repo))
    return parts


def split_run_tables() -> Sequence[Table]:
    with ThreadPoolExecutor(1) as pool:
        scope = pool.submit(_scope_table)
        return [*_run_tables(), scope.result()]
