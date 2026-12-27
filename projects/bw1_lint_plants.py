"""Planted faults and controls for `dp.py bw1-lint` and its places in the gates: the methods and the table of PR #2387 that
no gate saw, in a made-up checkout. No compiler runs."""
from __future__ import annotations

import contextlib
import io
import json
from argparse import ArgumentParser
from dataclasses import replace
from pathlib import Path

from core.stamp import short_temp_dir
from modes.mode_a_lint import LintPolicy, lint_change
from modes.mode_a_linked import _hook_command, run_tool
from projects.bw1_cli import add_bw1_commands, run_bw1
from projects.bw1_gates import static_checks, wave_hooks
from projects.bw1_lint import LINT, lint_check
from projects.bw1_split_plants import _git
from projects.waves import WaveClaim, open_wave

type Table = tuple[dict[str, bool], dict[str, bool]]

_DEPTHS = "static int Depths[] = { 1, 2 };\n"
_QUIRK = "class Room\n{\npublic:\n    int Get(); // forces ebx\n};\n"
_CLEAN = "class Hall\n{\npublic:\n    int Get();\n};\n"
_INLINE = "inline int Hall::Get()\n{\n    return 1;\n}\n"
_BODY = "int Size(int a)\n{\n    return a;\n}\n"
_ZLIB = "zlib/inflate.c"
_ROOM, _HALL = "src/Black/Room.cpp", "src/Black/Hall.cpp"
_HELP, _HEADER = "src/Black/helpdude.cpp", "src/Black/HelpDude.h"
_WIDGET = "class HelpWidget {\npublic:\n    void Ping(); // forces ebx\n};\n"
_CONFIGURE = f'''libs = [{{"lib": "Black", "objects": [
    Object(NonMatching, "Black/Room.cpp"),
    Object(Matching, "Black/Hall.cpp"),
    Object(NonMatching, "Black/helpdude.cpp"),
    Object(NonMatching, "{_ZLIB}"),
]}}]
'''
_FILES = {
    "configure.py": _CONFIGURE, ".gitignore": "build/\n", "config/BW1W130/splits.txt": "Black/Room.cpp:\n\t.text start:0x1 end:0x2\n",
    _ROOM: _DEPTHS + _BODY, "src/Black/Room.h": _QUIRK, _HALL: _DEPTHS + _BODY, "src/Black/Hall.h": _CLEAN, f"src/{_ZLIB}": _DEPTHS,
    _HELP: '#include "HelpDude.h"\n', _HEADER: _WIDGET,
}
_FLIP = {"configure.py": _CONFIGURE.replace('NonMatching, "Black/Room.cpp"', 'Matching, "Black/Room.cpp"')}
_FLIP_ZLIB = {"configure.py": _CONFIGURE.replace(f'NonMatching, "{_ZLIB}"', f'Matching, "{_ZLIB}"')}


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8", newline="\n")


class _Checkout:
    """A repository with one commit, and other working trees and commits on top of it."""

    def __init__(self, root: Path):
        self.root = root
        _write(root, _FILES)
        _git(root, "init", "-q")
        _git(root, "add", ".")
        _git(root, "commit", "-q", "-m", "start")
        _git(root, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.base = _git(root, "rev-parse", "HEAD")

    @contextlib.contextmanager
    def changed(self, files: dict[str, str], is_committed: bool = False):
        """The commit with the files, or None where they are in the working tree alone."""
        _write(self.root, files)
        try:
            if is_committed:
                _git(self.root, "add", ".")
                _git(self.root, "commit", "-q", "-m", "change")
                commit = _git(self.root, "rev-parse", "HEAD")
                _git(self.root, "reset", "-q", "--hard", self.base)
                yield commit
            else:
                yield None
        finally:
            _git(self.root, "reset", "-q", "--hard", self.base)
            _git(self.root, "clean", "-q", "-f", "-d")

    def command(self, *words: str) -> tuple[int, str]:
        """`dp.py bw1-lint` with these words."""
        parser = ArgumentParser()
        add_bw1_commands(parser.add_subparsers(dest="command"))
        said = io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            code = run_bw1(parser.parse_args(["bw1-lint", "--repo", str(self.root), *words]))
        return code, said.getvalue()

    def judge(self, files: dict[str, str], *words: str, is_committed: bool = True) -> tuple[int, str]:
        with self.changed(files, is_committed) as commit:
            return self.command("--base", self.base, *(["--ref", commit] if commit else []), *words)


def _command(repo: _Checkout) -> Table:
    inline = {_HALL: _DEPTHS + _INLINE + _BODY}
    count = {_HALL: _BODY + "int Count;\n"}
    declared = {"src/Black/Room.h": _QUIRK + "// BW1W120 0x00c4f1a0\nextern int Count;\n"}
    code, said = repo.judge(_FLIP)
    table = [one for one in json.loads(repo.judge(_FLIP, "--json")[1])["files"].get(_ROOM, {"findings": []})["findings"] if "Depths" in one["text"]]
    faults = {
        "unplaced variable at a commit": repo.judge(count)[0] != 1,
        "inline method in a source": repo.judge(inline)[0] != 1,
        "inline method in a source of the working tree": repo.judge(inline, is_committed=False)[0] != 1,
        "source that git does not know yet": repo.judge({"src/Black/New.cpp": _BODY}, is_committed=False)[0] != 1,
        "old table without an address in a unit that now matches": code != 1 or f"{_ROOM}:1: unannotated-data" not in said,
        "such a table as a note for review": [one["severity"] for one in table] != ["ban"],
        "old comment in the header that such a unit's change leaves alone": "src/Black/Room.h:4: comment" not in said,
        "such a unit in the working tree": repo.judge(_FLIP, is_committed=False)[0] != 1,
        "base that is no commit": repo.command("--base", "nothing")[0] != 2,
        "base that is an option": repo.command(f"--base=--output={repo.root / 'evil'}")[0] != 2 or (repo.root / "evil").exists(),
        "ref that is an option": repo.command("--base", "HEAD", "--ref=--all")[0] != 2,
        "folder that is no checkout": repo.command("--repo", str(repo.root / "src"))[0] != 2,
        "file outside of the checkout": repo.command("../Room.cpp")[0] != 2,
        "file that is not there": repo.command("src/Black/None.cpp")[0] != 2,
        "configure.py that does not parse": repo.judge({"configure.py": "libs = ["})[0] != 2,
    }
    controls = {
        "extern in another header at the requested commit": repo.judge(count | declared, _HALL)[0] == 0,
        "no change": repo.command()[0] == 0,
        "old table in a unit that matched before": repo.judge({_HALL: _DEPTHS + _BODY + "\n" + _BODY.replace("Size", "Other")})[0] == 0,
        "old table in a unit that does not match yet": repo.judge({_ROOM: _DEPTHS + _BODY.replace("a", "b")})[0] == 0,
        "vendored unit that now matches": repo.judge(_FLIP_ZLIB)[0] == 0,
        "one clean file of a change with a ban": repo.judge(inline | {"src/Black/Hall.h": _CLEAN + "\n"}, "src/Black/Hall.h")[0] == 0,
        "unit that now matches, with its address and without the comment": repo.judge(_FLIP | {
            _ROOM: "// BW1W120 0x00c4f1a0\n" + _DEPTHS + _BODY, "src/Black/Room.h": _QUIRK.replace(" // forces ebx", "")})[0] == 0,
    }
    return faults, controls


def _companion(repo: _Checkout) -> Table:
    """The source and the tracked header disagree about case. Only the source has the live caller."""
    flip = {"configure.py": _CONFIGURE.replace('NonMatching, "Black/helpdude.cpp"', 'Matching, "Black/helpdude.cpp"')}
    touched = {_HEADER: _WIDGET + "\n"}
    clean = _WIDGET.replace(" // forces ebx", "")
    reset = "// BW1W120 inlined BW1M119 null\ninline void Reset() {}\n"
    tick = "// BW1W120 00402000 BW1M119 01031900\nvoid Tick() { Reset(); }\n"
    live = flip | {_HEADER: clean + reset, _HELP: tick}

    def missed(files: dict[str, str], *paths: str) -> bool:
        code, said = repo.judge(files, *paths)
        return code != 1 or f"{_HEADER}:3: comment" not in said

    def silenced(*paths: str) -> bool:
        code, said = repo.judge(live, "--json", *paths, is_committed=False)
        files = json.loads(said)["files"]
        if code != 1 or set(files) != {_HELP, _HEADER}:
            return True
        bans = [one["rule"] for one in files[_HEADER]["findings"] if one["severity"] == "ban"]
        return bans != ["inline_marked_null"]

    extra = "src/Black/HelpDUDE.hpp"
    with repo.changed(flip | {extra: clean}):
        wave = open_wave(repo.root, WaveClaim(repo.base, {_HELP: _FILES[_HELP]}, {}, {}, (), {}), ("BW1W130",), LINT)
        aliases = {"src/Black/helpdude.h": clean, _HEADER: clean}
        claimed = open_wave(repo.root, WaveClaim(repo.base, aliases, {}, {}, (), {}), ("BW1W130",), LINT)
    faults = {
        "untouched mixed-case header at a matching commit": missed(flip),
        "edited mixed-case header at a matching commit": missed(flip | touched),
        "explicit mixed-case header at a matching commit": missed(flip | touched, _HEADER),
        "Mac caller lost to duplicate working-tree headers": silenced(),
        "Mac caller lost to explicit aliases": silenced(_HELP, _HEADER, "src/Black/helpdude.h"),
        "wave missing a tracked or untracked mixed-case header": set(wave.files) != {_HELP, _HEADER, extra},
        "wave with duplicate claims for the header": claimed.files != {_HELP: _FILES[_HELP], _HEADER: clean, extra: clean},
    }
    controls = {
        "old comment in mixed-case header without reclassification": repo.judge(touched)[0] == 0,
        "clean mixed-case header at a matching commit": repo.judge(flip | {_HEADER: clean})[0] == 0,
        "Mac caller with correct inline annotation": repo.judge(live | {
            _HEADER: clean + reset.replace("M119 null", "M119 inlined")}, is_committed=False)[0] == 0,
    }
    return faults, controls


def _gates(repo: _Checkout) -> Table:
    def static(files: dict[str, str]) -> bool | None:
        with repo.changed(files):
            return next((one.passed for one in static_checks(repo.root) if one.name == "mode-a-lint"), None)

    def hook(files: dict[str, str]) -> int:
        with repo.changed(files):
            (one,) = (one for one in wave_hooks(repo.base, tuple(files)) if one.name == "mode-a-lint")
            command = _hook_command(repo.root, one)
            return run_tool(command, repo.root, one.timeout_s)[0] if one.required and command else -1

    faults, controls = {}, {}
    if any(one.name == "mode-a-lint" for one in wave_hooks(repo.base, ())):
        faults["wave's hook over a unit that now matches"] = hook(_FLIP) != 1
        controls["wave's hook over a clean change"] = hook({_HALL: _DEPTHS + _BODY + "\n"}) == 0
    else:
        faults["wave without the lint as a hook"] = True
    faults |= {
        "static check over an inline method": static({_HALL: _DEPTHS + _INLINE + _BODY}) is not False,
        "static check over a unit that now matches": static(_FLIP) is not False,
    }
    controls["static check over a clean change"] = static({_HALL: _DEPTHS + _BODY + "\n"}) is True
    mac = 'import sys\nsys.exit(sys.argv[sys.argv.index("--base") + 1] != "lint-base")\n'
    review = 'import sys\nsys.exit(sys.argv[1:] != ["lint-base", "--fail"])\n'
    tools = {"tools/mac-crosscheck.py": mac, "tools/review-lint.py": review, "config/BW1M119/symbols.txt": ""}
    with repo.changed({_HALL: _DEPTHS + _INLINE + _BODY, **tools}, True) as ref:
        _git(repo.root, "reset", "-q", "--hard", ref)
        _git(repo.root, "tag", "lint-base")
        faults["ban since the default base"] = repo.command()[0] != 1 or lint_check(repo.root, None).passed is not False
        controls["ban already in the named base"] = repo.command("--base", "lint-base", "--ref", ref)[0] == 0
        checks = {one.name: one.passed for one in static_checks(repo.root, base="lint-base")}
        expected = ("mode-a-lint", "dtk split", "mac-crosscheck.py", "review-lint.py")
        controls["static checks since the named base"] = all(checks.get(name) is True for name in expected)
        _write(repo.root, {_ROOM: _DEPTHS + _INLINE + _BODY})
        faults["new ban since the named base"] = repo.command("--base", "lint-base")[0] != 1
    return faults, controls


def _waves(repo: _Checkout) -> Table:
    """The wave that Mode A judges, which names only the files that it wrote."""
    def bans(files: dict[str, str], claimed: str, policy: LintPolicy = LINT) -> dict[str, list[str]]:
        with repo.changed(files):
            text = (repo.root / claimed).read_text(encoding="utf-8")
            claim = WaveClaim(repo.base, {claimed: text}, {}, {}, (), {})
            wave = open_wave(repo.root, claim, ("BW1W130",), replace(policy), None, ("zlib/",))
            reports = lint_change(wave.files, wave.manifest, wave.policy, wave.before)
            return {path: [one.rule for one in report.bans] for path, report in reports.items()}

    edited = {_ROOM: _DEPTHS + _BODY.replace("a", "b")}
    flipped = bans(_FLIP | edited, _ROOM)
    other = bans(_FLIP | {_HALL: _DEPTHS + _BODY + "\n"}, _HALL)
    faults = {
        "wave with an old table in a unit that now matches": "unannotated-data" not in flipped.get(_ROOM, []),
        "wave without the header of a unit that now matches": "comment" not in flipped.get("src/Black/Room.h", []),
        "wave that leaves out a unit that now matches": "unannotated-data" not in other.get(_ROOM, []),
    }
    controls = {
        "wave over a unit that does not match yet": bans(edited, _ROOM) == {_ROOM: []},
        "wave over a unit that matched before": other[_HALL] == [],
        "wave beside a vendored unit that now matches": bans(_FLIP_ZLIB | edited, _ROOM) == {_ROOM: []},
    }
    return faults, controls


def lint_tables() -> list[Table]:
    with short_temp_dir("dp-plants:bw1-lint") as root:
        repo = _Checkout(root)
        parts = [_command(repo), _companion(repo), _gates(repo), _waves(repo)]
        with repo.changed(_FLIP):
            before = {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}
            repo.command()
            static_checks(root)
            is_same = {path: path.read_bytes() for path in root.rglob("*") if path.is_file()} == before
        parts.append(({"file that the lint changed in the checkout, the index included": not is_same}, {}))
    return parts
