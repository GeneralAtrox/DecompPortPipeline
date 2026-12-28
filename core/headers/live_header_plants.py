"""Faults of headers that a wave reads from the workspace: changed while it runs, or since the match
that it takes over. Also a compiler that gives no answer when an earlier match is asked about.

Each project is a small one on the disk, with the real MSVC 6, and goes through `load_wave`.
"""
from __future__ import annotations

import dataclasses
import json
import shutil
from dataclasses import dataclass
from pathlib import Path

from core.onboard.onboard import ingest, open_workspace
from core.onboard.headers import freeze_headers
from core.onboard.prepare import prepare
from core.onboard.prepare_types import live_header_id
from core.wave.wave_fixture import CODE_VA, WaveResult, run_wave, small_spec, writes
from core.wave.project import load_wave
from matching.bench_5ver import BW1
from matching.doctor.doctor_fixtures import MSVC_FLAGS

Checks = dict[str, bool]
WANTED = "int f(int a, int b) { return (a - b) * 3 + 7; }\n"
NEAR = "int f(int a, int b) { return (a + b) * 5; }\n"
RIGHT, WRONG = "enum { THREE = 3 };\n", "enum { THREE = 4 };\n"
_SOURCE = WANTED.replace("* 3", "* THREE")
_COMPILER = "build/compilers/MSVC/6.5"


@dataclass(frozen=True)
class Setup:
    """`place` is where `made.h` is, and `flags` how the compiler is led to it. MSVC 6 does
    not look for a file of `/FI` in its working folder, so that one has its full path."""

    flags: tuple[str, ...]
    place: str
    is_frozen: bool
    is_asked: bool = False  # `--wave`
    source: str = f'#include "made.h"\n{_SOURCE}'


SETUPS = {
    "a wave is frozen but not asked for": Setup(("/Iinclude",), "include", True),
    "a frozen wave and a relative folder": Setup(("/Iinclude",), "include", True, True),
    "a folder outside header_roots": Setup(("/Iinclude", "/Iextra"), "extra", False),
    "that, with a frozen wave": Setup(("/Iinclude", "/Iextra"), "extra", True, True),
    "that, in two flags": Setup(("/I", "include", "/I", "extra"), "extra", True, True),
    "a header that a flag names": Setup(("/FI{home}/extra/made.h",), "extra", False, source=_SOURCE),
}


class Project:
    def __init__(self, home: Path, setup: Setup, header: str) -> None:
        self.home, self.setup = home, setup
        name = small_spec(home, WANTED, NEAR).task.fn_id  # it writes `game.exe` too
        size = small_spec(home, WANTED, NEAR).builds[0].size
        for folder in ("include", "extra"):
            (home / folder).mkdir()
            (home / folder / "other.h").write_text("struct Other;\n", encoding="utf-8")
        self.header = home / setup.place / "made.h"
        self.header.write_text(header, encoding="utf-8")
        (home / _COMPILER).mkdir(parents=True)
        for file in (BW1 / _COMPILER).glob("*"):
            if file.name.lower() == "cl.exe" or file.suffix.lower() == ".dll":
                shutil.copyfile(file, home / _COMPILER / file.name)
        (home / "symbols.txt").write_text(
            f"{name} = .text:0x{CODE_VA:08X}; // type:function size:0x{size:X}\n", encoding="utf-8"
        )
        flags = [flag.replace("{home}", str(home)) for flag in setup.flags]
        build = {
            "id": "V1", "role": "target", "format": "pe_coff", "arch": "x86_32",
            "binaries": [{"name": "game.exe", "path": "game.exe"}], "symbols_hint": "symbols.txt",
            "default_compiler": "msvc6.5_sp5", "base_cflags": [*MSVC_FLAGS[:-3], *flags],
        }  # fmt: skip
        self.file = home / "project.json"
        self.file.write_text(json.dumps({
            "schema": "decompile-pipeline-project/1", "name": "made", "adapter": "made",
            "primary_build": "V1", "builds": [build], "header_roots": ["include"],
        }), encoding="utf-8")  # fmt: skip
        self.wave_id, self.workspace = None, open_workspace(self.file)
        if setup.is_frozen:
            content, _ = freeze_headers(self.workspace, ingest(self.workspace)[0]["key"])
            self.wave_id = content["wave_id"] if setup.is_asked else None
        prepare(self.file, None, None, ghidra=False, broker_factory=lambda *_: None)
        for starter in (home / ".work" / "prepare").rglob("starter.cpp"):
            starter.write_text(NEAR, encoding="utf-8")

    def wave(self, worker) -> WaveResult:
        """What `dp.py wave` does, with a worker."""
        _, specs, _ = load_wave(self.file, None, self.wave_id)
        (spec,) = specs.values()
        return run_wave(self.home, spec, worker)


def _is_match(result: WaveResult) -> bool:
    return result.entry.is_match or result.kept.is_match


def live_header_plants(folder: Path) -> tuple[Checks, Checks]:
    faults, controls = {}, {}
    for number, (name, setup) in enumerate(SETUPS.items()):
        project = Project(folder / f"e{number}", setup, WRONG)

        def edits(request) -> None:
            project.header.write_text(RIGHT, encoding="utf-8")
            request.sandbox.write_work(setup.source)

        faults[f"{name}: a header that a worker made right"] = project.wave(edits).is_accepted

        project = Project(folder / f"m{number}", setup, RIGHT)
        first, again = project.wave(writes(setup.source)), project.wave(writes(NEAR))
        controls[f"{name}: a match"] = first.entry.outcome == "MATCHED_6C"
        controls[f"{name}: it is taken over for nothing"] = (
            again.entry.is_match and (again.checks, again.asked) == (0, 0)
        )
        if setup.place == "include":  # the ledger names the headers that were compiled against
            same = live_header_id(project.workspace)  # the frozen ones are still like them
            controls[f"{name}: the ledger names its headers"] = first.kept.header_wave_id == same != ""
            project.header.write_text(f"{RIGHT}struct New;\n", encoding="utf-8")
            newer, now = project.wave(writes(NEAR)).kept, live_header_id(project.workspace)
            is_right = newer.is_match and newer.header_wave_id == (same if setup.is_asked else now)
            faults[f"{name}: a match is credited to other headers"] = now == same or not is_right
        project.header.write_text(WRONG, encoding="utf-8")
        later = project.wave(writes(NEAR))
        if setup.is_asked and setup.place == "include":  # the wave has its own copy
            controls[f"{name}: a later edit does not reach it"] = later.entry.is_match
        else:
            faults[f"{name}: a match that a later edit has undone"] = _is_match(later)
    return faults, controls


# --- no answer --------------------------------------------------------------------------------


def retry_plants(folder: Path) -> tuple[Checks, Checks]:
    """An earlier match with a new header is compiled again, and the host does not manage it."""
    spec = small_spec(folder, WANTED, NEAR)
    first = run_wave(folder, spec, writes(WANTED))
    newer = dataclasses.replace(spec, lean_context="struct New;\n")
    build = newer.builds[0]
    hurried = dataclasses.replace(build, job=dataclasses.replace(build.job, timeout_s=0.001))
    late = run_wave(folder, dataclasses.replace(newer, builds=(hurried,)), writes(NEAR))
    after = run_wave(folder, newer, writes(NEAR))
    wrong = dataclasses.replace(newer, lean_context="#define f g\n")

    path = folder / after.kept.matched_source_path if after.kept.is_match else folder / "none.cpp"
    aside = path.with_suffix(".aside")
    if path.is_file():
        path.rename(aside)
    path.mkdir()  # as good as a file that a scanner holds: it is there and can't be read
    held = run_wave(folder, newer, writes(NEAR))
    path.rmdir()
    if aside.is_file():
        aside.rename(path)
    last = run_wave(folder, newer, writes(NEAR))
    faults = {
        "a compiler that ran too long takes the match away": not late.kept.is_match,
        "a worker is paid although nothing was refuted": late.asked > 0,
        "the next wave has lost the match": not after.entry.is_match,
        "a source that could not be read takes the match away": not held.kept.is_match,
        "the wave after that has lost it": not last.entry.is_match,
    }
    include = '#include "lean_context.h"\n'
    other = folder / "refuted"
    run_wave(other, small_spec(other, WANTED, NEAR), writes(include + WANTED))
    refuted = run_wave(other, dataclasses.replace(
        small_spec(other, WANTED, NEAR), lean_context=wrong.lean_context
    ), writes(NEAR))  # fmt: skip
    gone = folder / "gone"  # a fatal error, for which MSVC 6 has an odd exit code
    run_wave(gone, small_spec(gone, WANTED, NEAR), writes(include + WANTED))
    fatal = run_wave(gone, dataclasses.replace(
        small_spec(gone, WANTED, NEAR), lean_context='#include "gone.h"\n'
    ), writes(NEAR))  # fmt: skip

    # One build answers with a mismatch, and the other not at all.
    mixed = folder / "mixed"
    whole = small_spec(mixed, WANTED, NEAR)
    run_wave(mixed, whole, writes(include + WANTED))
    whole = dataclasses.replace(whole, lean_context=wrong.lean_context)
    slow = dataclasses.replace(whole.builds[0].job, timeout_s=0.001)
    both = (whole.builds[0], dataclasses.replace(whole.builds[0], job=slow))
    half = run_wave(mixed, dataclasses.replace(whole, builds=both), writes(NEAR))
    controls = {
        "the first wave matched": first.entry.outcome == "MATCHED_6C",
        "the late wave does not call it a match": not late.entry.is_match,
        "a real mismatch still takes it away": not _is_match(refuted),
        "so does a header that can't be opened": not _is_match(fatal),
        "and so does one beside a build without an answer": not _is_match(half),
    }
    return faults, controls
