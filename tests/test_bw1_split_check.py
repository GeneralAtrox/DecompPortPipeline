"""Which builds a change of the real bw1-decomp makes dtk split from something else, and a wave's object inside of one of
its libraries. Everything is written into temp folders; the made-up faults are in the plant suites."""
from __future__ import annotations

import subprocess

import pytest

from core.stamp import short_temp_dir
from formats.archive import archive_members
from modes.mode_a_linked import LinkStep, _objects_of
from projects.base import AdapterError
from projects.bw1_layout import BW1_ROOT, WINDOWS_BUILDS
from projects.bw1_link_inputs import linked_objects, unit_of
from projects.bw1_relink import LINKER, prepare_links
from projects.bw1_split_inputs import changed_builds

FLIP = "0249e530c"  # Die is called matched, and one line of configure.py changes
UNIT = "Lionhead/LHFile/ver3.0/LHOSFile"  # of LHFileLib.lib


def names(commit: str) -> list[str]:
    done = subprocess.run(
        ["git", "diff", "--name-only", f"{commit}^", commit], cwd=BW1_ROOT, capture_output=True, timeout=60, shell=False)
    if done.returncode:
        pytest.skip(f"{BW1_ROOT} does not have {commit}")
    return done.stdout.decode().splitlines()


def test_a_unit_that_now_matches_changes_no_split():
    if not BW1_ROOT.exists():
        pytest.skip(f"{BW1_ROOT} is not on this machine")
    changed = names(FLIP)
    touched = {name.split("/")[1] for name in changed if name.startswith("config/BW1W")}
    assert "configure.py" in changed
    assert set(changed_builds(BW1_ROOT, f"{FLIP}^", FLIP)) == touched & set(WINDOWS_BUILDS)


def test_a_wave_s_object_in_a_real_library():
    if not (BW1_ROOT / LINKER).is_file():
        pytest.skip(f"{BW1_ROOT / LINKER} is not on this machine")
    with short_temp_dir("dp-test:bw1-archived") as folder:
        for build in WINDOWS_BUILDS:
            try:
                link = prepare_links(BW1_ROOT, folder / build, [build])[build]
                if UNIT not in {unit_of(name) for name in linked_objects(link.graph, link.inputs)}:
                    continue
                break
            except AdapterError:  # its split is that of another commit
                continue
        else:
            pytest.skip("no build has the split of this commit")
        ours = folder / f"wave/{UNIT}.o"
        ours.parent.mkdir(parents=True)
        ours.write_bytes((BW1_ROOT / f"build/{build}/src/{UNIT}.o").read_bytes())
        commands = link.commands(folder / "o", BW1_ROOT / LINKER, {UNIT: ours})
        (library,) = (folder / "o").rglob("LHFileLib.lib")
        held = [name.replace("\\", "/") for name, _ in archive_members(library.read_bytes())]
        assert [name for name in held if name.endswith("LHOSFile.o")] == [ours.as_posix()]
        standing = link.input(next(name for name in link.inputs if name.endswith("LHFileLib.lib")))
        assert len(held) == len(list(archive_members(standing.read_bytes()))) > 1
        assert ours.as_posix().casefold() in _objects_of(LinkStep(build, commands, folder / "none", ""), folder)
