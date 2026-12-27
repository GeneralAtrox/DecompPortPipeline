"""Regression tests for BW1 generated inputs and Mac module evidence."""
from pathlib import Path

import pytest

from core.onboard import open_binary
from core.schema import ProjectConfig
from projects.bw1_adapter import Bw1Adapter
from projects.bw1_build_plants import NINJA, TREES, build_tables
from projects.bw1_layout import BW1_ROOT, MAC_BUILDS
from projects.bw1_ninja import Ninja
from tests.test_bw1_mac_crosscheck import check, edit, small, totem, with_totem, write


@pytest.mark.plant
def test_build_plants(work):
    faults, controls = build_tables(work)
    assert not any(faults.values()), faults
    assert all(controls.values()), controls


def test_flags_come_from_each_edge(work):
    (work / "build.ninja").write_text(NINJA, encoding="utf-8")
    graph = Ninja(work, TREES)
    recipe = graph.for_unit("BW1W110")
    assert recipe.pch.header == str(work / "src/Black/First.h")
    assert recipe.pch_path == work / "build/BW1W110/First.pch"
    assert "/nologo" in recipe.flags and "/O1" in recipe.flags
    assert str(work / "include files") in recipe.base_flags
    assert graph.for_unit("BW1W120", "Black/Other.cpp").flags == ("/nologo", "/DVERSION_BW1W120", "/G6")


def test_real_bw1_all_module_lists_and_hashes():
    if not (BW1_ROOT / "build.ninja").is_file():
        pytest.skip("BW1 checkout unavailable")
    project = Bw1Adapter().discover_project(BW1_ROOT)
    assert ProjectConfig.from_json(project.to_json()) == project
    refs = {b.id for b in project.builds if b.role == "reference"}
    assert refs == set(MAC_BUILDS)
    modules = set()
    for build in project.builds:
        folders = set()
        for i, spec in enumerate(build.binaries):
            assert Path(spec.symbols_path).is_file() and Path(spec.splits_path).is_file()
            assert Path(spec.symbols_path).parent == Path(spec.splits_path).parent
            folders.add(Path(spec.symbols_path).parent.name)
            if build.role == "reference":
                modules.add(spec.name)
                if Path(spec.path).is_file():
                    assert open_binary(BW1_ROOT, build, i).data
        if build.role == "target":
            assert folders == {build.id, "LHLog", "LHMultiplayer", "LHDialog", "LHAudio"}
    assert {"LHCombined Release", "IndirectX 7 Release", "Macdoze Release", "ScriptLibrary"} <= modules


@pytest.mark.plant
@pytest.mark.parametrize("suffix", ["h", "cpp"])
def test_lhwin_live_caller_requires_review_for_null_but_permits_inlined(small, suffix):
    with_totem(small, True)
    stem = "Lionhead/LHLib/ver5.0/LHWin"
    path = f"src/{stem}.{suffix}"
    write(small, "config/BW1W120/splits.txt", stem + ".cpp:\n")
    write(small, "config/BW1M119/LHCombined Release/symbols.txt",
          "LHKeyToAsciiTable = .pidata1:0x011DB7A4; // type:object size:0x100 scope:global\n")
    files = totem(helper="0154e100")
    # The synthetic PE calls 0x738300 from a live Mac caller. Only a sibling data
    # symbol establishes Mac presence for this TU, just as in the real header.
    edit(small, {name: text.replace("00738300", "00738500") for name, text in files.items()})
    companion = f"src/{stem}." + ("cpp" if suffix == "h" else "h")
    write(small, companion, "extern char LHKeyToAsciiTable[256];\n")
    for word in ("null", "inlined"):
        write(small, path, f"// BW1W120 00738300 BW1M119 {word}\nfloat Atan2Positive(float x, float y);\n")
        done, _ = check(small, "--no-callees")
        assert "inlined-on-excluded: Atan2Positive" not in done.stdout
        assert ("unjustified-null: Atan2Positive" in done.stdout) == (word == "null"), done.stdout
        if word == "null":
            assert "functions with a Mac address call it" in done.stdout
