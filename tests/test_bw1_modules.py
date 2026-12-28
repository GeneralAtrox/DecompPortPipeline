"""Exercise rank 3/4 evidence against both tiny graphs and the installed project."""
from pathlib import Path

import pytest

from core.header_snapshot import discard_snapshot, load_snapshot
from core.stamp import short_temp_dir
from formats import load_object
from projects.bw1.adapter import Bw1Adapter
from projects.bw1.compile import UnitCompiler, freeze_headers
from projects.bw1.labels import label_pairs
from projects.bw1.layout import BW1_ROOT, MAC_BUILDS, WINDOWS_BUILDS, module_lists, source_trees
from projects.bw1.mac_tree import Tree
from projects.bw1.module_plants import compile_tables, label_tables, list_tables
from projects.bw1.ninja import Ninja

installed = pytest.mark.skipif(not (BW1_ROOT / "build.ninja").exists(), reason="needs the BW1 build graph")


@pytest.mark.plant
@pytest.mark.parametrize("table", (compile_tables, list_tables, label_tables))
def test_module_mutations(work, table):
    faults, controls = table() if table == label_tables else table(work)
    assert faults and not any(faults.values()), faults
    assert controls and all(controls.values()), controls


@installed
def test_all_binary_hints_belong_to_their_module():
    project = Bw1Adapter().discover_project(BW1_ROOT)
    assert {v.id for v in project.builds} == set(WINDOWS_BUILDS + MAC_BUILDS)
    tree = Tree(BW1_ROOT, None)
    for version in project.builds:
        lists = module_lists(BW1_ROOT, version.id)
        symbols = {str(BW1_ROOT / path) for path in tree.symbol_files(version.id)}
        assert len(version.binaries) == len(lists) == len(symbols)
        assert {binary.symbols_path for binary in version.binaries} == symbols
        assert all(Path(path).is_file() for path in symbols)
        if version.id in WINDOWS_BUILDS:
            assert len(symbols) == 5
        else:
            assert len(symbols) > 1


@installed
def test_all_build_edges_agree_with_the_declared_compiler_and_pch():
    graph = Ninja(BW1_ROOT, source_trees(BW1_ROOT))
    names = {r.unit for edges in graph.edges.values() for r in edges.values()}
    for build in WINDOWS_BUILDS:
        for unit in names:
            recipe = graph.for_unit(build, unit)
            config = graph._config.settings(unit, build)
            assert recipe.compiler == config.compiler
            assert bool(recipe.pch) == bool(config.pch), unit
            if recipe.pch:
                name, source, forced = config.pch
                assert graph.pch_builder(build, recipe).unit == source.removeprefix("src/")
                assert (name in recipe.forced_includes) == forced
    print(f"{len(names) * len(WINDOWS_BUILDS)} compiler and PCH combinations")


@installed
def test_library_jobs_use_their_own_frozen_pch():
    cases = {
        "Black/AudioAnalyse.cpp": ("MSVC/6.5", ""),
        "Black/Alignment.cpp": ("MSVC/6.5", "BlackPCH.h"),
        "Lionhead/LH3DLib/development/LH3DP3.cpp": ("ICC/5.0.1", ""),
        "Lionhead/LH3DLib/development/LH3DFragMesh.cpp": ("MSVC/6.5", "LH3DLibPCH.h"),
        "Lionhead/LHAudio/ver7.0/LHAudioAtmos.cpp": ("MSVC/6.4", "LHAudioPCH.h"),
        "Lionhead/LHLog/ver4.0/ErrorCodes.cpp": ("MSVC/7.0", ""),
        "Lionhead/LHMultiplayer/ver4.0/LHChannel.cpp": ("MSVC/6.5", "StdAfx.h"),
        "Lionhead/LHDialogLib/version_1.0/LHCameraParamsDialog.cpp": ("MSVC/6.5", "stdafx.h"),
    }
    with short_temp_dir("dp-bw1-module-test") as home:
        snapshot = freeze_headers(home, BW1_ROOT, "all-libraries")
        try:
            pch = load_snapshot(snapshot).pch
            print(f"{len(pch)} frozen PCH profiles")
            with UnitCompiler(BW1_ROOT, snapshot) as compiler:
                paths = set()
                for unit, (tool, header) in cases.items():
                    job = compiler.job_of("BW1W120", unit)
                    assert tool in job.toolchain.binaries[0].as_posix()
                    flags = [flag[3:] for flag in job.flags if flag.startswith("/Fp")]
                    assert bool(flags) == bool(header)
                    if header:
                        assert "/Yu" + header in job.flags
                        assert Path(flags[0]).is_relative_to(snapshot)
                        paths.add(flags[0].casefold())
                assert len(paths) == 5 and compiler.pch_writes == 0
        finally:
            discard_snapshot(snapshot)


@installed
@pytest.mark.parametrize("module,unit,prefixes", [
    ("", "Black/Data.o", ("_$E", "_$S")),
    ("", "Black/Camera.o", ("_?$S",)),
    ("LHLog", "Lionhead/LHLog/ver4.0/LHVersion.o", ("$L", "$T")),
])
def test_compiler_labels_are_anchored_in_real_objects(module, unit, prefixes):
    build = "BW1W120"
    root = BW1_ROOT / "build" / build
    split = load_object(root / module / "obj" / unit, build)
    compiled = load_object(root / "src" / unit, build)
    names = label_pairs(split, compiled)
    assert all(any(name.startswith(prefix) for name in names) for prefix in prefixes)
