"""Regression tests for BW1 generated inputs and Mac module evidence."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from core.header_opened import preprocessed
from core.header_snapshot import create_snapshot
from core.onboard import open_binary
from core.schema import ProjectConfig
from matching.multi_ver import run_compiler
from projects.base import AdapterError
from projects.bw1.adapter import Bw1Adapter
from projects.bw1.build_plants import CONFIGURE, LAYOUT, NINJA, TREES, build_tables
from projects.bw1.compile import UnitCompiler
from projects.bw1.layout import BW1_ROOT, MAC_BUILDS, WINDOWS_BUILDS, source_trees
from projects.bw1.ninja import Ninja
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


@pytest.mark.plant
@pytest.mark.parametrize("bad", ["", CONFIGURE.replace("audio_version =", "unrelated ="),
                                  CONFIGURE.replace("log_pch =", "unknown =")])
def test_unproven_retarget_refused(work, bad):
    (work / "build.ninja").write_text(NINJA, encoding="utf-8")
    (work / "configure.py").write_text(bad, encoding="utf-8")
    graph = Ninja(work, TREES)
    unit = "LHAudio/File.cpp" if "unrelated" in bad else "Lionhead/Log.cpp"
    with pytest.raises(AdapterError, match="unproven"):
        graph.for_unit("BW1W120", unit)
    assert graph.for_unit("BW1W120", "Black/Other.cpp").compiler == "MSVC/6.5"


def test_real_bw1_shared_source_and_module_settings():
    if not (BW1_ROOT / "build.ninja").is_file():
        pytest.skip("BW1 checkout unavailable")
    graph = Ninja(BW1_ROOT, source_trees(BW1_ROOT))
    game, audio = [graph.for_unit("BW1W110", prefix + "/LHFile/ver3.0/LHFile.cpp")
                   for prefix in ("Lionhead", "LHAudio")]
    assert game.source == audio.source and game.unit != audio.unit
    assert {"/GR-", "/D_GOLD", "/DTARGET_LHFILE"} <= set(game.flags)
    assert {"/GX", "/DTARGET_LHFILE"} <= set(audio.flags)
    assert not {"/GR-", "/D_GOLD"} & set(audio.flags) and audio.pch is None
    assert any("qmixer" in f for f in audio.flags)
    for build in ("BW1W120", "BW1W130"):
        log = graph.for_unit(build, "Lionhead/LHLog/ver4.0/LHVersion.cpp")
        assert log.compiler == "MSVC/7.0" and "/Z7" in log.flags and "/Zi" not in log.flags
        assert not any(f.startswith(("/FI", "/Yu", "/Fp")) for f in log.flags)
        bank = graph.for_unit(build, "Lionhead/LHAudio/ver7.0/LHAudioBank.cpp")
        assert bank.compiler == graph.pch_builder(build, bank).compiler == "MSVC/6.4"
        assert bank.pch.pch_name == "LHAudioPCH.pch"
        assert any(r"MSVC\6.4\include" in f for f in bank.flags)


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


@pytest.mark.plant
@pytest.mark.parametrize("branch", [
    "else:", "elif other:", "else:\n    if nested:", "else:\n    if nested:\n        pass\n    else:",
])
@pytest.mark.parametrize("assignment", ['audio_version = "MSVC/7.0"', 'cflags_audio = ["/O1"]'])
def test_conditional_recipe_refused(work, branch, assignment):
    indent = "        " if "\n" in branch else "    "
    text = CONFIGURE + f"if unknown:\n    pass\n{branch}\n{indent}{assignment}\n"
    (work / "configure.py").write_text(text, encoding="utf-8")
    (work / "build.ninja").write_text(NINJA, encoding="utf-8")
    with pytest.raises(AdapterError, match="unproven"):
        Ninja(work, TREES).for_unit("BW1W120", "LHAudio/File.cpp")


@pytest.mark.plant
@pytest.mark.parametrize("unit, table", [
    ("LHAudio/File.cpp", "cflags_lhaudio"), ("Lionhead/Log.cpp", "cflags_lhlog"),
])
@pytest.mark.parametrize("source, mutation", [
    ("cflags_base", 'cflags_base = ["/O1" if f == "/O2" else f for f in cflags_base]'),
    ("list(cflags_base)", 'cflags_base.append("/O1")'),
    ("cflags_base if enabled else []", 'cflags_base.append("/O1")'),
    ("{f for f in cflags_base}", 'cflags_base.append("/O1")'),
    ("{f: f for f in cflags_base}", 'cflags_base.append("/O1")'),
    ("cflags_base", 'cflags_base.append("/Gy")'),
    ("cflags_base", 'cflags_base = ["/Z7" if f == "/Zi" else f for f in cflags_base]'),
])
def test_inherited_conditional_flags_refused(work, unit, table, source, mutation):
    text = f"""
cflags_base = ["/Zi", "/GR", "/O2"]
if config.version == "BW1W120":
    {mutation}
shared = {source}
cflags_lhaudio = [*(f.replace("old", "new") for f in shared if f != "/GR"), "/GX"]
cflags_lhlog = [f for f in shared if f != "/GR"]
""" + CONFIGURE.replace("cflags_audio", "cflags_lhaudio")
    (work / "configure.py").write_text(text, encoding="utf-8")
    (work / "build.ninja").write_text(NINJA, encoding="utf-8")
    graph = Ninja(work, {**TREES, "BW1W130": TREES["BW1W120"]})
    assert graph.for_unit("BW1W130", "Black/Other.cpp").compiler == "ICC/5.0.1"
    with pytest.raises(AdapterError, match=f"unknown flag override for {table}"):
        graph.for_unit("BW1W120", unit)


@pytest.mark.plant
@pytest.mark.parametrize("mutation", [
    "other, cflags_audio = pair", "[other, [*cflags_audio]] = pair",
    "cflags_audio[:] = replacement", "cflags_audio[i] = flag", "cflags_audio[i] += suffix",
    "del cflags_audio[i]", "result = cflags_audio.append('/Gy')", "cflags_audio.extend(more)",
    "cflags_audio.insert(0, flag)", "removed = cflags_audio.pop()", "cflags_audio.remove(flag)",
    "cflags_audio.clear()", "cflags_audio.sort()", "cflags_audio.reverse()",
    "cflags_audio.update(more)", "cflags_audio.setdefault(key, value)",
])
def test_nested_conditional_flag_mutation_refused(work, mutation):
    text = CONFIGURE + f"""
if outer:
    if first:
        pass
    elif second:
        {mutation}
"""
    (work / "configure.py").write_text(text, encoding="utf-8")
    (work / "build.ninja").write_text(NINJA, encoding="utf-8")
    with pytest.raises(AdapterError, match="unknown flag override for cflags_audio"):
        Ninja(work, TREES).for_unit("BW1W120", "LHAudio/File.cpp")


@pytest.mark.plant
@pytest.mark.parametrize("build, unit, operand", [
    ("BW1W120", "Lionhead/Log.cpp", "Log.cpp"),
    ("BW1W130", "Black/Other.cpp", r"src\Black\Other.cpp"),
])
def test_relative_operand_reaches_compiler_in_staging_folder(work, build, unit, operand):
    (work / "configure.py").write_text(CONFIGURE + LAYOUT, encoding="utf-8")
    ninja = NINJA.replace("cl6_map = src", f"cl6_map = {work / 'src'}")
    (work / "build.ninja").write_text(ninja, encoding="utf-8")
    roots = (work / "src", work / "include files")
    for root in roots:
        root.mkdir()
        (root / "test.h").touch()
    snapshot = create_snapshot(work, "wave", roots, ())
    with patch("matching.bench_5ver.load_object"), UnitCompiler(work, snapshot) as compiler:
        job = compiler.job_of(build, unit)
    stage = work / "stage"
    stage.mkdir()

    def observe(command, *, cwd, **kwargs):
        assert command.count(operand) == 1 and cwd == stage
        assert (cwd / operand).read_bytes() == b"__FILE__"
        assert str(snapshot / "headers/include files") in command
        if "/c" in command:
            assert command[command.index("/c") + 1] == operand
            (cwd / "work.obj").touch()
        return SimpleNamespace(returncode=0)

    with patch("matching.multi_ver.SandboxExec.run", side_effect=observe):
        assert preprocessed(job, b"__FILE__", stage) == (b"", "")
        assert run_compiler(job, b"__FILE__", stage) == stage / "work.obj"


@pytest.mark.plant
def test_real_module_headers_and_icc_include_versions():
    if not (BW1_ROOT / "build.ninja").is_file():
        pytest.skip("BW1 checkout unavailable")
    graph = Ninja(BW1_ROOT, source_trees(BW1_ROOT))
    for build in WINDOWS_BUILDS:
        log = graph.for_unit(build, "Lionhead/LHLog/ver4.0/LHVersion.cpp")
        audio = graph.for_unit(build, "Lionhead/LHAudio/ver7.0/LHAudioBank.cpp")
        icc = graph.for_unit(build, "Lionhead/LH3DLib/development/LH3DP3.cpp")
        log_path = {"BW1W100": r"c:\dev\libs\lhall\released\headers",
                    "BW1W120": r"C:\dev\Libs\LHALL\RELEASED\Headers",
                    "BW1W130": r"C:\dev\Libs\LHALL\RELEASED\Headers"}.get(build, r"c:\DEV\LIBS\LHALL\RELEASED\HEADERS")
        for recipe in (audio, graph.pch_builder(build, audio), log):
            expected = log_path if recipe is log else r"C:\DEV\LIBS\LHALL\RELEASED\HEADERS"
            assert expected in recipe.flags, (build, recipe.unit)
            assert rf"src\LHALL\Released\Headers={expected}" in recipe.path_map
        version = "6.4" if build in ("BW1W100", "BW1W110") else "6.5"
        assert [f for f in icc.flags if "compilers/MSVC/" in f] == [f"build/compilers/MSVC/{version}/include"]
        assert "build/compilers/ICC/5.0.1/include" in icc.flags
        if build in ("BW1W120", "BW1W130"):
            assert log.source == "LHVersion.cpp"
