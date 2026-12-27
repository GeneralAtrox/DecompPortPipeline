"""Small generated BW1 configurations for the build and split gates. No tools run."""
from pathlib import Path
from unittest.mock import patch

from projects.bw1_layout import SourceTrees, binary_specs
from projects.bw1_ninja import Ninja
from projects.bw1_split_inputs import DTK, first_with

NINJA = r"""
compiler_version = MSVC\6.4
cl_exe = cl.exe
base = /DVERSION_BW1W110 /I "include files"
rule cl_pch
  command = build\compilers\$compiler_version\$cl_exe /nologo $cflags /Yc$pch_header /Fp$out /c $in
build build\BW1W110\First.pch: cl_pch src\Black\First.cpp
  cflags = $base /DPCH_BUILD /Fdbuild\First.pdb
  pch_header = First.h
rule cl_label
  command = build\compilers\$compiler_version\$cl_exe /nologo $cflags /c $in /Fo$out && label-objects.py
build build\BW1W110\src\Black\Alignment.o: cl_label src\Black\Alignment.cpp
  cflags = $base /O1 $
    /YuFirst.h /FIFirst.h /Fpbuild\BW1W110\First.pch
  pdb = build\First.pdb
build build\BW1W110\src\Black\Other.o: cl_label src\Black\Other.cpp
  compiler_version = ICC\5.0.1
  cl_exe = icl.exe
  cflags = $base /Qvc6 /DOTHER=1
build build\BW1W120\src\Black\Other.o: cl_label src\Black\Other.cpp
  compiler_version = MSVC\6.5
  cflags = /DVERSION_BW1W120 /G6
"""
TREES = dict.fromkeys(("BW1W110", "BW1W120"), SourceTrees({"Black": r"C:\Old\Black"}, r"C:\Headers"))


def build_tables(root: Path) -> tuple[dict[str, bool], dict[str, bool]]:
    default = Ninja(root, TREES).for_unit("BW1W120")
    (root / "build.ninja").write_text(NINJA, encoding="utf-8")
    ninja = Ninja(root, TREES)
    first = ninja.for_unit("BW1W110")
    other = ninja.for_unit("BW1W110", "Black/Other.cpp")
    later = ninja.for_unit("BW1W120", "Black/Other.cpp")
    faults = {
        "consumer flags leaked to PCH": "/O1" in ninja.pch_builder("BW1W110", first).flags,
        "other unit inherited PCH": other.pch is not None or "/O1" in other.flags,
        "other unit inherited compiler": other.compiler_id != "icc5.0.1",
        "other build inherited switches": "/DOTHER=1" in later.flags or later.compiler_id != "msvc6.5_sp5",
        "post-compile command leaked into flags": any("label" in f for f in first.job_flags()),
    }
    controls = {
        "PCH producer": "/DPCH_BUILD" in ninja.pch_builder("BW1W110", first).flags,
        "no Ninja": default.pch is not None and "/DVERSION_BW1W120" in default.flags,
        "Ninja quoting and continuations": "include files" in first.flags and first.pch.pch_name == "First.pch",
        "unit compiler": other.toolchain.binaries[0].name == "icl.exe" and "/DOTHER=1" in other.flags,
        "temp PDB": r"/Fd{tmp}\First.pdb" in first.job_flags(),
    }
    for build, name, file in (("BW1M119", "LHCombined Release", "orig/game:LHCombined Release"),
                              ("BW1W120", "LHLog", "LHLogR.dll")):
        folder = root / "config" / build
        folder.mkdir(parents=True)
        (folder / "config.yml").write_text(
            f"object: orig/game\nhash: {'a' * 40}\nmodules:\n- name: {name}\n  object: {file}\n  hash: {'b' * 40}\n"
            f"  symbols: config/{build}/{name}/symbols.txt\n  splits: config/{build}/{name}/units.txt\n", encoding="utf-8")
        retail = {"orig/game.exe": "c" * 40, "orig/LHLogR.dll": "b" * 40} if build == "BW1W120" else None
        main, module = binary_specs(root, build, retail)
        faults[f"{name} took main symbols"] = main.symbols_path == module.symbols_path
        controls[f"{name} own lists"] = (module.symbols_path == str(folder / name / "symbols.txt")
                                         and module.splits_path == str(folder / name / "units.txt"))
    tools = root / "build/tools"
    tools.mkdir(parents=True)
    for name in ("dtk.exe", "dtk"):
        (tools / name).touch()
    for platform, name in (("linux", "dtk"), ("win32", "dtk.exe")):
        with patch("sys.platform", platform):
            faults[f"{platform} wrong dtk"] = first_with(root, root, DTK).name != name
    (tools / "dtk").unlink()
    with patch("sys.platform", "darwin"):
        controls["alternate dtk"] = first_with(root, root, DTK) == tools / "dtk.exe"
    return faults, controls
