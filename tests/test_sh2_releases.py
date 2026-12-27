"""The releases of SHC in `C:/Tools/shc-releases`: which files each has, and that each compiles."""
from __future__ import annotations

from pathlib import Path

import pytest

from compilers.catalogue import CATALOGUE
from compilers.registry import CompilerRegistry
from compilers.sh2_drivers import DEFAULT_ROOTS, Sh2Compiler, check_flags, find_compiler
from tests.sh2_workspace import compiled, stage_of

RELEASES = Path("C:/Tools/shc-releases")
R26, SF3, R26_FLAT = "shc_5.0_r26", "External/sfIII-cps3-decomp/bin", "shc-v5.0r26/bin"
PLACES = {
    "shc_5.0_r10": "shc-v5.0r10/bin", R26: R26_FLAT, "shc_5.0_r32": "shc-v5.0r32/bin",
    "shc_5.1_r03": "shc-v5.1r03/bin",
}  # fmt: skip
STAGES = ("shcmdl.exe", "shcpep.exe", "shcgen.exe", "shcasm.exe")
# A header of its own, a table, a call, a switch and a division, which calls a helper of SHC
SOURCE = """#include <machine.h>
extern int table[]; extern int scale(int);
int sum_to(int n, short *p) { int i, total = 0x12345;
for (i = 0; i < n; i++) { total += table[i] * p[i]; p[i] = (short)(total / 7); }
switch (n) { case 0: return 1; case 1: return scale(total); case 2: return 9; case 3: total ^= 5;
break; case 4: return -3; case 5: return total + 1000; } return total; }
"""


def put(folder: Path, names) -> None:
    for name in names:
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"MZ")


@pytest.mark.parametrize("name", PLACES)
def test_a_release_needs_exactly_the_files_of_its_folder(name, tmp_path):
    files, folder = CATALOGUE[name].files_in(PLACES[name]), tmp_path / PLACES[name]
    put(folder, files)
    registry = CompilerRegistry(roots=(tmp_path,))
    assert registry.resolve(name).toolchain.binaries == tuple(folder / file for file in files)
    assert files[0] == "shc.exe" and set(STAGES) <= set(files)
    for file in files:
        (folder / file).unlink()
        found = registry.resolve(name)
        assert found.kind == "missing" and f"lacks {file}" in found.reason
        put(folder, [file])


@pytest.mark.plant
def test_plant_stages_rebuilt_by_others_are_not_release_26(tmp_path):
    """In that project they have the plain names, and those of Hitachi are in `original`."""
    flat = CATALOGUE[R26].files_in(R26_FLAT)
    put(tmp_path / SF3, flat)
    registry = CompilerRegistry(roots=(tmp_path,))
    assert registry.resolve(R26).kind == "missing"
    put(tmp_path / R26_FLAT, flat)
    assert registry.resolve(R26).toolchain.binaries[-1] == tmp_path / R26_FLAT / "shcasm.exe"
    put(tmp_path / SF3 / "original", STAGES)
    binaries = registry.resolve(R26).toolchain.binaries
    assert binaries[-1] == tmp_path / SF3 / "original" / "shcasm.exe"


@pytest.mark.parametrize("name", PLACES)
def test_every_release_on_this_machine_is_found_and_compiles(name):
    if not (RELEASES / PLACES[name]).is_dir():
        pytest.skip("not on this machine")
    assert RELEASES in DEFAULT_ROOTS
    found, reason = find_compiler(name, CompilerRegistry(roots=(RELEASES,)))
    assert found, reason
    assert {path.parent for path in found.files} == {RELEASES / PLACES[name]}
    unit = compiled(name, SOURCE, ["-optimize=1"]).unit()
    assert (unit.format_name, unit.arch, unit.endianness) == ("sysrof", "sh2_be", "big")
    assert [symbol.name for symbol in unit.symbols if symbol.is_function] == ["sum_to"]
    code = next(section for section in unit.sections if section.executable)
    targets = {site.target_name for site in unit.relocs_by_section[code.index]}
    assert {"table", "scale"} <= targets


@pytest.mark.plant
def test_dreamcast_flags_are_for_shc_only():
    with pytest.raises(ValueError, match="requires SHC"):
        Sh2Compiler("probe", "gnu_sh", ()).dreamcast_flags()
    compiler = Sh2Compiler("probe", "shc", ())
    flags = compiler.dreamcast_flags()
    assert flags == (
        "-cpu=sh4", "-endian=little", "-fpu=single", "-division=cpu", "-round=nearest",
        "-pic=0", "-macsave=0", "-optimize=1", "-size", "-string=const", "-section=p=P,c=C,d=D,b=B",
    )
    assert compiler.dreamcast_flags(align16=True) == (*flags, "-align16")
    check_flags(compiler.dreamcast_flags(align16=True))


@pytest.mark.parametrize("name", ["shc_5.1_r04", "shc_5.1_r11"])
def test_dreamcast_shc_replaces_the_target_for_only_one_compile(name):
    stage = stage_of(name)
    source = "int f(int x) { return x + 1; }\n"
    for align in (False, True):
        flags = stage.compiler.dreamcast_flags(align16=align)
        made = stage.compile(source, fixed=flags)
        assert made.command[1:-2] == flags
        unit = made.unit()
        assert (unit.arch, unit.endianness) == ("sh4_le", "little")
    default = stage.compile(source)
    assert default.command[1:-2] == ("-cpu=sh2", "-endian=big")
    assert default.unit().arch == "sh2_be"
