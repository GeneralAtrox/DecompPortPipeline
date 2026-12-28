"""SHC release layouts and CPU selection across SuperH compilers."""
from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock

import pytest

import dp
from compilers.sh2 import cpu_plants as probe, matrix as sh2_matrix
from compilers.catalogue import CATALOGUE
from compilers.registry import CompilerRegistry
from compilers.sh2.drivers import DEFAULT_ROOTS, Sh2Compiler, Stage, check_flags, find_compiler, full_flags
from compilers.sh2.matrix import AXES, Anchor, Axis, MatrixResult, Trial, Vector, run_matrix
from formats.flat_image import FlatSpec, parse_flat_image
from matching.multi_ver import CompileError
from matching.sh.fixtures import TEXT_VA
from matching.sh.function import FunctionMatch
from matching.sh.link import link
from matching.sh.verify import OPCODE, SIZE, ShIssue, ShReport
from projects.sh2 import cpu_plants as verify
from projects.sh2.manifest import UnitResult
from tests.sh2_workspace import compiled, compiler, same_folder, stage_of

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


def test_game_header_precedes_cached_sdk_and_does_not_persist():
    stage = stage_of(R26)
    source = "#include <machine.h>\n#ifndef FROM_GAME\n#define FROM_GAME 4\n#endif\nint f(void) { return FROM_GAME; }\n"
    with_game = stage.compile(source, headers={"machine.h": "#define FROM_GAME 8\n"})
    sdk_only = stage.compile(source)
    def code(made):
        return next(section.data for section in made.unit().sections if section.executable)

    assert code(with_game) == code(stage.compile("int f(void) { return 8; }\n"))
    assert code(sdk_only) == code(stage.compile("int f(void) { return 4; }\n"))


ANCHOR = Anchor(probe.FUNCTION, TEXT_VA, "multiply", probe.SOURCE)
FAILURE = "compiler failed before comparison"


def test_default_shc_probe_finds_sh1(monkeypatch):
    monkeypatch.setattr(sh2_matrix, "staged", same_folder)
    unit = compiled(R26, probe.SOURCE, ["-cpu=sh1", "-optimize=1"]).unit()
    symbols = {"_muli": 0x06050000}
    linked = link(unit, {".text": TEXT_VA}, symbols)
    assert not linked.errors
    image = parse_flat_image(linked.sections[".text"].data, FlatSpec(TEXT_VA))
    result = run_matrix(image, [ANCHOR], [compiler(R26)], symbols, workers=1)
    assert result.best.exact == 1 and len(result.trials) <= 20
    assert result.as_json()["winning_profile"]["base_flags"] == [
        "-cpu=sh1", "-endian=big", "-optimize=1"
    ]
    assert any("-cpu=sh2" in t.flags and not t.exact for t in result.trials)


@pytest.mark.parametrize("required", [(), ("-cpu=sh1",), ("-size", "-noinline")])
def test_shc_shortcut_preserves_winner_and_open_flags(monkeypatch, required):
    def attempt(stage, vector, flags, *args):
        exact = set(required) <= set(flags)
        return Trial(vector, flags, {ANCHOR.name: FunctionMatch(exact, float(exact), 1)})

    monkeypatch.setattr(sh2_matrix, "staged", lambda _: nullcontext(Mock(spec=Stage)))
    monkeypatch.setattr(sh2_matrix, "_try", attempt)
    args = (parse_flat_image(bytes(8), FlatSpec(TEXT_VA)), [ANCHOR], [Sh2Compiler(R26, "shc", ())])
    result = run_matrix(*args, workers=1)
    exhaustive = run_matrix(*args, axes={"shc": AXES["shc"]}, workers=1)
    assert result.as_json() == exhaustive.as_json()
    assert result.best.exact == 1
    if "-cpu=sh1" not in required:
        assert "-cpu=sh2" in result.best.flags
        assert any(row["axis"] == "cpu" for row in result.undistinguished)


@pytest.mark.plant
@pytest.mark.parametrize("family, flag", [("gnu_sh", "-m1"), ("shc", "-cpu=sh1")])
def test_no_default_when_only_cpu_is_refused(monkeypatch, family, flag):
    stage = Mock(spec=Stage)
    stage.compile.side_effect = [None, CompileError("unsupported CPU")]
    monkeypatch.setattr(sh2_matrix, "staged", lambda _: nullcontext(stage))
    axes = (Axis("optimize", AXES[family][0].options[:1]), Axis("cpu", ((flag,),)))
    image = parse_flat_image(bytes(8), FlatSpec(TEXT_VA))
    result = run_matrix(image, [ANCHOR], [Sh2Compiler("cc", family, ())], axes={family: axes}, workers=1)
    assert stage.compile.call_count == 2 and result.refused_flags == {"cc": (flag,)}
    assert not result.trials and result.as_json()["winning_profile"] is None


@pytest.mark.plant
@pytest.mark.parametrize("flag", ["-m", "-m=", "-m=1", "-msh1", "-m1e", "-mlittle", "-cpu=", "-cpu", "-cpu-sh1"])
def test_malformed_cpu_selector_is_rejected_before_compiling(flag, tmp_path, capsys):
    family, name = ("shc", R26) if flag.startswith("-c") else ("gnu_sh", "gnu_sh_2.6.3")
    with pytest.raises(ValueError, match="is not for the Saturn"):
        full_flags(family, [flag])
    manifest = verify._write(tmp_path, bytes(8), name, [flag])
    assert dp.main(["sh2-verify", "--manifest", str(manifest)]) == 2
    assert repr(flag) in capsys.readouterr().err


@pytest.mark.plant
@pytest.mark.parametrize("count, text", [(0, FAILURE), (1, FAILURE), (0, "+0x0: mov | mul.l")])
def test_probe_needs_instruction_evidence_for_every_trial(monkeypatch, count, text):
    def probed(cpu):
        other = "-m1" if cpu == "-m2" else "-m2"
        matches = (FunctionMatch(False, 0.0, 1, ("+0x0: mov | mul.l",)),
                   FunctionMatch(False, 0.0, count, (text,)))
        trials = tuple(Trial(Vector("cc", (i,)), (other,), {ANCHOR.name: m}) for i, m in enumerate(matches))
        return MatrixResult("blocked_missing_toolchain", "", (ANCHOR,), trials, {})

    monkeypatch.setattr(probe, "_probed", probed)
    assert [o.refused for o in probe._other_cpu()] == [False, False]


@pytest.mark.plant
@pytest.mark.parametrize("code, checked, error", [
    (None, 0, FAILURE), (OPCODE, 0, ""), (OPCODE, 8, FAILURE), (SIZE, 8, ""),
])
def test_verify_needs_compared_bytes_and_opcode_evidence(monkeypatch, code, checked, error):
    report = ShReport((ShIssue(code, TEXT_VA, "difference"),), (ANCHOR.name,), checked) if code else None
    monkeypatch.setattr(verify, "_verified", lambda *_: UnitResult("a.c", report, error))
    assert [o.refused for o in verify._other_cpu()] == [False, False, False]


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
    check_flags(compiler.dreamcast_flags(align16=True), "shc", allow_dreamcast=True)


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
