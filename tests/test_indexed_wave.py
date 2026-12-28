"""Live round trips through the same compiler, packet and sealed checks used for an indexed wave."""
from dataclasses import replace

import pytest

import dp
from compilers.registry import load_registry
from core.filelock import write_json
from core.indexed_plants import ps2_fixture, win_tables
from core.prepare import prepare
from core.schema import PROJECT_SCHEMA, BinarySpec, BuildSpec, ProjectConfig
from core.wave_check import check_builds, read_spec
from core.wave_project import compile_flags, load_wave, wave_hooks
from matching.doctor import rules_for
from matching.multi_ver import compiler_environment
from matching.variant_compile import CompilerBackend
from symbols.ps2_fixture import BASE
from tests.binary_fixtures import COFF_TEXT, Sec, pe_file


def test_indexed_plants():
    assert dp.main(["map-functions", "--plant"]) == 0


@pytest.mark.parametrize("ee", [True, False])
def test_indexed_round_trip(work, ee, monkeypatch):
    compiler = "mwps2_3.0b52_030722" if ee else "msvc7.1"
    resolved = load_registry().resolve(compiler)
    if not resolved.toolchain:
        pytest.skip(f"{compiler} unavailable")
    arch = "mips_32_le" if ee else "x86_32"
    assert rules_for(arch, compiler)
    flags = ("-O3,p",) if ee else ("/O2", "/Gy")
    backend = CompilerBackend(resolved.toolchain, compile_flags(flags, resolved.spec.family))
    name = "CountEntries"
    src = f'extern "C" int {name}(int a) {{ return a + 3; }}'
    if not ee:
        src = "struct Group { int CountEntries(int); }; int Group::CountEntries(int a) { return a + 3; }"
    obj = backend.compile_one(src)
    code = obj.slice_symbol(name if ee else "?CountEntries@Group@@QAEHH@Z").raw_bytes
    if ee:
        build = ps2_fixture(work, code)
    else:
        (work / "pe").write_bytes(pe_file([Sec(".text", code, COFF_TEXT, va=0x401000)]))
        tables = win_tables(work, len(code))
        build = BuildSpec("win", "target", "pe", arch, (BinarySpec("pe", "pe"),), compiler,
                          base_cflags=flags, function_inputs={k: v.name for k, v in tables.items()})
    address = BASE if ee else 0x401000
    (work / "labels").write_text(f"part\taddress\tname\nmain\t{address:#x}\t{name}")
    build.function_inputs["labels"] = "labels"
    write_json(work / "project.json", ProjectConfig(PROJECT_SCHEMA, "test", "indexed", build.id, (build,)).to_json())
    assert dp.main(["onboard", "--project", str(work)]) == 0
    assert dp.main(["map-functions", "--project", str(work)]) == 0
    prepare(work, bounds=(3, 1, 256), broker_factory=lambda *_: None)
    root, specs, _ = load_wave(work)
    spec = specs[name]
    metrics = {}
    hooks = wave_hooks(specs, metrics=metrics)
    folder = root / "packet"
    folder.mkdir()
    for file, text in hooks.prepare(spec.task).sealed_files().items():
        (folder / file).write_bytes(text.encode())
    builds, _ = read_spec(folder)
    assert builds[0].key(src.encode()) == spec.sealed_builds()[0].key(src.encode())
    monkeypatch.delenv("LM_LICENSE_FILE", raising=False)
    env = compiler_environment(builds[0].job, folder)
    assert env["TEMP"] == env["TMP"] == str(folder)
    if ee and resolved.toolchain.ps2_license_file:
        assert env["LM_LICENSE_FILE"] == resolved.toolchain.ps2_license_file
    else:
        assert "LM_LICENSE_FILE" not in env
    result = check_builds(builds, src.encode())
    assert result.verified, result.detail
    dirty = src.replace("int a", "int value_00123000").replace("return a", "return value_00123000")
    refused = check_builds(builds, dirty.encode())
    assert not refused.verified and "address-in-name" in refused.detail
    wrong = src.replace("+ 3", "+ 4").encode()
    miss = hooks.check(spec.task, wrong)
    assert miss.compared and not miss.verified
    hooks.subtier_6d(spec.task, wrong, miss)
    assert metrics[name]["compiler_runs"] >= 1
    if ee:
        bad = replace(builds[0], program=replace(builds[0].program, part="west"))
        assert not check_builds([bad], src.encode()).verified
        (work / "overlays").write_bytes(b"changed")
        assert not check_builds(builds, src.encode()).verified
    else:
        from matching.verify_inputs import project_inputs
        _, table = project_inputs(root, build.id)
        assert table.size_of(name) == len(code)
        tables["returns"].write_text(f"address\tsize\tverdict\n0x401000\t{len(code)}\tcontradicts")
        with pytest.raises(ValueError, match="unknown or repeated function"):
            load_wave(work)
