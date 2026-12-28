"""Live round trips through the same compiler, packet and sealed checks used for an indexed wave."""
from dataclasses import replace

import pytest

import dp
from compilers.registry import load_registry
from core.filelock import write_json
from core.onboard.indexed_plants import ps2_fixture, win_tables
from core.onboard.prepare import prepare
from core.schema import PROJECT_SCHEMA, BinarySpec, BuildSpec, ProjectConfig
from core.wave.check import check_builds, read_spec
from core.wave.project import compile_flags, load_wave, wave_hooks
from matching.doctor.doctor import rules_for
from matching.multi_ver import compiler_environment
from matching.variant_compile import CompilerBackend
from symbols.ps2.fixture import BASE
from tests.binary_fixtures import COFF_TEXT, Sec, pe_file


def test_indexed_plants():
    assert dp.main(["map-functions", "--plant"]) == 0


def test_command_limits_and_handoff():
    from core.onboard.indexed_plants import command_session

    read = "import json,sys; data=json.load(sys.stdin); assert 'work.cpp' in data['prompt']; "
    answer = "print(json.dumps(dict(source='int f(){return 3;}',tokens=7)))"
    stalled = command_session(read + answer)
    assert stalled.outcome == "STALL_CUTOFF" and stalled.attempts == 2 and stalled.output_tokens == 14
    assert stalled.handoff == "subtier_6d"
    capped = command_session(read + "assert data['max_tokens']==7; " + answer, cap=7)
    assert capped.outcome == "TOKEN_CAP" and capped.attempts == 1
    slow = command_session("import time; time.sleep(10)", timeout=.15)
    assert slow.outcome == "STALL_CUTOFF" and slow.attempts == 2 and slow.output_tokens == 0


@pytest.mark.parametrize("script", [
    "open('check.py','w').close()",
    "open('lean_context.h','w').close(); raise SystemExit(1)",
    "print('{\"source\":\"ok\", \"tokens\":1, \"check.py\":\"no\"}')",
    "print('{\"source\":\"#include <../x.h>\", \"tokens\":10}')",
])
def test_command_tamper(script):
    from core.onboard.indexed_plants import command_session

    result = command_session(script)
    assert result.outcome == "TAMPER" and result.handoff is None and not result.accepted
    assert result.best_source == b"int f(){return 0;}" and not result.tried


def test_command_rejects_oversize_before_json_or_check():
    from core.onboard.indexed_plants import command_session

    result = command_session("print('a'*200000)")
    assert result.outcome == "TOKEN_CAP" and result.attempts == 1 and not result.tried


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


def test_wave_scale_and_overlay_edges(work, monkeypatch):
    """Time task and compile job loading and a complete history sweep after synthetic ingestion."""
    import time
    from types import SimpleNamespace as NS

    from core.wave import project
    from core.wave.orch_attempts import AttemptLedger, AttemptRecord, _line_of
    from core.wave.orch_types import Hooks
    from core.wave.orch import order_tasks
    from core.onboard.prepare_inputs import Program

    count = 10_000
    build = BuildSpec("ee", "target", "ps2", "mips_32_le", (BinarySpec("main", "main"),), "mwps2")
    config = ProjectConfig(PROJECT_SCHEMA, "test", "indexed", build.id, (build,))
    workspace = NS(root=work, project=config, output=work)
    programs, binaries = [], []
    for primary, part in enumerate(("west", "pal/0")):
        binary = NS(key=part, primary=bool(primary), part=part, build=build, indexed={}, data=b"", path=work)
        programs.append(Program(binary))
        binaries.append(dict(key=part, units={}, declared={}, fingerprint=dict(compiler_id="mwps2", mode_cap="mode_c")))
    overlay, main = programs
    rows = []
    packets = work / project.OUTPUT
    packets.mkdir(parents=True)
    for i in range(count):
        name = f"f{i}"
        owner = main if i == 0 else overlay
        owner.names[i] = name
        owner.functions[name] = NS(binary=owner.binary, unit="u", va=i, record=NS(raw_bytes=bytes(4)))
        if i:
            owner.callers[i - 1] = [name]
        rows.append(dict(name=name, unit="u", starter=f"{i}.cpp", dossier=f"{i}.md"))
        (packets / f"{i}.cpp").write_text(f"int {name}(){{return 0;}}")
        (packets / f"{i}.md").write_text(f"# {name}")
    write_json(packets / "index.json", dict(schema=project.INDEX_SCHEMA, ingest_key="k", functions=rows))
    monkeypatch.setattr(project, "open_workspace", lambda _: workspace)
    monkeypatch.setattr(project, "ingest", lambda _: (dict(key="k", binaries=binaries), None))
    monkeypatch.setattr(project, "current_symbols", lambda *_: {})
    monkeypatch.setattr(project, "load_programs", lambda *a, **kw: programs)
    monkeypatch.setattr(project, "toolchain_of", lambda *_: NS(stamp="synthetic"))
    monkeypatch.setattr("core.onboard.indexed_inputs.original_files", lambda *_: ())
    attempts = AttemptLedger(work)
    attempts.log.parent.mkdir(exist_ok=True)
    with attempts.log.open("wb") as log:
        for row in rows:
            record = AttemptRecord(row["name"], "h", "UNMATCHED", .5, "t", "a"*64, ("b"*64,), "c"*64)
            log.write((_line_of(record) + b"\n") * 5)
    start = time.perf_counter()
    _, specs, _ = load_wave(work)
    loaded = time.perf_counter()
    with attempts.wave(Hooks(None, None)):
        assert all(len(attempts.history(name)) == 5 for name in specs)
    end = time.perf_counter()
    print(f"10k wave {loaded-start:.3f}s, 50k history {end-loaded:.3f}s, total {end-start:.3f}s")
    assert len(specs) == count and all(s.task.mode_cap == "mode_c" for s in specs.values())
    assert all(len(s.builds) == 1 for s in specs.values())
    assert specs["f1"].starter == "int f1(){return 0;}" and specs["f1"].dossier == "# f1"
    assert specs["f1"].task.callees == ("f0",)
    assert specs["f9999"].task.callees == ("f9998",)
    assert [t.fn_id for t in order_tasks([specs["f1"].task, specs["f0"].task])] == ["f0", "f1"]
