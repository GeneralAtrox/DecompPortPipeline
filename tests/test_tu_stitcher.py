"""Exercise the publication boundary against real MSVC output and wave records."""
import argparse
import hashlib
import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from core.filelock import read_json, write_json
from core.tu.cli import add_stitch_command, run_stitch
from core.tu.stitch import load_matched_ledger_sources, stitch_proven_tu
from core.tu.stitch_plants import carbon_case, ledger_fixture, save_sources
from core.wave.check import Build
from core.wave.project import FunctionSpec
from core.wave.orch_support import ledger_path
from core.worker.policy import STRICT
from formats import FormatError, load_object
from matching.fast_verify import verify_object_against_target
from matching.msvc_sym import msvc_cpp_keys
from matching.multi_ver import run_compiler


def cli(*args):
    parser = argparse.ArgumentParser()
    add_stitch_command(parser.add_subparsers())
    return run_stitch(parser.parse_args(["stitch", *map(str, args)]), parser)


@pytest.mark.parametrize("data", [True, False])
def test_real_wave_publication(work, data):
    case, sources = ledger_fixture(work, data)
    output = work / "result.c"
    output.write_bytes(b"previous")
    result = stitch_proven_tu(*case, workspace=work, headers=(work,), address_build_tag="BUILD1",
                              output_path=output)
    assert result.stitched_verified, result.reasons
    assert result.output_path == str(output)
    assert output.read_bytes() == result.stitched_source.encode()
    assert result.stitched_sha256 == hashlib.sha256(output.read_bytes()).hexdigest()
    assert result.ordered_fn_ids == tuple(sources)
    assert result.includes == ('#include "shared.h"',)
    assert result.hoisted_decls == ("extern int first(void);",)
    assert result.stitched_source.count("shared.h") == 1
    assert [line for line in result.stitched_source.splitlines() if line.startswith("//")] == [
        f"// BUILD1 {va:08x}" for va in (4096, 4112, 4128)
    ]
    proof = json.loads(json.dumps(result.to_json()))["verify_report"]
    assert proof["verified"] and len(proof["functions"]) == 3
    assert len(proof["data_items"]) == int(data)
    if data:
        assert proof["data_items"][0]["exact_bytes"]


@pytest.mark.plant
def test_isolated_matches_cannot_authorize_inlined_caller(work, monkeypatch):
    (tu, linked, job), inputs = carbon_case()
    for fn, fragment in zip(tu.ordered_functions, inputs):
        unit = load_object(run_compiler(job, fragment.source.encode(), work))
        match = verify_object_against_target(linked, unit, fn.name, va=fn.va, size=fn.size)
        assert match.verified and match.exact_bytes and match.exact_relocs
    assert unit.slice_symbol("_twice").raw_bytes[5] == 0xe8
    assert next(iter(unit.relocs_by_section.values()))[0].target_name == "_increment"
    compiled = []

    def observe(*args):
        compiled.append(load_object(*args))
        return compiled[-1]

    monkeypatch.setattr("core.tu.stitch.load_object", observe)
    out = work / "merged.c"
    report = stitch_proven_tu(tu, linked, job, fragments=inputs[::-1], output_path=out)
    assert not report.stitched_verified and not out.exists()
    assert report.verify_report.functions[0].verified
    assert not report.verify_report.functions[1].verified
    assert not compiled[0].relocs_by_section
    assert compiled[0].slice_symbol("_twice").raw_bytes.hex() == "8b4424048d440002c3"


@pytest.mark.parametrize("outcome", [
    "UNMATCHED", "MODE_C_ACCEPTED", "MODE_B_CAPPED", "HEADER_REQUEST", "TAMPER", "RETRY",
    "MATCHED", "MATCHEDLY",
])
def test_refuse_nonmatches(work, outcome):
    case, _ = ledger_fixture(work)
    path = ledger_path(work)
    ledger = read_json(path)
    ledger["functions"]["second"]["outcome"] = outcome
    write_json(path, ledger)
    report = stitch_proven_tu(*case, workspace=work)
    assert outcome in report.reasons[0] and not report.stitched_source


@pytest.mark.parametrize("fault", ["entry", "file", "digest", "malformed", "missing"])
def test_incomplete_ledger_preserves_output(work, fault):
    case, _ = ledger_fixture(work)
    path = ledger_path(work)
    ledger = read_json(path)
    entry = ledger["functions"]["third"]
    matched = work / entry["matched_source_path"]
    if fault == "entry":
        del ledger["functions"]["third"]
        write_json(path, ledger)
    elif fault == "file":
        matched.unlink()
    elif fault == "digest":
        matched.write_bytes(matched.read_bytes() + b" ")
    elif fault == "malformed":
        path.write_bytes(b"{")
    else:
        path.unlink()
    output = work / "verified.c"
    output.write_bytes(b"prior")
    result = stitch_proven_tu(*case, workspace=work, output_path=output)
    assert result.reasons and not result.stitched_verified
    assert not result.stitched_source and not result.stitched_sha256
    assert not result.output_path and output.read_bytes() == b"prior"
    if fault == "digest":
        assert "source_sha256" in result.reasons[0]


@pytest.mark.parametrize("nested", [True, False])
def test_explicit_mapping_and_legacy_layouts(work, nested):
    (tu, _, _), _ = ledger_fixture(work)
    rows = read_json(ledger_path(work))["functions"]
    rows["other"] = rows.pop("first")
    alt = work / "custom.json"
    write_json(alt, {"entries": rows} if nested else rows)
    inputs, reasons = load_matched_ledger_sources(work, tu, ledger_path=alt,
                                                  fn_id_map={"_first": "other"})
    assert not reasons and [f.fn_id for f in inputs] == ["other", "second", "third"]


def test_cpp_aliases_and_ambiguity(work):
    (tu, _, _), _ = ledger_fixture(work)
    name = "?first@@YAHH@Z"
    key = msvc_cpp_keys(name)[0]
    fn = tu.ordered_functions[0]
    tu = replace(tu, functions=(replace(fn, name=key),))
    save_sources(work, {name: "int first(int x){return x;}"})
    assert load_matched_ledger_sources(work, tu)[0][0].fn_id == name
    save_sources(work, {name: "a", "?first@@YAXH@Z": "b"})
    assert "ambiguous" in load_matched_ledger_sources(work, tu)[1][0]


def test_bad_boundaries_and_coverage(work):
    (tu, target, job), inputs = carbon_case()
    for invalid in (inputs[:1], inputs * 2, (inputs[0], inputs[0]),
                    (inputs[0], replace(inputs[1], va=0))):
        result = stitch_proven_tu(tu, target, job, fragments=invalid)
        assert not result.stitched_source and "VA" in result.reasons[0]
    result = stitch_proven_tu(tu.to_json(), target, job, fragments=inputs)
    assert not result.stitched_verified and "ProvenTu" in result.reasons[0]


@pytest.mark.parametrize("error", ["compile", "format"])
def test_diagnostics_after_assembly(work, monkeypatch, error):
    case, fragments = carbon_case()
    if error == "compile":
        fragments = (replace(fragments[0], source="int broken = ;"), fragments[1])
    else:
        def bad_object(*args):
            raise FormatError("invalid COFF")

        monkeypatch.setattr("core.tu.stitch.load_object", bad_object)
    output = work / "fail.c"
    result = stitch_proven_tu(*case, fragments=fragments, output_path=output)
    assert result.stitched_sha256 and result.stitched_source
    assert not output.exists() and result.verify_report is None
    assert ("CompileError" if error == "compile" else "invalid COFF") in result.reasons[0]


@pytest.mark.plant
def test_cli_all_suites(capsys):
    assert cli("--plant", "--json") == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["passed"]
    assert [g["group"] for g in summary["groups"]] == ["verify", "preamble", "stitch"]
    for group in summary["groups"]:
        assert group["planted"] == group["rejected"] > 0
        assert group["controls"] > 0 and not group["survived"] and not group["refused_controls"]


def test_cli_binary(work, monkeypatch, capsys):
    (tu, target, job), _ = ledger_fixture(work)
    path = work / "tu.json"
    write_json(path, tu.to_json())
    compiler = SimpleNamespace(toolchain=job.toolchain, spec=SimpleNamespace(family="msvc"), kind="local")
    monkeypatch.setattr("compilers.registry.load_registry",
                        lambda root: SimpleNamespace(resolve=lambda name: compiler))
    monkeypatch.setattr("formats.load_binary", lambda p: target.image)
    args = ("--proven-tu", path, "--workspace", work, "--binary", work / "synthetic",
            "--compiler", "msvc7.1", "--flag", "/Od", "--flag", "/TC", "--include-dir", work,
            "--strict-pragmas", "--json")
    assert cli(*args) == 0
    assert json.loads(capsys.readouterr().out)["stitched_verified"]
    ledger_path(work).unlink()
    assert cli(*args) == 1
    assert not json.loads(capsys.readouterr().out)["stitched_verified"]


@pytest.mark.parametrize("fault", ["", "flags", "toolchain", "context", "snapshot", "policy"])
def test_cli_project(work, monkeypatch, fault):
    (tu, target, job), sources = ledger_fixture(work)
    path = work / "tu.json"
    write_json(path, tu.to_json())
    program = SimpleNamespace(key="primary", target=lambda: target, indexed=False)
    specs = {}
    checked = []

    def check(spec):
        checked.append(spec)
        if fault == "snapshot" and len(checked) == 3:
            raise PermissionError("header changed")

    monkeypatch.setattr(FunctionSpec, "assert_headers", check)
    for fn, name in zip(tu.ordered_functions, sources):
        current, lean = job, "typedef int Value;\n"
        policy = replace(STRICT, allow_asm=True, allow_tuning=True, allow_tu_local_inline=True)
        if name == "third":
            if fault == "flags":
                current = replace(job, flags=job.flags + ("/O2",))
            if fault == "toolchain":
                current = replace(job, toolchain=SimpleNamespace(stamp="other"))
            if fault == "context":
                lean = "typedef float Value;\n"
            if fault == "policy":
                policy = replace(STRICT, review_lint=True, strict_pragmas=True)
        sources[name] = sources[name].replace("shared.h", "lean_context.h")
        build = Build(current, program, fn.va, fn.size, headers=(work,))
        specs[name] = FunctionSpec(SimpleNamespace(policy=policy), (build,), "", "", lean, tu.arch, "")
    save_sources(work, sources)
    monkeypatch.setattr("core.wave.project.load_wave", lambda *a, **kw: (work, specs, []))
    if fault == "policy":
        def observe(*args, **kwargs):
            assert kwargs["policy"] == replace(STRICT, review_lint=True, strict_pragmas=True)
            assert kwargs["review_lint"]
            return SimpleNamespace(stitched_verified=True, reasons=(), stitched_sha256="digest")
        monkeypatch.setattr("core.tu.stitch.stitch_proven_tu", observe)
    elif fault:
        monkeypatch.setattr("core.tu.stitch.run_compiler", lambda *a: pytest.fail("reached compiler"))
    expected = 0 if fault in ("", "policy") else 2
    assert cli("--proven-tu", path, "--project", work / "project.json") == expected
    assert checked == list(specs.values())


def test_cli_inputs(work):
    assert cli("--map", "missing") == 2
    assert cli("--pdb", "missing", "--arch", "x86_32") == 2
    assert cli("--dtk-splits", "missing", "--arch", "x86_32") == 2
    path = work / "tu.json"
    write_json(path, carbon_case()[0][0].to_json())
    assert cli("--proven-tu", path, "--unit", "unknown") == 2
    assert cli("--proven-tu", path, "--workspace", work, "--binary", "x", "--compiler", "unknown") == 2


def test_multiple_units_need_selection(work, capsys):
    listing = work / "tiny.map"
    listing.write_text(".text section layout\n 00000000 000004 00001000 4 f\ta.o\n"
                       " 00000004 000004 00001004 4 g\tb.o\n")
    args = ("--map", listing, "--arch", "x86_32")
    assert cli(*args) == 2
    assert "multiple units" in capsys.readouterr().err
    assert cli(*args, "--unit", "b.o") == 2
    assert "--workspace" in capsys.readouterr().err


@pytest.mark.parametrize("fault", ["pragma", "ODR"])
def test_ledger_conflict_precedes_compile(work, monkeypatch, fault):
    case, sources = ledger_fixture(work)
    if fault == "pragma":
        sources["second"] += '#pragma optimize("",off)\n'
    else:
        sources["second"] += "struct Pair { int a; };\n"
        sources["third"] += "struct Pair { long b; };\n"
    save_sources(work, sources)
    monkeypatch.setattr("core.tu.stitch.run_compiler", lambda *a: pytest.fail("reached compiler"))
    report = stitch_proven_tu(*case, workspace=work)
    assert not report.stitched_source and not report.stitched_sha256
    assert ("pragma_bleed" if fault == "pragma" else "Pair") in report.reasons[0]


@pytest.mark.parametrize("bad", ["../secret", "a/../../secret", "C:/secret", r"C:secret", "other/f.cpp"])
def test_ledger_paths(work, bad):
    (tu, _, _), _ = ledger_fixture(work)
    path = ledger_path(work)
    ledger = read_json(path)
    ledger["functions"]["first"]["matched_source_path"] = bad
    write_json(path, ledger)
    _, reasons = load_matched_ledger_sources(work, tu)
    assert "unsafe" in reasons[0] or "outside" in reasons[0]


@pytest.mark.parametrize("text", [
    'asm(".incbin secrets");', '#include "../../secret"', '#pragma pack(push,1)\n#pragma pack(pop)',
    "// TODO: fix this", "int f(int);\nint f(float);",
])
def test_precompile_refusal(work, monkeypatch, text):
    case, fragments = carbon_case()
    monkeypatch.setattr("core.tu.stitch.run_compiler", lambda *a: pytest.fail("reached compiler"))
    inputs = (replace(fragments[0], source=text), fragments[1])
    report = stitch_proven_tu(*case, fragments=inputs, review_lint=text.startswith("//"),
                              policy=replace(STRICT, strict_pragmas=True))
    assert report.reasons and report.verify_report is None


@pytest.mark.parametrize("key", ["workspace", "output_path", "headers"])
def test_direct_paths(work, monkeypatch, key):
    from core.cleanroom import CleanRoomViolation

    case, fragments = carbon_case()
    blocked = work / "forbidden"
    blocked.mkdir()
    (blocked / "CLEANROOM.md").touch()
    monkeypatch.setattr("core.tu.stitch.run_compiler", lambda *a: pytest.fail("reached compiler"))
    with pytest.raises(CleanRoomViolation):
        stitch_proven_tu(*case, fragments=fragments, **{key: (blocked,) if key == "headers" else blocked})


@pytest.mark.parametrize("flag", [
    "-SubCommand=x", "-sub=x", "-object=x", "-OB=x", "-listfile=x",
    "/link", "/Fefoo", "/LD", "-dll", "/DLL", "-o", "-ofoo", "@foo", "-Wl,@file",
    "-shared", "-Xlinker", "-Wl,-r", "-fuse-ld=lld",
    "/I{bad}", "/FI{bad}", "-include={bad}", "/DTEST /link",
])
def test_binary_bad_flags(work, monkeypatch, flag):
    (tu, _, _), _ = ledger_fixture(work)
    path = work / "tu.json"
    write_json(path, tu.to_json())
    (work / "bad").mkdir()
    (work / "bad" / "CLEANROOM.md").touch()
    monkeypatch.setattr("compilers.registry.load_registry", lambda *a: pytest.fail("reached registry"))
    assert cli("--proven-tu", path, "--workspace", work, "--binary", work / "synthetic",
               "--compiler", "local", "--flag=" + flag.format(bad=work / "bad")) == 2


@pytest.mark.parametrize("family", ["shc", "msvc", "gcc", "mwcc"])
def test_binary_includes(work, monkeypatch, family):
    from core.tu.cli import _binary
    from core.wave.project_headers import include_flags

    (tu, target, job), _ = ledger_fixture(work)
    compiler = SimpleNamespace(toolchain=job.toolchain, spec=SimpleNamespace(family=family), kind="local")
    monkeypatch.setattr("compilers.registry.load_registry",
                        lambda root: SimpleNamespace(resolve=lambda name: compiler))
    monkeypatch.setattr("formats.load_binary", lambda p: target.image)
    extra = {"shc": ["-optimize=1"], "mwcc": ["-once", "-opt", "-off", "-on", "-oko"]}.get(family, [])
    args = SimpleNamespace(binary=work / "image", compiler="local", workspace=work, output=None,
                           include_dir=[work], symbols_txt=[], flag=extra, strict_pragmas=False, review_lint=False)
    flags = _binary(args, tu)[1].flags
    expected = (*extra, *include_flags([work], family))
    assert flags[:len(expected)] == expected
    if family == "shc":
        assert flags[1] == f"-include={work}"


@pytest.mark.parametrize("key", ["workspace", "output", "binary", "include_dir", "symbols_txt"])
def test_cli_clean_room_inputs(work, monkeypatch, key):
    from core.cleanroom import CleanRoomViolation
    from core.tu.cli import _binary

    blocked = work / "blocked"
    blocked.mkdir()
    (blocked / "CLEANROOM.md").touch()
    args = SimpleNamespace(binary=work / "image", compiler="local", workspace=work, output=None,
                           include_dir=[], symbols_txt=[], flag=[])
    setattr(args, key, [blocked] if key in ("include_dir", "symbols_txt") else blocked)
    monkeypatch.setattr("compilers.registry.load_registry", lambda *a: pytest.fail("reached registry"))
    with pytest.raises(CleanRoomViolation):
        _binary(args, None)
