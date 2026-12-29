"""Campaign publication, real header/COFF controls and deterministic bounds."""
import argparse
import json
from dataclasses import replace
from struct import pack

import pytest

from core.campaign.campaign_plants import data_fixture, staged_campaign
from core.campaign.cli import add_campaign_command, run_campaign
from core.campaign.driver import CampaignConfig, CampaignHooks, WaveInputs, run_tu_campaign
from core.filelock import write_json
from core.ram_brake import RamBrake, RamBrakeTimeoutError
from core.schema import RelocSite
from core.tu.data_synth import synthesize_tu_data
from core.tu.model import TuDataItem, TuSectionSpan
from core.tu.stitch_plants import carbon_case, ledger_fixture, save_sources
from core.wave.orch_matched import MatchedSources
from core.wave.orch_support import ledger_path, read_ledger
from core.wave.orch_types import FunctionTask, LedgerEntry, WaveReport
from formats.base import BinaryImage, SectionView
from matching.linked_target import LinkedTarget


def cli(*args):
    parser = argparse.ArgumentParser()
    add_campaign_command(parser.add_subparsers())
    return run_campaign(parser.parse_args(["campaign", *map(str, args)]), parser)


@pytest.mark.plant
def test_real_compiler_plants(capsys):
    assert cli("--plant", "--json") == 0
    report = json.loads(capsys.readouterr().out)
    groups = {row["group"]: row for row in report["groups"]}
    group = groups["campaign"]
    assert report["passed"] and group["planted"] == group["rejected"] >= 10
    assert group["controls"] >= 7 and not group["refused_controls"]
    assert groups["patch/traj"]["planted"] == groups["patch/traj"]["rejected"] >= 23


def test_promote_refresh_then_resume_from_real_project(work, capsys):
    result = staged_campaign(work)
    assert result.stitched_verified, result
    assert [w.new_matches for w in result.waves] == [1, 1]
    assert (work / "closed.cpp").read_bytes() == result.stitch_report.stitched_source.encode()
    proof = work / "proof.json"
    output = work / "resumed.cpp"
    assert cli("--workspace", work, "--proven-tu", proof, "--unit", result.stitch_report.unit_id,
               "--json", "--output", output) == 0
    resumed = json.loads(capsys.readouterr().out)
    assert resumed["waves"][0]["wave_id"] == "wave-002"
    assert resumed["waves"][0]["new_matches"] == 0
    assert resumed["stitch_report"]["verify_report"]["verified"]
    assert output.read_bytes() == (work / "closed.cpp").read_bytes()


def test_ledger_only_synthesis_and_no_stitch(work):
    case = data_fixture(work)
    path = work / "out.c"
    path.write_bytes(b"previous")
    for cfg in (CampaignConfig(auto_stitch=False), CampaignConfig(synthesize_data=False)):
        report = run_tu_campaign(*case, workspace=work, headers=(work,), config=cfg, output_path=path)
        assert not report.stitched_verified and not report.output_path
        assert path.read_bytes() == b"previous"
    report = run_tu_campaign(*case, workspace=work, headers=(work,), output_path=path)
    assert report.stitched_verified and report.output_path == str(path)
    assert [item.verified for item in report.stitch_report.verify_report.data_items] == [True, True]
    assert b"int total = 0;" in path.read_bytes() and b"int count = 7;" in path.read_bytes()
    assert b'extern "C"' not in path.read_bytes()


def test_synthesize_cpp_linkage(work):
    tu, target, job = data_fixture(work)
    rows = read_ledger(work).functions
    sources = {name: MatchedSources(work).load(row).decode().replace(
        "extern int first", 'extern "C" int first').replace("Value ", 'extern "C" Value ')
        for name, row in rows.items()}
    save_sources(work, sources)
    job = replace(job, source_name="unit.cpp")
    report = run_tu_campaign(tu, target, job, workspace=work, headers=(work,))
    assert report.stitched_verified, report
    assert 'extern "C" int count = 7;' in report.stitch_report.stitched_source


def test_redundant_prototype_repair(work):
    case, sources = ledger_fixture(work)
    sources["second"] = sources["second"].replace("extern int first", "int first")
    save_sources(work, sources)
    before = run_tu_campaign(*case, workspace=work, headers=(work,), config=CampaignConfig(max_tu_repairs=0))
    assert before.reasons[0].startswith("odr_extern") and not before.stitched_verified
    after = run_tu_campaign(*case, workspace=work, headers=(work,))
    assert after.stitched_verified and after.tu_repairs_attempted == 1
    assert after.stitch_report.hoisted_decls == ("extern int first(void);",)
    sources["second"] = sources["second"].replace("int first", "long first")
    save_sources(work, sources)
    refused = run_tu_campaign(*case, workspace=work, headers=(work,))
    assert not refused.stitched_verified and not refused.tu_repairs_attempted


def test_repair_probe_and_policy_rejection(work):
    case, parts = carbon_case()
    ledger = save_sources(work, {p.fn_id: p.source for p in parts})
    out = work / "out.c"
    report = run_tu_campaign(*case, workspace=work, output_path=out)
    assert report.stitched_verified and report.tu_repairs_attempted == 1
    expected = out.read_bytes()
    assert expected == report.stitch_report.stitched_source.encode()
    for prefix in ('#pragma optimize("",off)\n', '__asm { nop }\n'):
        refused = run_tu_campaign(*case, workspace=work, output_path=out,
                                  tu_repair_worker=lambda req: prefix + req.source)
        assert not refused.stitched_verified and refused.tu_repairs_attempted == 1
        assert not refused.stitch_report.verify_report and out.read_bytes() == expected
    forbidden = work / ledger["functions"]["_twice"]["matched_source_path"]
    assert run_tu_campaign(*case, workspace=work, output_path=forbidden).stopped_reason == "refused"
    assert forbidden.read_text() == parts[1].source


def test_tamper_and_mode_c_quarantine(work):
    case, sources = ledger_fixture(work)
    ledger = save_sources(work, sources)
    row = ledger["functions"]["first"]
    (work / row["matched_source_path"]).write_text("int fake;")
    assert run_tu_campaign(*case, workspace=work).stopped_reason == "open_functions"
    ledger = save_sources(work, sources)
    ledger["functions"]["first"]["outcome"] = "MODE_C_ACCEPTED"
    write_json(ledger_path(work), ledger)
    refusal = run_tu_campaign(*case, workspace=work)
    assert not refusal.stitch_report and "MODE_C_ACCEPTED" in refusal.reasons[0]


def test_reasoning_wave_only_for_open_tasks(work):
    case, parts = carbon_case()
    tu, target, job = case
    calls = []

    class Waves:
        def run_wave(self, tasks):
            calls.append(tasks)
            rows = {t.fn_id: LedgerEntry("MATCHED_6A" if t.fn_id == "_increment" else "UNMATCHED")
                    for t in tasks}
            if any("tier:reasoning" in t.technique_stamp for t in tasks):
                save_sources(work, {p.fn_id: p.source for p in parts})
                rows["_twice"] = LedgerEntry("MATCHED_6A")
            return WaveReport(tuple(rows), rows)

    tasks = tuple(FunctionTask(p.fn_id) for p in parts)
    inputs = WaveInputs(tasks, Waves(), "wave-001", target, job)
    hooks = CampaignHooks(lambda active, brake: inputs, lambda active: None)
    report = run_tu_campaign(tu, workspace=work, hooks=hooks, config=CampaignConfig(escalate_reasoning=True))
    assert report.stitched_verified and len(calls) == 3
    assert report.waves[-1].escalated == ("_twice",) and len(calls[-1]) == 1
    assert calls[-1][0].limits_override.output_token_cap > 0


def test_ram_brake_before_repair(work, monkeypatch):
    case, parts = carbon_case()
    save_sources(work, {p.fn_id: p.source for p in parts})
    seen = []

    class CampaignBrake(RamBrake):
        def admit(self):
            seen.append(self.threshold_pct)
            if len(seen) == 2:
                raise RamBrakeTimeoutError("busy")

    monkeypatch.setattr("core.campaign.driver.RamBrake", CampaignBrake)
    result = run_tu_campaign(*case, workspace=work, config=CampaignConfig(ram_brake_pct=73),
                             tu_repair_worker=lambda req: pytest.fail("worker admitted"))
    assert seen == [73, 73] and result.stopped_reason == "ram_brake"


@pytest.mark.parametrize("options", [{"max_waves": 0}, {"max_tu_repairs": -1}, {"max_tu_repairs": 3}])
def test_invalid_bounds(options):
    with pytest.raises(ValueError):
        CampaignConfig(**options)


def data_case(raw, name="_value", arch="x86_32", fmt="pe", endian="little", section=".data"):
    (tu, _, _), _ = carbon_case()
    end = 8192 + len(raw)
    span = TuSectionSpan(section, 8192, end)
    item = TuDataItem(name, 8192, len(raw), section)
    image = BinaryImage(fmt, arch, endian, (SectionView(1, section, 8192, len(raw), 0, raw),))
    return replace(tu, arch=arch, sections=(*tu.sections, span), data_items=(item,)), LinkedTarget(image)


@pytest.mark.parametrize("name", ["?x@@3HA", "_int", "0bad", "a;b", "_Z3foov", "_", "x@4"])
def test_invalid_symbols(name):
    result = synthesize_tu_data(*data_case(b"abcd", name))
    assert result.refused == (name,) and not result.code


def test_packed_pointer_fixup_and_short_read():
    raw = b"x" + pack("<I", 0x401234) + b"y"
    tu, t = data_case(raw)
    external = LinkedTarget(t.image, {"external": 0x401234})
    site = RelocSite(0, "IMAGE_REL_I386_DIR32", "address", "external")
    fixup = LinkedTarget(replace(t.image, fixups=((8193, site),)))
    for target in (external, fixup, LinkedTarget(replace(t.image, sections=()))):
        assert synthesize_tu_data(tu, target).refused == ("_value",)
    assert synthesize_tu_data(tu, t).synthesized == ("_value",)
    assert not synthesize_tu_data(tu, t, allow_raw_bytes=False).code


@pytest.mark.parametrize("arch,fmt,endian", [("x86_32", "elf", "little"), ("x86_64", "pe", "little"),
                                             ("sh4_le", "elf", "little"), ("ppc_32_be", "elf", "big")])
def test_scalar_and_array_names(arch, fmt, endian):
    case = data_case((23).to_bytes(4, endian), arch=arch, fmt=fmt, endian=endian, section=".rodata")
    assert "const int _value = 23;" in synthesize_tu_data(*case).code
    assert "const unsigned char _value[4]" in synthesize_tu_data(*case, allow_scalar=False).code


def test_data_order_flags_and_fail_closed(work):
    tu, target, job = data_fixture(work)
    result = synthesize_tu_data(tu, target)
    assert result.synthesized == ("_total", "_count")
    assert result == synthesize_tu_data(replace(tu, data_items=tu.data_items[::-1]), target)
    assert synthesize_tu_data(tu, target, allow_bss=False).refused == ("_total",)
    bad = replace(tu, data_items=(replace(tu.data_items[0], name="?x"), tu.data_items[1]))
    refused = run_tu_campaign(bad, target, job, workspace=work)
    assert refused.stopped_reason == "data_refused" and not refused.stitch_report


@pytest.mark.parametrize("width,offset", [(1, 4), (3, 4), (3, 3), (5, 8)])
def test_unproven_padding_or_array_alignment(width, offset):
    tu, target = data_case(b"x" * (offset + 4))
    a = replace(tu.data_items[0], size=width)
    b = replace(a, name="_next", va=a.va + offset, size=4)
    result = synthesize_tu_data(replace(tu, data_items=(a, b)), target)
    assert b.name in result.refused and "next" not in result.code
    if width > 1:
        assert a.name in result.refused


def test_long_long_uses_contribution_offset():
    tu, target = data_case(b"x" * 16)
    start = 8196
    span = TuSectionSpan(".data", start, start + 12)
    a = TuDataItem("_firstValue", start, 4, ".data")
    b = TuDataItem("_secondValue", start + 4, 8, ".data")
    tu = replace(tu, sections=(*tu.sections[:-1], span), data_items=(a, b))
    assert "long long" not in synthesize_tu_data(tu, target).code
    assert "long long" in synthesize_tu_data(replace(tu, data_items=(replace(b, va=start),)), target).code


@pytest.mark.parametrize("flags", [("/TC",), ("-TC",), ("-xc",), ("-x", "c"), ("/TP", "/TC")])
def test_repair_uses_forced_c_mode(monkeypatch, flags):
    from core.campaign import driver
    from core.tu.stitch import TuStitchReport
    from core.worker.policy import STRICT

    (tu, target, job), _ = carbon_case()
    previous = TuStitchReport(tu.unit_id, tu.provenance, tu.arch, False, (), (), (), "", "")
    job = replace(job, source_name="forced.cpp", flags=flags)
    seen = []

    def parse(parts, *, language):
        seen.append(language)
        raise ValueError("stop before compilation")

    monkeypatch.setattr(driver, "assemble_tu_source", parse)
    driver._judge_repair(previous, "int f();", tu, target, job, STRICT, (), False)
    assert seen == ["c"]


def test_output_guards(work):
    from tests.test_schema import project_json

    case, _ = carbon_case()
    tu, target, job = case
    write_json(work / "project.json", project_json("libs") | dict(header_roots=["inc"]))
    for path in ("state/sub/file", "project.json", "inc/a.h", ".work/wave/matched/out"):
        result = run_tu_campaign(*case, workspace=work, output_path=work / path)
        assert result.stopped_reason == "refused" and "publish" in result.reasons[0]
    inputs = WaveInputs((), None, "", target, job, matched_dir=work / "custom")
    hooks = CampaignHooks(lambda *_: inputs, lambda _: None)
    result = run_tu_campaign(tu, workspace=work, hooks=hooks, output_path=work / "custom/sub/f")
    assert result.stopped_reason == "refused" and "publish" in result.reasons[0]


def test_equal_packet_times_prefer_scoped_starters(work):
    import os
    from core.campaign.cli import _prefer_scoped_index
    from core.onboard.prepare import INDEX_SCHEMA
    from core.onboard.prepare_inputs import unit_manifest
    from core.wave.project import _indexes

    scoped, full = unit_manifest(work, "unit"), work / "index.json"
    for path in (scoped, full):
        write_json(path, dict(schema=INDEX_SCHEMA, functions=[path.name]))
    stamp = full.stat().st_mtime_ns
    os.utime(scoped, ns=(stamp, stamp))
    assert scoped.stat().st_mtime_ns == stamp
    _prefer_scoped_index(work, "unit")
    assert next(_indexes(work, "unit"))["functions"] == [scoped.name]
