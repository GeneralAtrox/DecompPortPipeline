"""Small generated MSVC objects and a synthetic PE. Only the compiler runs."""
from __future__ import annotations

import shutil
from dataclasses import replace
from struct import pack

from core.filelock import read_json, write_json
from core.headers.access_decode import decode_access
from core.headers.header_plants import request
from core.headers.requests import enqueue_request, resolve_window
from core.onboard.onboard import open_workspace
from core.onboard.prepare import OUTPUT, prepare
from core.onboard.prepare_inputs import NO_UNIT, unit_manifest
from core.schema import ChangeEvidence
from core.stamp import short_temp_dir
from core.tu.data_synth import synthesize_tu_data
from core.tu.model import ProvenTu, TuDataItem, TuFunction, TuSectionSpan
from core.tu.stitch_plants import _msvc, carbon_case, ledger_fixture, save_sources
from core.wave.orch_support import ledger_path, read_ledger
from formats import load_object
from formats.base import SectionView
from matching.doctor.tiebreak_solver import PaddingSite, solve_decl_window
from matching.fast_verify import verify_object_against_target
from matching.linked_target import LinkedTarget
from matching.multi_ver import run_compiler
from matching.variant_compile import CompilerBackend
from symbols.plant_report import PlantReport, judge_plants

from .driver import CampaignConfig, run_tu_campaign


_HEADER = """#ifndef ITEM_H
#define ITEM_H
struct Item {
    virtual void tick();
    int a;
    int b;
    int c;
    int field_0x10;
};
#endif
"""
_BODIES = {
    "_fetch": 'extern "C" int fetch(Item *p) { return (p->field_0x10 >> 3) + p->a; }\n',
    "_prior": 'extern "C" int prior(Item *p) { return p->a; }\n',
}


def project_fixture(root):
    from tests.binary_fixtures import COFF_TEXT, Sec, pe_file

    tools = root / "build/compilers/MSVC/7.1"
    tools.mkdir(parents=True)
    chain = _msvc()
    for path in chain.binaries:
        shutil.copyfile(path, tools / path.name)
    for folder in ("include", "shared"):
        (root / folder).mkdir()
    (root / "include/Item.h").write_text(_HEADER)
    (root / "shared/stddef.h").write_text("#define offsetof(t,f) ((unsigned int)&(((t*)0)->f))\n")
    flags = ("/nologo", "/W0", "/O2", "/Gy", "/MT", "/c")
    backend = CompilerBackend(chain, (*flags, "{src}", "/Fo{obj}"))
    base, raw, rows, functions = 0x401000, b"", [], []
    for name, body in _BODIES.items():
        obj = backend.compile_one(_HEADER.replace("int field_", "unsigned int field_") + body)
        code = obj.slice_symbol(name).raw_bytes
        va = base + len(raw)
        functions.append(TuFunction(name, va, len(code)))
        rows.append(f"{name} = .text:0x{va:X}; // type:function size:0x{len(code):X}\n")
        raw += code
    (root / "sample.bin").write_bytes(pe_file([Sec(".text", raw, COFF_TEXT, va=base)]))
    (root / "symbols.txt").write_text("".join(rows))
    project = root / "project.json"
    build = dict(id="V1", role="target", format="pe_coff", arch="x86_32", default_compiler="msvc7.1",
                 base_cflags=flags, binaries=[dict(name="sample.bin", path="sample.bin")],
                 symbols_hint="symbols.txt")
    write_json(project, dict(schema="decompile-pipeline-project/1", name="fixture", adapter="fixture",
                             primary_build="V1", builds=[build], header_roots=["include"]))
    span = TuSectionSpan(".text", base, base + len(raw), executable=True)
    tu = ProvenTu(NO_UNIT, "linker_map", "sample.map", "x86_32", (span,), tuple(functions))
    return project, tu


def staged_campaign(root, max_waves=4):
    project, tu = project_fixture(root)
    write_json(root / "proof.json", tu.to_json())
    image = open_workspace(project).binaries[0].image
    fn = tu.ordered_functions[0]
    evidence = next(ChangeEvidence("V1", hex(va), a.insn) for va in range(fn.va, fn.va + fn.size)
                    if (a := decode_access(image, va)) and a.displacement == 16)
    cfg = CampaignConfig(include_dirs=(root / "shared",), max_waves=max_waves)
    prepare(project, tu.unit_id, ghidra=False, include_dirs=cfg.include_dirs)
    packets = root / OUTPUT
    index = read_json(unit_manifest(packets, tu.unit_id))
    for row in index["functions"]:
        (packets / row["starter"]).write_text('#include "Item.h"\n' + _BODIES[row["name"]])
    site = PaddingSite(tu.unit_id, fn.name, "Item", (evidence,))
    window = solve_decl_window({"V1": 0}, {"V1": {1}}, site=site).request
    enqueue_request(root, window)
    resolve_window(root, window.request_id, "class Descriptor;")
    field = request("field", "unsigned int field_0x10", "0x10", "Item")
    enqueue_request(root, replace(field, unit=tu.unit_id, function=fn.name, evidence=(evidence,)))
    return run_tu_campaign(tu, workspace=root, project=project, config=cfg, output_path=root / "closed.cpp")


def data_fixture(root):
    (tu, target, job), sources = ledger_fixture(root, True)
    sources["first"] = sources["first"].replace("int count=7;\n", "")
    save_sources(root, sources)
    bss = SectionView(3, ".bss", 12288, 4, 0, b"", bss=True)
    image = replace(target.image, sections=(*target.image.sections, bss))
    tu = replace(tu, sections=(*tu.sections, TuSectionSpan(".bss", 12288, 12292, bss=True)),
                 data_items=(TuDataItem("_count", 8192, 4, ".data"),
                             TuDataItem("_total", 12288, 4, ".bss", bss=True)))
    return tu, LinkedTarget(image), job


def _repair_plants(root, controls, faults):
    case, fragments = carbon_case()
    tu, target, job = case
    sources = {p.fn_id: p.source for p in fragments}
    ledger = save_sources(root, sources)
    for f, p in zip(tu.ordered_functions, fragments):
        with short_temp_dir("isolated") as folder:
            obj = load_object(run_compiler(job, p.source.encode(), folder))
        verdict = verify_object_against_target(target, obj, f.name, va=f.va, size=f.size)
        controls[f.name] = verdict.verified and verdict.exact_bytes and verdict.exact_relocs
    seen = []

    def repair(req):
        seen.append(req)
        return req.source.replace("int increment(int x)", "__declspec(noinline) int increment(int x)")

    output = root / "rejected.c"

    def run(callback, **kwargs):
        return run_tu_campaign(*case, workspace=root, output_path=output,
                               tu_repair_worker=callback, config=CampaignConfig(**kwargs))

    report = run_tu_campaign(*case, workspace=root, tu_repair_worker=repair)
    controls["whole TU repair"] = bool(
        report.stitched_verified and report.tu_repairs_attempted == len(seen) == 1
        and seen[0].failing == (seen[0].verify_report.functions[1],)
        and seen[0].failing[0].name == "_twice" and seen[0].verify_report.reasons)
    bad = run(lambda r: repair(r) + "int unexpected = 3;\n", max_tu_repairs=1)
    faults["extra global"] = bad.stitched_verified or output.exists()
    controls["extra detected"] = bool(bad.stitch_report and bad.stitch_report.verify_report
                                      and "_unexpected" in bad.stitch_report.verify_report.extra_symbols)
    again = run(lambda r: r.source)
    faults["repair bound"] = (again.tu_repairs_attempted != 2 or again.stopped_reason != "max_tu_repairs"
                              or again.stitched_verified or output.exists())
    faults["ledger changed"] = (read_ledger(root).to_json() != ledger or any(
        (root / ledger["functions"][k]["matched_source_path"]).read_bytes() != v.encode()
        for k, v in sources.items()))
    # Use a common header so the initial fragments pass review lint.
    (root / "api.h").write_text("extern int increment(int);\n")
    clean = {k: v.replace("extern int increment(int);", '#include "api.h"') for k, v in sources.items()}
    save_sources(root, clean)
    lint_job = replace(job, flags=("/I" + str(root), *job.flags))
    lint = run_tu_campaign(tu, target, lint_job, workspace=root, headers=(root,), output_path=output,
                           config=CampaignConfig(review_lint=True),
                           tu_repair_worker=lambda r: repair(r) + "// TODO: review\n")
    controls["lint reached repair"] = lint.tu_repairs_attempted == 1 and any(
        r.startswith("review lint") for r in lint.reasons)
    faults["repair lint"] = lint.stitched_verified or output.exists()
    save_sources(root, {k: "struct Pair {" + ty + " x;};\n" + v
                        for (k, v), ty in zip(sources.items(), ("int", "long"))})
    odr = run(repair)
    faults["ODR"] = odr.stitched_verified or odr.tu_repairs_attempted or output.exists()
    ledger = save_sources(root, sources)
    ledger["functions"]["_twice"]["outcome"] = "MODE_C_ACCEPTED"
    write_json(ledger_path(root), ledger)
    quarantine = run(repair)
    faults["Mode C"] = quarantine.stitch_report is not None or output.exists()


def run_campaign_plants() -> PlantReport:
    controls, faults = {}, {}
    with short_temp_dir("campaign") as root:
        staged = staged_campaign(root)
        controls["promotion"] = (staged.stitched_verified and len(staged.waves) == 2
            and staged.waves[0].matched == 1 and staged.waves[0].wave_id == "wave-001"
            and staged.waves[0].promoted_snapshot == staged.waves[1].wave_id == "wave-002"
            and staged.waves[1].matched == 2 and (root / "closed.cpp").is_file())
    with short_temp_dir("campaign") as root:
        capped = staged_campaign(root, max_waves=1)
        faults["wave bound"] = (len(capped.waves) != 1 or capped.stopped_reason != "max_waves"
                                or capped.stitched_verified or (root / "closed.cpp").exists())
    with short_temp_dir("campaign") as root:
        case = data_fixture(root)
        report = run_tu_campaign(*case, workspace=root, headers=(root,))
        controls["data and bss"] = report.stitched_verified
        faults["unproven"] = run_tu_campaign({}, workspace=root).stopped_reason != "unproven"
        tu, target, _ = case
        for name, value in (("?bad@@3HA", 7), ("_address", 4096)):
            changed = replace(tu, data_items=(replace(tu.data_items[0], name=name),))
            text, data, bss = target.image.sections
            image = replace(target.image, sections=(text, replace(data, data=pack("<I", value)), bss))
            result = synthesize_tu_data(changed, LinkedTarget(image))
            faults[name] = bool(result.code or result.refused != (name,))
    with short_temp_dir("campaign") as root:
        _repair_plants(root, controls, faults)
    return judge_plants(faults, controls)
