"""Synthetic x86 COFF controls and failures for the stitch publication gate."""
from __future__ import annotations

from pathlib import Path
from struct import pack

from compilers.registry import load_registry
from core.filelock import write_json
from core.stamp import short_temp_dir
from core.wave.orch_matched import MatchedSources
from core.wave.orch_support import ledger_path
from core.wave.orch_types import LedgerEntry, WaveLedger
from formats import load_object
from formats.base import BinaryImage, SectionView
from matching.fast_verify import verify_object_against_target
from matching.linked_target import LinkedTarget
from matching.multi_ver import CompileJob, CompilerUnavailable, run_compiler
from symbols.plant_report import PlantReport, judge_plants

from .model import ProvenTu, TuDataItem, TuFunction, TuSectionSpan
from .preamble import StitchInput
from .stitch import stitch_proven_tu


def _msvc():
    tool = load_registry().resolve("msvc7.1").toolchain
    # Linked worktrees do not inherit the main checkout's ignored machine settings.
    main = Path("D:/DecompilePipeline/config.local.json")
    if not tool and main.is_file():
        tool = load_registry(config=main).resolve("msvc7.1").toolchain
    if not tool:
        raise CompilerUnavailable("stitch controls require local msvc7.1")
    return tool


def _fixture(code, functions, flags, data=()):
    sections = [SectionView(1, ".text", 4096, len(code), 0, code, executable=True)]
    if data:
        sections.append(SectionView(2, ".data", 8192, 4, 0, pack("<I", 7)))
    image = BinaryImage("flat", "x86_32", "little", tuple(sections))
    spans = tuple(TuSectionSpan(s.name, s.va, s.va+s.size, executable=s.executable)
                  for s in sections)
    tu = ProvenTu("fixture.obj", "linker_map", "fixture.map", image.arch, spans,
                  tuple(reversed(functions)), data)
    job = CompileJob(_msvc(), ("/nologo", *flags, "/c", "/Fo{obj}", "{src}"), "",
                     image.slice_va(4096, functions[0].size, functions[0].name), source_name="unit.c")
    return tu, LinkedTarget(image, {f.name: f.va for f in functions}), job


def save_sources(root, sources):
    store = MatchedSources(root)
    rows = {}
    for name, text in sources.items():
        path, digest = store.save(name, text.encode())
        rows[name] = LedgerEntry("MATCHED_6A", matched_source_path=path, source_sha256=digest)
    ledger = WaveLedger(functions=rows).to_json()
    write_json(ledger_path(root), ledger)
    return ledger


def ledger_fixture(root, with_data=False):
    (root / "shared.h").write_text("typedef int Value;\n")
    common = '#include "shared.h"\nextern int first(void);\n'
    names = ("first", "second", "third")
    sources, functions, code = {}, [], b""
    for i, name in enumerate(names):
        sources[name] = common + f"Value {name}(void){{return {i+1};}}\n"
        functions.append(TuFunction("_" + name, 4096 + i*16, 10))
        code = code.ljust(i*16, b"\xcc") + bytes.fromhex("558becb8") + pack("<I", i+1) + b"\x5d\xc3"
    data = ()
    if with_data:
        sources["first"] += "int count=7;\n"
        data = (TuDataItem("count", 8192, 4, ".data"),)
    save_sources(root, sources)
    return _fixture(code, functions, ("/Od", "/I" + str(root)), data), sources


def carbon_case():
    # Independent linked reference. E8's field at 0x1016 is relative to 0x101a.
    code = bytes.fromhex("8b44240440c3").ljust(16, b"\xcc")
    code += bytes.fromhex("8b44240450e8") + pack("<i", -0x1a) + bytes.fromhex("83c404d1e0c3")
    functions = (TuFunction("_increment", 4096, 6), TuFunction("_twice", 4112, 16))
    fragments = (
        StitchInput("_increment", 4096, "int increment(int x){return x+1;}"),
        StitchInput("_twice", 4112, "extern int increment(int);\nint twice(int x){return increment(x)*2;}"),
    )
    return _fixture(code, functions, ("/O2",)), fragments


def _carbon(root, controls, faults):
    (tu, target, job), fragments = carbon_case()
    for fn, fragment in zip(tu.ordered_functions, fragments):
        with short_temp_dir("isolated") as folder:
            obj = load_object(run_compiler(job, fragment.source.encode(), folder))
        result = verify_object_against_target(target, obj, fn.name, va=fn.va, size=fn.size)
        controls["isolated " + fn.name] = result.verified and result.exact_bytes and result.exact_relocs
    output = root / "carbon.c"
    report = stitch_proven_tu(tu, target, job, fragments=fragments, output_path=output)
    proof = report.verify_report
    controls["inlined caller"] = bool(proof and proof.functions[0].verified
                                      and not proof.functions[1].verified)
    faults["intra-TU drift"] = report.stitched_verified
    faults["created refused output"] = output.exists()


def run_tu_stitch_plants() -> PlantReport:
    controls, faults = {}, {}
    with short_temp_dir("stitch-plants") as root:
        _carbon(root, controls, faults)
        output = root / "out.c"

        def run(*args, **kw):
            return stitch_proven_tu(*args, workspace=root, headers=(root,), output_path=output,
                                    address_build_tag="BUILD1", **kw)

        for data in (True, False):
            case, sources = ledger_fixture(root, data)
            report = run(*case)
            controls["data" if data else "ledger"] = (
                report.stitched_verified and report.ordered_fn_ids == tuple(sources)
                and report.includes == ('#include "shared.h"',)
                and report.hoisted_decls == ("extern int first(void);",)
                and "// BUILD1 00001000" in report.stitched_source
                and output.read_bytes() == report.stitched_source.encode()
            )
        output.write_bytes(b"previous")
        faults["heuristic"] = run({}, *case[1:]).stitched_verified
        ledger = save_sources(root, sources)
        first = ledger["functions"]["first"]
        (root / first["matched_source_path"]).write_bytes(b"// changed\n")
        faults["tamper"] = run(*case).stitched_verified
        ledger = save_sources(root, sources)
        for outcome in ("MODE_C_ACCEPTED", "UNMATCHED"):
            ledger["functions"]["first"]["outcome"] = outcome
            write_json(ledger_path(root), ledger)
            faults[outcome] = run(*case).stitched_verified
        del ledger["functions"]["first"]
        write_json(ledger_path(root), ledger)
        faults["partial"] = run(*case).stitched_verified
        for name, addition in (
            ("ODR", "struct Pair {int x;};\n"),
            ("pragma", '#pragma optimize("",off)\n'),
            ("extra", "int surprise(void){return 4;}\n"),
            ("lint", "// TODO: review\n"),
        ):
            changed = dict(sources)
            changed["first"] += addition
            if name == "ODR":
                changed["second"] += "struct Pair {long y;};\n"
            save_sources(root, changed)
            report = run(*case, review_lint=name == "lint")
            faults[name] = report.stitched_verified
            proof = report.verify_report
            if name == "extra":
                controls["extra detected"] = bool(proof and "_surprise" in proof.extra_symbols)
            elif name == "lint":
                controls["exact before lint"] = bool(proof and proof.lint_hits
                                                     and all(v.verified for v in proof.functions))
            else:
                faults[name + " reached compile"] = bool(report.stitched_source)
        faults["overwritten refused output"] = output.read_bytes() != b"previous"
    return judge_plants(faults, controls)
