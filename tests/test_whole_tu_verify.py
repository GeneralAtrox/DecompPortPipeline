"""Whole-unit attribution, compilation, linked relocations and rejection controls."""
import json
import struct
from dataclasses import replace
from pathlib import Path

import pytest

from compilers.registry import load_registry
from core.cleanroom import CleanRoomViolation
from core.schema import RelocSite
from core.tu import (
    ProvenanceError, ProvenTu, TuDataItem, TuFunction, TuSectionSpan, load_dtk_tus,
    load_map_tus, load_pdb_tus, load_sh_manifest_tus, verify_tu_object,
)
from core.tu.verify_plants import extra, pointer_case, run_tu_verify_plants, sample
from formats import load_object
from formats.base import BinaryImage, SectionView, SymbolDef
from formats.elf import parse_elf_object
from matching.linked_target import LinkedTarget
from matching.msvc_sym import msvc_cpp_keys
from matching.multi_ver import CompileJob, Toolchain, run_compiler
from matching.sh.fixtures import Content, write_elf
from projects.sh2.manifest import load_manifest
from symbols.readers.debug_fixtures import build_msf, build_pdb
from symbols.readers.pdb_msf import MsfFile


def test_plants():
    report = run_tu_verify_plants()
    assert report.passed and report.planted >= 53 and report.controls >= 16, report


def test_model():
    tu, _, _ = sample()
    assert tu == ProvenTu.from_json(json.dumps(tu.to_json()))
    assert tu.owns_va(4096) and not tu.owns_va(4105)
    assert tu.function_by_name("second") == tu.function_at(4099)
    assert tu.data_by_name("limit").readonly
    assert tu.function_at(4097) is None
    end = tu.sections[-1].end_va
    replace(tu, data_items=(TuDataItem("marker", end, 0, ".bss", bss=True),))
    with pytest.raises(ProvenanceError):
        ProvenTu.from_json(dict(tu.to_json(), provenance="guessed"))
    with pytest.raises(ProvenanceError):
        verify_tu_object(None, None, None)


@pytest.mark.parametrize("make", [
    lambda: TuSectionSpan("", 1, 1), lambda: TuSectionSpan("s", 2, 1),
    lambda: TuFunction("f", -1, 2), lambda: TuFunction("f", 0, 0),
    lambda: TuFunction(" ", 0, 1), lambda: TuDataItem("d", 1, -1, "s"),
    lambda: TuDataItem("d", 1, 1, ""), lambda: TuFunction("f", True, 1),
    lambda: replace(sample()[0], functions=()), lambda: replace(sample()[0], source_artifact=""),
    lambda: replace(sample()[0], unit_id=""), lambda: replace(sample()[0], sections=[]),
])
def test_invalid(make):
    with pytest.raises(ProvenanceError):
        make()


def test_dtk(work):
    path, syms = work / "splits.txt", work / "symbols.txt"
    path.write_text("Sections:\n .text type:code\nu.c:\n .text start:0x10 end:0x20\n"
                    " .sdata2 start:0x40 end:0x44\nv.c:\n .text start:0x20 end:0x30\n")
    raw = ("f = .text:0x10; // type:function size:0x10 scope:local\n"
           "g = .text:0x20; // type:function size:0x8 scope:global\n"
           "a = .sdata2:0x40; // type:object size:0x4 scope:local\n")
    syms.write_text(raw)
    units = load_dtk_tus(path, syms, arch="ppc_32_be")
    assert units["u.c"].functions[0].is_static
    assert units["u.c"].data_items == (TuDataItem("a", 64, 4, ".sdata2", readonly=True, is_static=True),)
    assert units["v.c"].function_at(32).name == "g"
    syms.write_text(raw.replace("type:object size:0x4 scope:local", "size:0x4 scope:local type:object"))
    assert load_dtk_tus(path, syms, arch="ppc_32_be") == units
    for bad in (raw + "bad line\n", raw.replace("size:0x4", "size:0x0")):
        syms.write_text(bad)
        with pytest.raises(ProvenanceError):
            load_dtk_tus(path, syms, arch="ppc_32_be")
    for size in ("", " size:0x11"):
        syms.write_text(raw.replace(" size:0x10", size))
        with pytest.raises(ProvenanceError):
            load_dtk_tus(path, syms, arch="ppc_32_be")
    syms.write_text(raw)
    path.write_text(path.read_text() + "u.c:\n")
    with pytest.raises(ProvenanceError):
        load_dtk_tus(path, syms, arch="ppc_32_be")


def test_interleaved_map(work):
    path = work / "tiny.map"
    rows = (".text section layout\n 00000000 000004 00001000 4 first\ta.o\n"
            " 00000004 000004 00001004 4 second\tb.o\n 00000008 000004 00001008 4 third\ta.o\n")
    path.write_text(rows)
    tu = load_map_tus(path, arch="ppc_32_be")["a.o"]
    assert len(tu.sections) == 2 and not tu.owns_va(4100)
    path.write_text(rows.replace("00001004", "00001002"))
    with pytest.raises(ProvenanceError):
        load_map_tus(path, arch="ppc_32_be")
    path.write_text(rows + " 00000000 000004 00001000 4 first\tb.o\n")
    with pytest.raises(ProvenanceError):
        load_map_tus(path, arch="ppc_32_be")


def test_map_va_is_already_absolute(work):
    path = work / "example.map"
    path.write_text("Publics by Value\n 0001:00000000 00000004H .text CODE\n"
                    " 0001:00000000 _f 00401000 f a.obj\n")
    with pytest.raises(ProvenanceError):
        load_map_tus(path, arch="x86_32")
    path.write_text(path.read_text() + " Static symbols\n 0001:00000002 _s 00401002 f a.obj\n")
    tu = load_map_tus(path, arch="x86_32", image_base=0x400000)["a.obj"]
    assert tu.functions[0] == TuFunction("_f", 0x401000, 2)
    valid = path.read_text()
    for kind in (".text CODE", ".data DATA", ".bss BSS"):
        path.write_text(valid + f" 0002:00000000 00000004H {kind}\n")
        with pytest.raises(ProvenanceError):
            load_map_tus(path, arch="x86_32")
    path.write_text(valid + " 0001:00000002 _other 00401002 f\n")
    with pytest.raises(ProvenanceError):
        load_map_tus(path, arch="x86_32")


def _pdb(v2, offset=16, module=0):
    msf = MsfFile(build_pdb(True))
    streams = [msf.stream(i) for i in range(len(msf))]
    dbi = bytearray(streams[3])
    version = 0xEFFE0000 + (20140516 if v2 else 19970605)
    sc = struct.pack("<IH2xiiIH2xII", version, 1, offset, 32, 0x60000020, module, 0, 0)
    sc += bytes(4 if v2 else 0)
    debug = b"\xff"*10 + struct.pack("<H", len(streams))
    struct.pack_into("<I", dbi, 28, len(sc))
    struct.pack_into("<I", dbi, 48, len(debug))
    streams[3] = bytes(dbi) + sc + debug
    streams.append(struct.pack("<8sII24x", b".text", 0x100, 0x1000))
    return build_msf(streams, True)


@pytest.mark.parametrize("v2", [False, True])
def test_pdb(work, v2):
    path = work / "tiny.pdb"
    path.write_bytes(_pdb(v2))
    tu = load_pdb_tus(path, arch="x86_32", image_base=0x400000)["a.obj"]
    assert tu.functions == (TuFunction("add", 0x401010, 32),)
    assert tu.sections[0].start_va == 0x401010 and tu.sections[0].end_va == 0x401030
    for raw in (build_pdb(True), _pdb(v2, 17), _pdb(v2, module=1)):
        path.write_bytes(raw)
        with pytest.raises(ProvenanceError):
            load_pdb_tus(path, arch="x86_32", image_base=0x400000)


@pytest.mark.parametrize("global_data", [True, False])
def test_pdb_module_data_and_duplicate_claim(work, global_data):
    msf = MsfFile(_pdb(False))
    streams = [msf.stream(i) for i in range(len(msf))]
    dbi = bytearray(streams[3])
    info_size = struct.unpack_from("<I", dbi, 24)[0]
    start = 64 + info_size
    # A module-local int in segment 2, with an independently recorded extent.
    body = struct.pack("<IIH", 0x74, 8, 2) + b"count\0"
    streams[4 if global_data else 5] += struct.pack("<HH", len(body)+2, 0x110D if global_data else 0x110C) + body
    struct.pack_into("<I", dbi, 64+36, len(streams[5]))
    streams[6] += struct.pack("<8sII24x", b".data", 16, 0x2000)
    sc = struct.pack("<H2xiiIH2xII", 2, 8, 4, 0xC0000040, 0, 0, 0)
    struct.pack_into("<I", dbi, 28, 60)
    dbi[start+32:start+32] = sc
    streams[3] = bytes(dbi)
    path = work / "data.pdb"
    path.write_bytes(build_msf(streams, True))
    tu = load_pdb_tus(path, arch="x86_32", image_base=0)["a.obj"]
    assert tu.data_items == (TuDataItem("count", 0x2008, 4, ".data"),)
    # A second module claims the same records, but owns a disjoint text contribution.
    info = dbi[64:start].replace(b"a.obj", b"b.obj")
    dbi[start:start] = info
    struct.pack_into("<I", dbi, 24, 2*info_size)
    struct.pack_into("<I", dbi, 28, 88)
    dbi[-12:-12] = struct.pack("<H2xiiIH2xII", 1, 0x50, 32, 0x60000020, 1, 0, 0)
    streams[3] = bytes(dbi)
    path.write_bytes(build_msf(streams, True))
    with pytest.raises(ProvenanceError, match="outside DBI"):
        load_pdb_tus(path, arch="x86_32", image_base=0)


def test_sh_manifest_with_elf(work):
    (work / "src").mkdir()
    (work / "src/a.c").write_text("void one(void){} void two(void){}")
    code = bytes.fromhex("000b0009 000b0009")
    (work / "image.bin").write_bytes(code + bytes(16))
    obj = parse_elf_object(write_elf(Content(code, {"one": 0, "two": 4})))
    path = work / "manifest.json"
    unit = dict(source="a.c", va_start=4096, va_end=4104,
                functions=[dict(name="one", va=4096), dict(name="two", va=4100, size=4)],
                rodata_va=4104, rodata_size=4, data_va=4108, data_end=4112,
                bss_va=4112, bss_size=0, places={".more": dict(va=4116, size=4)})
    doc = dict(compiler=dict(id="shc"), base_va=4096, image="image.bin", units=[unit])
    path.write_text(json.dumps(doc))
    tu = load_sh_manifest_tus(path)["a.c"]
    assert [s.section for s in tu.sections] == [".text", ".rodata", ".data", ".bss", ".more"]
    report = verify_tu_object(tu, LinkedTarget(load_manifest(path).image), obj)
    assert not report.verified
    linked = LinkedTarget(load_manifest(path).image)
    extra_sections = tuple(SectionView(i, n, 0, 4, 0, bytes(4)) for i, n in
                           enumerate((".rodata", ".data", ".more"), 20))
    obj = replace(obj, sections=obj.sections + extra_sections)
    assert verify_tu_object(tu, linked, obj).verified
    wrong = replace(obj.sections[-1], data=b"oops")
    assert not verify_tu_object(tu, linked, replace(obj, sections=(*obj.sections[:-1], wrong))).verified
    doc["symbols"] = {"value": {"va": 4108, "size": 4}}
    path.write_text(json.dumps(doc))
    tu = load_sh_manifest_tus(path)["a.c"]
    assert tu.data_items == (TuDataItem("value", 4108, 4, ".data"),)
    obj = replace(obj, symbols=(*obj.symbols, SymbolDef("value", ".data", 21, 0, 0, 4, "external")))
    assert verify_tu_object(tu, linked, obj).verified
    unit["data_va"] = 4106
    path.write_text(json.dumps(doc))
    with pytest.raises(ProvenanceError):
        load_sh_manifest_tus(path)


def test_cleanroom_path(work):
    (work / "CLEANROOM.md").touch()
    path = work / "absent"
    for load in (lambda: load_pdb_tus(path, arch="x86_32", image_base=0),
                 lambda: load_map_tus(path, arch="x86_32"), lambda: load_sh_manifest_tus(path),
                 lambda: load_dtk_tus(path, path, arch="ppc_32_be")):
        with pytest.raises(CleanRoomViolation):
            load()


@pytest.mark.parametrize("section", [".data", ".rdata", ".CRT$XCU"])
def test_pointer_identity(section):
    assert verify_tu_object(*pointer_case(section), indexed=True).verified
    report = verify_tu_object(*pointer_case(section, True), indexed=True)
    assert not report.verified and any(not d.exact_relocs for d in report.data_items)


@pytest.mark.parametrize("wrong", [False, True])
def test_anonymous_startup_array(wrong):
    tu, linked, obj = pointer_case(".CRT$XCU", wrong)
    tu = replace(tu, data_items=tu.data_items[1:])
    obj = replace(obj, symbols=tuple(s for s in obj.symbols if s.name != "count"))
    assert verify_tu_object(tu, linked, obj).verified == (not wrong)


def test_common_and_size_drift():
    tu, target, obj = sample()
    common = replace(obj.symbols[-1], section_index=None, section=None, storage_class="common")
    obj = replace(obj, sections=obj.sections[:-1], symbols=(*obj.symbols[:-1], common))
    assert verify_tu_object(tu, target, obj).verified
    larger = replace(obj, symbols=(*obj.symbols[:-1], replace(common, size=12)))
    assert not verify_tu_object(tu, target, larger).verified
    more = replace(obj, symbols=(*obj.symbols, replace(common, name="other")))
    assert verify_tu_object(tu, target, more).extra_symbols == ("other",)


def test_typed_msvc_key_and_icf():
    tu, linked, obj = sample()
    name = "?first@@YAHXZ"
    key = msvc_cpp_keys(name)[0]
    tu = replace(tu, functions=(replace(tu.functions[0], name=key), *tu.functions[1:]))
    obj = replace(obj, symbols=(replace(obj.symbols[0], name=name), *obj.symbols[1:]))
    target = LinkedTarget(linked.image, {key: {4096, 8192}})
    assert verify_tu_object(tu, target, obj, indexed=True).verified


def test_extra_and_missing():
    tu, target, obj = sample()
    obj = replace(obj, symbols=obj.symbols[1:-1])
    report = verify_tu_object(tu, target, extra(obj, 2))
    assert report.extra_symbols == ("unexpected",)
    assert report.missing_symbols == ("first", "buf")
    assert not report.verified


def test_replaceable_and_weak():
    tu, target, obj = sample()
    obj = extra(obj, 1)
    assert verify_tu_object(tu, target, replace(obj, symbols=(*obj.symbols[:-1],
                            replace(obj.symbols[-1], is_weak=True)))).verified
    assert verify_tu_object(tu, target, replace(obj, sections=(
        replace(obj.sections[0], is_replaceable=True), *obj.sections[1:]))).verified


def test_msvc_coff_and_expansion(work):
    registry = load_registry()
    # A linked worktree may not have the main checkout's ignored machine configuration.
    main = Path("D:/DecompilePipeline/config.local.json")
    if not registry.resolve("msvc7.1").toolchain and main.is_file():
        registry = load_registry(config=main)
    tool = registry.resolve("msvc7.1").toolchain or registry.resolve("msvc6.5_sp5").toolchain
    if not tool:
        pytest.skip("local MSVC required")
    source = (b"int count=3; const int limit=7;\n"
              b"int first(void){return 1;} int second(void){return 2;} int third(void){return 3;}\n")
    code = b""
    for value in (1, 2, 3):
        code = code.ljust((value-1)*16, b"\xcc") + bytes.fromhex("558becb8") + struct.pack("<I", value) + b"\x5d\xc3"
    image = BinaryImage("flat", "x86_32", "little", (
        SectionView(1, ".text", 4096, len(code), 0, code, executable=True),
        SectionView(2, ".data", 8192, 4, 0, struct.pack("<I", 3)),
        SectionView(3, ".rdata", 12288, 4, 0, struct.pack("<I", 7), readonly=True),
    ))
    job = CompileJob(tool, ("/nologo", "/Od", "/c", "/Fo{obj}", "{src}"), "",
                     image.slice_va(4096, 10, "first"), source_name="sample.c")
    obj = load_object(run_compiler(job, source, work))
    spans = tuple(TuSectionSpan(s.name, s.va, s.va+s.size, executable=s.executable) for s in image.sections)
    functions = tuple(TuFunction(n, 4096+16*i, 10) for i, n in enumerate(("first", "second", "third")))
    tu = ProvenTu("sample.obj", "linker_map", "sample.map", image.arch, spans, functions,
                  (TuDataItem("count", 8192, 4, ".data"), TuDataItem("limit", 12288, 4, ".rdata", readonly=True)))
    linked = LinkedTarget(image)
    report = verify_tu_object(tu, linked, obj, source=source, job=job)
    assert report.verified, report.reasons
    from core.worker.policy import SourcePolicy
    permissive = SourcePolicy(allow_tu_local_inline=True)
    helper = b"static __inline int local(void){return 1;}\n"
    assert verify_tu_object(tu, linked, obj, source=source+helper, job=job).policy_reason
    assert verify_tu_object(tu, linked, obj, source=source+helper, job=job, policy=permissive).verified
    assert verify_tu_object(tu, linked, obj, source=source+helper[7:], job=job, policy=permissive).policy_reason
    padded = source.replace(b"int count=3;", b"char g_char=2; int g_global=42;")
    compiled = load_object(run_compiler(job, padded, work))
    data = replace(image.sections[1], data=struct.pack("<II", 2, 42), size=8)
    placed = LinkedTarget(replace(image, sections=(image.sections[0], data, image.sections[2])))
    proof = replace(tu, sections=(spans[0], replace(spans[1], end_va=8200), spans[2]),
                    data_items=(TuDataItem("g_char", 8192, 1, ".data"),
                                TuDataItem("g_global", 8196, 4, ".data"), tu.data_items[1]))
    assert compiled.symbol("_g_char").size == 4
    assert verify_tu_object(proof, placed, compiled).verified
    corrupt = tuple(replace(s, data=b"\x02\x01"+s.data[2:]) if s.name == ".data" else s
                    for s in compiled.sections)
    assert not verify_tu_object(proof, placed, replace(compiled, sections=corrupt)).verified
    tail = RelocSite(1, "IMAGE_REL_I386_DIR32", "extern", "_g_global")
    sites = {compiled.symbol("_g_char").section_index: (tail,)}
    assert not verify_tu_object(proof, placed, replace(compiled, relocs_by_section=sites)).verified
    assert not verify_tu_object(replace(proof, data_items=proof.data_items[1:]), placed, compiled).verified
    for added in (b'#pragma optimize("",off)\n', b"static inline int hidden(void){return 1;}\n",
                  b"#define BODY static int secret(void){return 1;}\nBODY\n"):
        report = verify_tu_object(tu, linked, obj, source=source+added, job=job)
        assert not report.verified and report.policy_reason and all(f.verified for f in report.functions)


def test_pdb_omap_empty_code_and_library_members(work):
    path = work / "members.pdb"
    msf = MsfFile(_pdb(False))
    streams = [msf.stream(i) for i in range(len(msf))]
    dbi = bytearray(streams[3])
    size = struct.unpack_from("<I", dbi, 24)[0]
    at = 64 + size
    info = dbi[64:at]
    info[-6:] = b"b.lib\0"
    struct.pack_into("<H", info, 34, 7)
    streams.append(streams[5].replace(struct.pack("<IH", 16, 1), struct.pack("<IH", 80, 1)))
    dbi[at:at] = info
    struct.pack_into("<I", dbi, 24, 2*size)

    def load():
        streams[3] = bytes(dbi)
        path.write_bytes(build_msf(streams, True))
        return load_pdb_tus(path, arch="x86_32", image_base=0)

    assert list(load()) == ["a.obj"]  # second member discarded
    dbi[-12:-12] = struct.pack("<H2xiiIH2xII", 1, 80, 32, 0x60000020, 1, 0, 0)
    struct.pack_into("<I", dbi, 28, 60)
    assert {t.functions[0].va for t in load().values()} == {0x1010, 0x1050}
    dbi[-4] = 4
    with pytest.raises(ProvenanceError, match="OMAP"):
        load()
    dbi[-4] = 255
    struct.pack_into("<I", dbi, at+36, 0)
    with pytest.raises(ProvenanceError, match="no attributed function"):
        load()
    struct.pack_into("<I", dbi, len(dbi)-36, 64)
    assert {t.functions[0].va for t in load().values()} == {0x1010, 0x1040}


def test_source_drivers(work, monkeypatch):
    from core.headers.opened import SandboxExec
    tu, target, obj = sample("sh2_be")
    tu = replace(tu, provenance="sh_manifest")
    source = b"int first(void){return 0;}\n"
    weak = replace(obj.symbols[3], name="sneak", is_weak=True)
    altered = replace(obj, symbols=(*obj.symbols, weak))

    def preprocess(command, **kwargs):
        assert "-E" in command and "-o" not in command
        kwargs["stdout"].write(b'# 1 "work.c"\n' + (kwargs["cwd"] / "work.c").read_bytes())
        return type("Result", (), {"returncode": 0})

    monkeypatch.setattr(SandboxExec, "run", preprocess)
    monkeypatch.setattr("compilers.sh2.multi_ver_bridge.preprocess_shc",
                        lambda job, source, folder: b'#line 1 "work.c"\n' + source)
    for driver in ("gcc.exe", "shc.exe"):
        job = CompileJob(Toolchain((work / driver,)), ("-c", "{src}", "-o", "{obj}"), "",
                         target.image.slice_va(4096, 4, "first"), source_name="work.c")
        assert verify_tu_object(tu, target, obj, source=source, job=job).verified
        for bad in (b'#include "../other.h"\n', b'#pragma optimize("",off)\n'):
            assert verify_tu_object(tu, target, obj, source=bad+source, job=job).policy_reason
        sneak = b"extern int sneak __attribute__((weak));\nint sneak = 5;\n"
        assert verify_tu_object(tu, target, altered, source=source+sneak, job=job).policy_reason
