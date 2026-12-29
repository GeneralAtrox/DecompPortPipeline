"""Static controls for flat overlays, sealed SHC jobs and register-based starters."""
import base64
import json
import re
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from arch import get_adapter
from compilers.sh2 import drivers
from core.codec import SchemaError
from core.onboard.onboard import open_workspace, run_onboard
from core.onboard.prepare import prepare
from core.schema import PROJECT_SCHEMA
from core.stamp import short_temp_dir
from core.wave.project import compile_flags
from core.wave.symbol_bind import emit_shared_headers, merge_cleanroom_symbols
from core.worker.sealed_text import SealedText, TamperError
from formats import FormatError, load_object
from matching.fast_verify import verify_slice
from matching.multi_ver import CompileJob, Toolchain, run_compiler
from matching.variant_compile import CompilerBackend
from matching.starter.indexed import IndexedNames
from matching.starter.names import name_places, pretty_name
from matching.starter.places import Draft, RESULT, THIS, places
from matching.starter.declarator import parameter_list
from matching.starter.signature import Prototype, prototype_of, shape_of
from matching.starter.starter import synthesize_starter


def project(root, **layout):
    binaries = []
    for i, (filename, base) in enumerate((("1ST_READ.BIN", 0x8C010000), ("overlay.BIN", 0x8C120000))):
        (root / filename).write_bytes(bytes.fromhex("4360 0B00 0170 0900") + bytes(8))
        hint = f"symbols{i}.txt"
        (root / hint).write_text(f"leaf{i} = .text:0x{base:X}; // type:function size:0x6\n")
        binaries.append(dict(name=filename, path=filename, symbols_path=hint))
    binaries[1].update(layout)
    build = dict(id="main", role="target", format="flat", arch="sh4_le",
                 binaries=binaries, default_compiler="shc_5.1_r04")
    path = root / "project.json"
    path.write_text(json.dumps(dict(schema=PROJECT_SCHEMA, name="probe", adapter="generic",
                                    primary_build="main", builds=[build])))
    return path


def test_onboard_overlay(tmp_path):
    path = project(tmp_path, base_va="0x8c120000", gaps=["8c120008-8c12000c"])
    assert run_onboard(str(path), "symbols", False) == 0
    main, overlay = open_workspace(path).binaries
    assert main.image.sections[0].va == 0x8C010000
    assert [s.va for s in overlay.image.sections] == [0x8C120000, 0x8C12000C]
    result = prepare(path, ghidra=False, broker_factory=lambda *_: None)
    assert result["functions"] == 2


@pytest.mark.parametrize("base,gaps", [(1, []), ("xyz", []), (0, ["bad"]), (0, ["4-12"]),
                                        (0, ["0-6", "4-8"]), (0, ["0-10"])])
def test_invalid_overlay(tmp_path, base, gaps):
    path = project(tmp_path, base_va=base, gaps=gaps)
    with pytest.raises((SchemaError, FormatError)):
        open_workspace(path).binaries[1].parsed
    assert run_onboard(str(path), "ingest", False) == 2


@pytest.mark.parametrize("arch", ["sh4_le", "ppc_32_be", "x86_64"])
def test_no_ee_decode(arch, monkeypatch):
    monkeypatch.setattr("matching.starter.indexed._ee", lambda *_: pytest.fail("EE decoder ran"))
    image = SimpleNamespace(arch=arch, read_va=lambda *_: bytes.fromhex("f0ffbd27 0000000c"))
    index = IndexedNames({}, {4096: dict(name="leaf", size=8)}, image)
    text = index.typed(4096, "uint32_t __cdecl sub_1000(uint32_t param_1) { return param_1; }")
    assert "uint32_t leaf(uint32_t cursor)" in text and "return cursor;" in text
    assert not any(word in text for word in ("$sp", "jal", "__cdecl", "EeBody"))


@pytest.mark.parametrize("family,arch,prefix", [
    ("shc", "sh4_le", True), ("mwcc", "ppc_32_be", False), ("gnu_sh", "sh4_le", False),
    ("gcc", "mips_32_le", False), ("clang", "x86_64", False), ("msvc", "x86_32", True),
])
def test_headers(tmp_path, family, arch, prefix):
    path = tmp_path / "symbols.txt"
    path.write_text("foo = .text:0x1000; // type:function\n")
    args = dict(family=family, arch=arch, symbols_txt=(path,),
                pe_tables=SimpleNamespace(globals_by_va={8192: ("counter", "", 8)}))
    symbols = merge_cleanroom_symbols({}, **args)
    assert ("_foo" in symbols) == ("_counter" in symbols) == prefix
    emit_shared_headers(tmp_path, **args)
    text = "".join(p.read_text() for p in tmp_path.glob("*.h"))
    assert "foo(" in text and "counter" in text
    if family != "msvc":
        assert "__cdecl" not in text and "__int64" not in text


@pytest.mark.parametrize("arch,regs", [("sh4_le", "fr4 fr5 fr6 fr7"), ("ppc_32_be", "f1 f2 f3 f4"),
                                        ("x86_64", "xmm0 xmm1 xmm2 xmm3")])
def test_fp(arch, regs):
    draft = Draft("", parameter_list(", ".join("float " + r for r in regs.split())))
    proto = Prototype("int", "foo", tuple(parameter_list("float, float, float, float")))
    assert places(draft, proto, arch=arch) == [(i, 0) for i in range(4)]


def test_hidden_slots_and_wide_names():
    draft = Draft("", parameter_list("void* rcx, void* rdx, float xmm2, float xmm3"))
    proto = Prototype("Obj", "Obj::foo", tuple(parameter_list("float, float")), is_member=True, gives_object=True)
    assert places(draft, proto, arch="x86_64") == [(THIS, 0), (RESULT, 0), (0, 0), (1, 0)]
    assert shape_of("?foo@Bar@@QEAAHH@Z").code == "A"
    assert name_places("FUN_140001000()", {0x140001000: "foo"}) == "foo()"


@pytest.mark.parametrize("symbol,head", [("foo__3BarFi", "int Bar::foo(int)"),
                                          ("_ZN3Bar3fooEi", "int Bar::foo(int)"),
                                          ("_Z3fooif", "int foo(int, float)")])
def test_symbol_only(symbol, head):
    assert prototype_of(symbol, pretty_name(symbol)).head == head
    code = synthesize_starter(symbol, 4096, arch="ppc_32_be", disassembly=["blr"]).source_code
    assert head.split("(")[0] + "(int " in code


@pytest.mark.parametrize("arch,order", [("sh2_be", "big"), ("sh4_le", "little")])
def test_live_nops(arch, order):
    def padding(*words):
        raw = b"".join(w.to_bytes(2, order) for w in words)
        return get_adapter(arch).trailing_padding(raw, nops_only=True)

    assert padding(11, 9) == padding(0x8901, 11, 9, 9) == padding(11, 9, 0) == 0
    assert padding(0x6043, 11, 0x7001, 9) == 2


@pytest.mark.parametrize("version", ["shc_5.1_r04", "shc_5.1_r11", "shc_5.0_r10"])
def test_real_shc(version):
    cc, reason = drivers.find_compiler(version)
    if not cc:
        pytest.skip(reason)
    flags = cc.dreamcast_flags() if "5.1" in version else drivers.FIXED_FLAGS["shc"]
    header = SealedText.of("lean_context.h", "#define STEP 1\n")
    job = CompileJob(Toolchain(cc.files), compile_flags(flags, "shc"), "", None, sealed_files=(header,))
    with short_temp_dir("smoke") as folder:
        assert re.fullmatch("dp-[0-9a-f]{8}", folder.name)
        src = b'#include "lean_context.h"\nint foo(int x) { return x + STEP; }\n'
        made = load_object(run_compiler(job, src, folder)).slice_symbol("foo")
        header.verify(folder)
        if made.arch == "sh4_le":
            from core.worker.expansion import expansion_refusal

            assert expansion_refusal(job, src, folder) is None
            hidden = SealedText.of("lean_context.h", "#define STEP __asm\n")
            bad = replace(job, sealed_files=(hidden,))
            assert "inline assembler" in expansion_refusal(bad, src, folder)
            header.verify(folder)
        nop = bytes.fromhex("0900" if made.arch == "sh4_le" else "0009")
        raw = made.raw_bytes + nop
        trim = get_adapter(made.arch).trailing_padding(raw, nops_only=True)
        assert trim == 2
        target = replace(made, size=len(raw), raw_bytes_b64=base64.b64encode(raw).decode(), alignment_nops=trim)
        report = verify_slice(target, made)
        assert report.verified and report.match_ratio == 1.0
    backend = CompilerBackend(job.toolchain, job.flags, sealed_files=(header,))
    variants = [src.decode(), src.decode().replace("STEP;", "STEP + 1;")]
    assert backend.compile_one(variants[0]).slice_symbol("foo").raw_bytes == made.raw_bytes
    first, second = backend.compile_each(variants)
    assert first.slice_symbol("foo").raw_bytes != second.slice_symbol("foo").raw_bytes


def test_sh4_manifest_pool_and_delay_slot(tmp_path):
    from core.tu import load_sh_manifest_tus, verify_tu_object
    from formats import load_flat_image
    from matching.linked_target import LinkedTarget

    cc, reason = drivers.find_compiler("shc_5.1_r04")
    if not cc:
        pytest.skip(reason)
    flags = cc.dreamcast_flags()
    job = CompileJob(Toolchain(cc.files), compile_flags(flags, "shc"), "", None)
    src = (b"void quiet(void){}\nconst int mark=23; int seed=17; int spare;\n"
           b"int value(void){return 0x12345678;}\n")
    with short_temp_dir("sh4-unit") as folder:
        obj = load_object(run_compiler(job, src, folder))
    base = 0x8C010000
    image = tmp_path / "image.bin"
    raw = bytes.fromhex("0b000900 01d00b00 09000900 78563412 17000000 11000000 00000000")
    image.write_bytes(raw)
    (tmp_path / "src").mkdir()
    (tmp_path / "src/group.c").write_bytes(src)
    (tmp_path / "include").mkdir()
    unit = dict(source="group.c", va_start=base, va_end=base+16,
                functions=[dict(name="quiet", va=base, size=4), dict(name="value", va=base+4, size=12)],
                rodata_va=base+16, rodata_size=4, data_va=base+20, data_size=4, bss_va=base+24, bss_size=4)
    symbols = dict(mark=base+16, seed=base+20, spare=base+24)
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(dict(arch="sh4_le", image=image.name, base_va=base, symbols=symbols,
                                    compiler=dict(id=cc.compiler_id, flags=flags), units=[unit])))
    tu = load_sh_manifest_tus(path)["group.c"]

    def verify(source=src, compiler=job):
        linked = LinkedTarget(load_flat_image(image, base, arch="sh4_le"), symbols)
        return verify_tu_object(tu, linked, obj, source=source, job=compiler)

    assert verify().verified
    header = SealedText.of("lean_context.h", "#define WORD __asm\n")
    bad = b'#include "lean_context.h"\n' + src.replace(b"0x12345678", b"WORD")
    assert "inline assembler" in verify(bad, replace(job, sealed_files=(header,))).policy_reason
    for addition, reason in (
        (b'_builtin_asm("nop");\n', "inline assembler"),
        (b'#define PASTE(a,b) a##b\nPASTE(_a,sm)("nop");\n', "inline assembler"),
        (b"#define HIDE static int evil(int x){return x+99;}\nHIDE\n", "another function"),
    ):
        assert reason in verify(addition + src).policy_reason
    from tempfile import TemporaryDirectory
    from core.short_root import DEFAULT_SHORT_ROOT

    # This generation of SHC cannot read a dash in a literal include name.
    with TemporaryDirectory(dir=DEFAULT_SHORT_ROOT, prefix="shc") as home:
        outside = Path(home) / "unhashed.h"
        outside.write_text("int unseen;\n")
        indirect = SealedText.of("lean_context.h", f'#include "{outside.as_posix()}"\n')
        indirect_job = replace(job, sealed_files=(indirect,))
        indirect_src = b'#include "lean_context.h"\n' + src
        assert "no folder" in verify(indirect_src, indirect_job).policy_reason
        hashed = replace(indirect_job, flags=(*job.flags, "-include=" + home))
        assert verify(indirect_src, hashed).verified
    for offset in (2, 12):
        fault = bytearray(raw)
        fault[offset] ^= 1
        image.write_bytes(fault)
        report = verify()
        assert not report.verified and any("byte mismatch" in why for why in report.reasons)


@pytest.mark.parametrize("changed", ["lean_context.h", "work.c"])
def test_tamper(tmp_path, monkeypatch, changed):
    def run(stage, command):
        assert "work.c" in command and "-object=work.obj" in command
        assert (stage.folder / "work.c").read_bytes() == b"int x;\r\n"
        (stage.folder / changed).write_bytes(b"changed")
        return 0, ""

    monkeypatch.setattr("compilers.sh2.multi_ver_bridge._install", lambda _: tmp_path)
    monkeypatch.setattr(drivers.Stage, "_run", run)
    job = CompileJob(Toolchain((tmp_path / "shc.exe",)), (), "", None,
                     sealed_files=(SealedText.of("lean_context.h", "int x;\n"),))
    with pytest.raises(TamperError):
        run_compiler(job, b"int x;\n", tmp_path)


def test_overlay_program_preserves_base_va_gaps_and_judges_stamp(tmp_path):
    from core.wave.check import Build, Program
    from core.wave.symbol_bind import merge_cleanroom_symbols
    from matching.multi_ver import CompileJob, _JUDGES, verifier_stamp
    from formats.base import SectionView, make_slice

    for mod in ("headers/access_decode", "headers/promote_wave", "wave/project_headers", "onboard/flat_binary"):
        assert mod in _JUDGES
    assert len(verifier_stamp()) == 64

    ovl = tmp_path / "OVL.BIN"
    ovl.write_bytes(bytes.fromhex("0b000900" + "0000" * 6))
    prog = Program(
        ovl, "flat", {"ovl_fn": (0x8C200000,)}, "dc/ovl",
        base_va=0x8C200000, gaps=("8C200008-8C20000C",), arch="sh4_le",
    )
    lt = prog.target()
    assert lt.image.sections[0].va == 0x8C200000
    assert lt.image.read_va(0x8C200000, 4) == bytes.fromhex("0b000900")
    assert lt.image.entry_point == 0x8C200000

    cl_stub = tmp_path / "cl.exe"
    cl_stub.write_bytes(b"MZ")
    slc = make_slice("sh4_le", lt.image.sections[0], bytes.fromhex("0b000900"), 0x8C200000, "ovl_fn", (), "dc", "ovl", linked=True)
    bld = Build(CompileJob(Toolchain((cl_stub,)), ("/c",), "h", slc), prog, 0x8C200000, 4)
    restored = Build.from_json(bld.to_json(), prog.symbols, tmp_path)
    assert restored.program.base_va == 0x8C200000
    assert restored.program.gaps == ("8C200008-8C20000C",)
    assert restored.program.target().image.sections[0].va == 0x8C200000

    sym = tmp_path / "symbols.txt"
    sym.write_text("CalcSum = .text:0x140001000; // type:function size:0x10\n", encoding="utf-8")
    x64_syms = merge_cleanroom_symbols({}, symbols_txt=(sym,), arch="x86_64", family="msvc")
    assert "CalcSum" in x64_syms and "_CalcSum" not in x64_syms
    x86_syms = merge_cleanroom_symbols({}, symbols_txt=(sym,), arch="x86_32", family="msvc")
    assert "CalcSum" in x86_syms and "_CalcSum" in x86_syms
