"""Two real compiler waves over small generated programs. Nothing linked is run."""
from __future__ import annotations

import json
import shutil
from dataclasses import replace

import pytest

import dp
from core.headers.access_decode import decode_access, instruction
from core.headers.escape import EscapeError
from core.headers.header_plants import request
from core.headers.requests import enqueue_request, list_requests, resolve_window
from core.headers.snapshot import create_snapshot, load_snapshot, verify_snapshot_intact
from core.onboard.headers import current_wave
from core.onboard.onboard import open_workspace
from core.schema import ChangeEvidence
from core.wave.project import load_wave
from formats.base import BinaryImage, SectionView
from matching.doctor.doctor_fixtures import MSVC_FLAGS, MSVC_ROOT, MWCC_FLAGS, find_mwcc
from matching.doctor.subtier_6d import Proposal
from matching.doctor.tiebreak_solver import PaddingSite, solve_decl_window
from matching.multi_ver import Toolchain
from matching.variant_compile import CompilerBackend
from tests.binary_fixtures import COFF_TEXT, Sec, dol_file, pe_file


def image(arch, raw):
    data = bytes.fromhex(raw)
    section = SectionView(1, ".text", 0x1000, len(data), 0, data, True)
    return BinaryImage("fixture", arch, "big" if arch.startswith("ppc") else "little", (section,))


@pytest.mark.parametrize("arch,raw,width", [
    ("x86_32", "8b4110", 4), ("x86_64", "488b4110", 8), ("ppc_gekko_be", "80640010", 4),
    ("mips_32_le", "1000828c", 4), ("sh4_le", "1452", 4), ("arm_32_le", "100091e5", 4),
    ("arm_64_le", "201040b9", 4), ("arm_64_le", "200840f9", 8), ("thumb_32_le", "0869", 4),
])
def test_read_only_decoder(arch, raw, width):
    target = image(arch, raw)
    read = instruction({"one": target, "two": (target, target)})
    access = read("one", 0x1000)
    assert access and access.displacement == 16 and access.width == width
    assert not read("two", 0x1000) and not read("wrong", 0x1000) and not read("one", 0x2000)


@pytest.mark.parametrize("raw", ["8d4110", "8b440110", "8b41", "8b0510000000"])
def test_no_address_calculation_or_truncated_operand(raw):
    assert not decode_access(image("x86_32", raw), 0x1000)


def test_include_escape(work):
    roots = [work / "inc", work / "shared"]
    for root in roots:
        root.mkdir()
    outside = work / "outside.h"
    outside.write_text("int outside;\n")
    header = roots[0] / "p.h"
    header.write_text('#include "other.h"\n')
    (roots[1] / "other.h").write_text("struct Point {};\n")
    with pytest.raises(EscapeError):
        create_snapshot(work, "wave-001", roots, [], changed={header: f'#include "{outside.as_posix()}"\n'})


HEADER = """#ifndef ITEM_H
#define ITEM_H
struct Item {
    virtual void tick();
    int a;
    int b;
    int c;
    int field_0x10;
};
struct Derived : public Item { int next; };
#endif
"""
BODY = 'extern "C" int fetch(Item *p) { return (p->field_0x10 >> 3) + p->a; }\n'
SOURCE = '#include "Item.h"\n' + BODY


def fixture(work, console, pch, regression):
    inc, extra = work / "include", work / "shared"
    inc.mkdir()
    extra.mkdir()
    (inc / "Item.h").write_text(HEADER)
    (extra / "stddef.h").write_text("#define offsetof(t,f) ((unsigned int)&(((t*)0)->f))\n")
    tools = work / "build/compilers"
    if console:
        if not (driver := find_mwcc()):
            pytest.skip("no GameCube compiler")
        home = tools / "GC/2.6"
        home.mkdir(parents=True)
        shutil.copyfile(driver, home / driver.name)
        if (driver.parent / "lmgr326b.dll").exists():
            shutil.copyfile(driver.parent / "lmgr326b.dll", home / "lmgr326b.dll")
        compiler = "mwcc_2.4.7"
        flags, va, arch, fmt = MWCC_FLAGS, 0x80003100, "ppc_gekko_be", "dol"
        chain = Toolchain((home / driver.name,))
    else:
        if not (MSVC_ROOT / "6.5/cl.exe").is_file():
            pytest.skip("no MSVC 6.5")
        home = tools / "MSVC/6.5"
        home.mkdir(parents=True)
        for name in ("cl.exe", "c1.dll", "c1xx.dll", "c2.dll", "mspdb60.dll"):
            shutil.copyfile(MSVC_ROOT / "6.5" / name, home / name)
        compiler = "msvc6.5_sp5"
        flags, va, arch, fmt = MSVC_FLAGS, 0x401000, "x86_32", "pe_coff"
        chain = Toolchain(tuple(home / n for n in ("cl.exe", "c1xx.dll", "c2.dll")))
    backend = CompilerBackend(chain, flags)
    obj = backend.compile_one(HEADER.replace("int field_", "unsigned int field_") + BODY)
    symbol = "fetch" if console else "_fetch"
    raw = obj.slice_symbol(symbol).raw_bytes
    read = "p->field_0x10 >> 2" if regression else "p->a"
    other = 'extern "C" int prior(Item *p) { return ' + read + '; }\n'
    prior = "prior" if console else "_prior"
    previous = backend.compile_one(HEADER + other).slice_symbol(prior).raw_bytes
    size = len(raw)
    raw += previous
    binary = dol_file(raw, b"\0"*4) if console else pe_file([Sec(".text", raw, COFF_TEXT, va=va)])
    (work / "sample.bin").write_bytes(binary)
    (work / "symbols.txt").write_text(f"{symbol} = .text:0x{va:X}; // type:function size:0x{size:X}\n"
                                      f"{prior} = .text:0x{va+size:X}; // type:function size:0x{len(previous):X}\n")
    base = [f for f in flags if f not in ("-o", "{obj}", "{src}", "/Fo{obj}")]
    build = dict(id="V1", role="target", format=fmt, arch=arch, default_compiler=compiler,
                 base_cflags=base, binaries=[dict(name="sample.bin", path="sample.bin")],
                 symbols_hint="symbols.txt")
    if pch:
        build["pch"] = dict(header="Item.h", pch_name="Item.pch")
    path = work / "project.json"
    path.write_text(json.dumps(dict(schema="decompile-pipeline-project/1", name="fixture",
                                    adapter="fixture", primary_build="V1", builds=[build],
                                    header_roots=["include"])))
    target = open_workspace(path).binaries[0].image
    for at in range(va, va + size):
        if (access := decode_access(target, at)) and access.displacement == 16:
            return path, symbol, ChangeEvidence("V1", hex(at), access.insn), prior, other
    pytest.fail(raw.hex())


def cli(capsys, path, *args, code=0):
    result = dp.main([*args, "--project", str(path), "--json"])
    output = capsys.readouterr()
    assert result == code, output.err + output.out
    return json.loads(output.out)


def first_wave(work, capsys, monkeypatch, console=False, pch=True, regression=False):
    path, name, evidence, prior, other = fixture(work, console, pch, regression)
    summary = cli(capsys, path, "prepare", "--no-ghidra", "--include-dir", str(work / "shared"))
    assert summary["wave_id"] == "wave-001"
    packets = work / ".work/prepare"
    rows = json.loads((packets / "index.json").read_bytes())["functions"]
    row = next(r for r in rows if r["name"] == name)
    (packets / row["starter"]).write_text(SOURCE)
    old = next(r for r in rows if r["name"] == prior)
    (packets / old["starter"]).write_text('#include "Item.h"\n' + other)
    site = PaddingSite(row["unit"], name, "Item", (evidence,))
    window = solve_decl_window({"V1": 0}, {"V1": {1}}, site=site).request
    with monkeypatch.context() as patch:
        patch.setattr("core.wave.project.proposals", lambda *a, **kw: [Proposal(SOURCE, "decl_count_window", 1, window)])
        report = cli(capsys, path, "wave", "--skip-calibrate")
    assert report["functions"][prior]["outcome"] == "MATCHED_6A", report
    assert report["functions"][name]["outcome"] == "HEADER_REQUEST"
    assert list_requests(work)[0].status == "queued"
    resolve_window(work, window.request_id, "class Descriptor;")
    field = replace(request("field", "unsigned int field_0x10", "0x10", "Item"),
                    function=name, evidence=(evidence,))
    enqueue_request(work, field)
    assert list_requests(work)[1].status == "staged"
    return path, name


@pytest.mark.parametrize("console,pch", [(False, True), (False, False), (True, False)])
def test_two_waves(work, capsys, monkeypatch, console, pch):
    path, name = first_wave(work, capsys, monkeypatch, console, pch)
    live = work / "include/Item.h"
    mirror = not console and not pch
    args = ["--apply-live"] if mirror else []
    result = cli(capsys, path, "wave", "--promote-only", *args)
    assert result["snapshot"] == "wave-002" and len(result["applied"]) == 2, result
    assert ("unsigned int" in live.read_text()) == mirror
    active, known = current_wave(open_workspace(path))
    assert active.name == known["wave_id"] == "wave-002"
    assert bool(load_snapshot(active).pch) == pch
    assert verify_snapshot_intact(active.parent / "wave-001")
    assert "class Descriptor;" in (active / "headers/include/Item.h").read_text()
    assert cli(capsys, path, "prepare", "--no-ghidra")["wave_id"] == "wave-002"
    spec = load_wave(path)[1][name]
    assert spec.snapshot == active
    assert any(str(active / "headers/shared") in f for f in spec.builds[0].job.flags)
    report = cli(capsys, path, "wave", "--skip-calibrate")
    assert report["functions"][name]["outcome"] == "MATCHED_6A", report


def test_matched_regression_isolated(work, capsys, monkeypatch):
    path, _ = first_wave(work, capsys, monkeypatch, regression=True)
    result = cli(capsys, path, "wave", "--promote-only", code=1)
    assert result["rejected"] == {"field": "matched caller regressed: _prior"}, result
    assert [r.status for r in list_requests(work)] == ["queued", "rejected"]
    parent, _ = current_wave(open_workspace(path))
    assert parent.name == "wave-001" and verify_snapshot_intact(parent)
    assert not (parent.parent / "wave-002").exists()
    assert "unsigned int" not in (work / "include/Item.h").read_text()


def test_live_divergence_aborts_publication(work, capsys, monkeypatch):
    path, _ = first_wave(work, capsys, monkeypatch)
    live = work / "include/Item.h"
    live.write_text("// local edit" + HEADER)
    assert dp.main(["wave", "--promote-only", "--project", str(path), "--apply-live"]) == 2
    assert "live header differs" in capsys.readouterr().err
    assert live.read_text() == "// local edit" + HEADER
    parent, _ = current_wave(open_workspace(path))
    assert parent.name == "wave-001" and not (parent.parent / "wave-002").exists()
    assert [r.status for r in list_requests(work)] == ["queued", "staged"]


@pytest.mark.parametrize("kind,decl,offset", [
    ("fix_vtable_slot", "virtual void other()", "0x0"),
    ("add_struct_field", "int exposed", "0x4"),
    ("add_struct_field", "double wide", "0x8"),
])
def test_console_hidden_slot_and_size(work, kind, decl, offset):
    from core.headers.mock import mock_compiler
    from core.headers.requests import apply_batch_canary
    from core.headers.snapshot import PchSource

    inc = work / "inc"
    inc.mkdir()
    (inc / "P.h").write_text("class P { int field_0x4; public: virtual void f(); int field_0x8; };")
    compiler = mock_compiler(work, "V1", inc, "P.h").without_pch()
    binary = work / "mwcceppc.exe"
    binary.write_bytes(b"mock")
    source = PchSource(replace(compiler, toolchain=Toolchain((binary,))), "mock")
    parent = create_snapshot(work, "wave-001", [inc], [])
    result = apply_batch_canary(work, parent, [source], [request("bad", decl, offset, "P", kind)])
    assert not result.passed and result.rejected
    if decl == "double wide":
        assert "sizeof(P)" in result.rejected["bad"]


def test_staged_member_proof_and_retry(work, monkeypatch):
    from types import SimpleNamespace

    from core.headers.mock import mock_compiler
    from core.headers.promote_wave import WaveProof
    from core.headers.requests import apply_batch_canary
    from core.headers.snapshot import PchSource
    from core.worker.sandbox import CheckResult

    inc = work / "inc"
    inc.mkdir()
    (inc / "Item.h").write_text("struct Item { int a; int field_0x04; };\n")
    sources = [PchSource(mock_compiler(work, "V1", inc, "Item.h"), "mock")]
    parent = create_snapshot(work, "wave-001", [inc], sources)
    read = instruction({"V1": image("x86_32", "8b4104c3 8b4104c3")})
    build = SimpleNamespace(job=SimpleNamespace(build_id="V1"), va=0x1000, size=4)
    spec = SimpleNamespace(builds=(build,), sealed_builds=lambda: (build,))
    evidence = ChangeEvidence("V1", "0x1000", read("V1", 0x1000).insn)

    def verify(self, caller, *args):
        if b"missing" in caller.source:
            return CheckResult(0)
        return CheckResult(1, verified=True)

    monkeypatch.setattr(WaveProof, "_trial", verify)

    def submit(key, body, *, entries=(evidence,), function="fetch"):
        decl = "int magic" if key == "good" else "float wrong_float"
        change = replace(request(key, decl, "0x4", "Item"), function=function, evidence=entries)
        source = f"int fetch(Item *p) {{ {body} }}".encode()
        enqueue_request(work, change, pending_source=source)
        pending = {(function, "Item", 4): source}
        proof = WaveProof(read, specs={"fetch": spec}, parent=parent, defines={}, pending=pending)
        return apply_batch_canary(work, parent, sources, proof=proof)

    fake = "(void)sizeof(((Item*)0)->wrong_float); return 0;"
    outside = replace(evidence, va="0x1004")
    assert "outside" in submit("foreign", fake, entries=(evidence, outside)).rejected["foreign"]
    assert "missing packet" in submit("unknown", fake, function="unknown").rejected["unknown"]
    forged = replace(evidence, insn="different")
    assert "unverified field access" in submit("forged", fake, entries=(forged,)).rejected["forged"]
    for key, body in (("size", fake), ("raw", "return *(unsigned*)((char*)p + 4);"),
                      ("offset", "return offsetof(Item, wrong_float);"),
                      ("nested", "return sizeof((p->wrong_float));"),
                      ("disabled", "\n#if 0\nreturn p->wrong_float;\n#endif\nreturn 0;"),
                      ("discard", "(void)p->wrong_float; return 0;"),
                      ("literal", '/* p->wrong_float */ return !!"p->wrong_float";'),
                      ("cast", "return *(unsigned*)&p->wrong_float;"),
                      ("other", "Other *q; return q->wrong_float;")):
        assert "invalid member access" in submit(key, body).rejected[key]
    result = submit("bad", "return p->wrong_float + p->missing;")
    assert "pending caller failed or regressed" in result.rejected["bad"]
    assert all(item.status == "rejected" for item in list_requests(work))
    result = submit("good", "return p->magic;")
    assert result.applied == ("good",) and not result.conflicts
    assert "int magic;" in (result.snapshot / "headers/inc/Item.h").read_text()


def test_matched_caller_must_use_proposed_member(work, monkeypatch):
    from core.headers.declaration import ChangeRefused
    from core.headers.promote_wave import WaveProof
    from core.headers.promotion import Caller
    from core.worker.sandbox import CheckResult

    inc = work / "inc"
    inc.mkdir()
    (inc / "Item.h").write_text("struct Item { int magic; };")
    parent = create_snapshot(work, "wave-001", [inc], [])
    ref = ("Item", 0, "int", 4)
    monkeypatch.setattr(WaveProof, "_trial", lambda *_: CheckResult(1, verified=True))
    for expr in ("sizeof(p->magic)", "*(int*)p", "p->magic"):
        caller = Caller("fetch", f"int fetch(Item *p) {{ return {expr}; }}".encode(), (), 1, matched=True)
        proof = WaveProof(None, (caller,), specs={}, parent=parent, defines={}, members={ref: "magic"})
        if expr == "p->magic":
            proof.corroborate(parent, [("fetch", ref)], float("inf"))
        else:
            with pytest.raises(ChangeRefused, match="caller proof missing"):
                proof.corroborate(parent, [("fetch", ref)], float("inf"))


def test_plain_c_canary_probe_source_and_c_mode(work):
    from core.headers.canary import _project
    from core.headers.compile import HeaderCompiler
    from core.headers.index import HeaderTree
    from core.headers.portable import _c_probe_source
    from core.headers.sources import HeaderSources
    from matching.multi_ver import Toolchain

    inc = work / "inc"
    inc.mkdir()
    (inc / "node.h").write_text("struct Node { int a; unsigned char pad_0x04[4]; };\n")
    cl_c = HeaderCompiler("win64", Toolchain((work / "cl.exe",)), ("/c", "/TC", "{src}", "/Fo{obj}"))
    cl_cpp = HeaderCompiler("win64", Toolchain((work / "cl.exe",)), ("/c", "{src}", "/Fo{obj}"))
    shc_c = HeaderCompiler("dc", Toolchain((work / "shc.exe",)), ("-cpu=sh4", "{src}", "-object={obj}"))
    assert cl_c.c_mode and not cl_c.codeview
    assert not cl_cpp.c_mode and cl_cpp.codeview
    assert shc_c.c_mode and not shc_c.codeview and shc_c.with_type_records().source_name == "probe.c"
    sources = HeaderSources([inc])
    tree = HeaderTree(sources, {})
    ctx, asked = _project(tree, ["Node"])
    probe = _c_probe_source(ctx, asked, sources)
    assert 'extern "C"' not in probe and ": public" not in probe
    assert "sizeof(struct Node)" in probe and "offsetof(struct Node, pad_0x04)" in probe
