"""Adversarial TU inputs and corresponding valid controls."""
from dataclasses import replace

import pytest

from core.tu import verify_tu_object
from core.tu.stitch import stitch_proven_tu
from core.tu.stitch_plants import ledger_fixture, save_sources
from core.tu.verify_plants import sample
from formats import load_object
from matching.multi_ver import run_compiler


@pytest.mark.plant
def test_cleanroom_before_compile_and_during_audit(work, monkeypatch):
    from core.worker.expansion import _Places
    from core.cleanroom import CleanRoomViolation

    (tu, linked, job), sources = ledger_fixture(work)
    blocked = work / "sub_cleanroom"
    blocked.mkdir()
    header = blocked / "truth.h"
    header.write_text("typedef int Value;\n")
    sources = {name: src.replace("shared.h", "sub_cleanroom/truth.h") for name, src in sources.items()}
    save_sources(work, sources)
    control = stitch_proven_tu(tu, linked, job, workspace=work)
    assert control.stitched_verified
    source = control.stitched_source.encode()
    obj = load_object(run_compiler(job, source, work))
    (blocked / "CLEANROOM.md").touch()
    monkeypatch.setattr("core.tu.stitch.run_compiler", lambda *a: pytest.fail("reached compiler"))
    with pytest.raises(CleanRoomViolation):
        _Places(job, work, ()).is_header(str(header))
    for change in ({}, {"working_dir": blocked}, {"support_files": (header,)},
                   {"flags": ("/I" + str(blocked),)}, {"env": {"INCLUDE": str(blocked)}},
                   {"env": {"CL6_MAP": str(blocked) + "=x"}}, {"env": {"WIBO_DRIVE_X": str(blocked)}}):
        if change:
            ledger_fixture(work)
        candidate = replace(job, **change)
        report = stitch_proven_tu(tu, linked, candidate, workspace=work)
        assert not report.stitched_verified and "clean-room" in report.reasons[0]
        text = source if not change else b"int first(void){return 1;}"
        assert "clean-room" in verify_tu_object(tu, linked, obj, source=text, job=candidate).policy_reason


@pytest.mark.parametrize("group", [".rdata$r", ".CRT$XCU"])
def test_grouped_pe_storage(group):
    tu, linked, obj = sample()
    tu = replace(tu, provenance="pdb_dbi")
    code, data, ro, bss = obj.sections
    sections = (replace(code, name=".text$di"), data, replace(ro, name=group), bss)
    obj = replace(obj, sections=sections)
    assert verify_tu_object(tu, linked, obj).verified
    assert not verify_tu_object(replace(tu, provenance="dtk_splits"), linked, obj).verified
    wrong = replace(sections[2], data=b"oops")
    assert not verify_tu_object(tu, linked, replace(obj, sections=(*sections[:2], wrong, bss))).verified


@pytest.mark.parametrize("name", [".chks64", ".sxdata"])
def test_nonloaded_metadata(name):
    tu, linked, obj = sample()
    section = replace(obj.sections[1], name=name, index=5)
    assert verify_tu_object(tu, linked, replace(obj, sections=(*obj.sections, section))).verified
    bad = replace(section, executable=True)
    assert not verify_tu_object(tu, linked, replace(obj, sections=(*obj.sections, bad))).verified


def test_real_msvc_alignment_gap(work):
    from core.tu.stitch_plants import _fixture
    from core.tu import TuFunction

    first = bytes.fromhex("558becb8010000005dc3")
    second = bytes.fromhex("558becb8020000005dc3")
    source = b"int f1(void){return 1;} int f2(void){return 2;}"
    for gap in (6, 0):
        code = first + b"\xcc"*gap + second
        functions = (TuFunction("_f1", 4096, 10), TuFunction("_f2", 4106+gap, 10))
        tu, linked, job = _fixture(code, functions, ("/Od",))
        obj = load_object(run_compiler(job, source, work))
        proof = replace(tu, provenance="pdb_dbi")
        result = verify_tu_object(proof, linked, obj)
        assert all(f.verified for f in result.functions)
        if gap:
            assert result.verified
        else:
            assert not result.verified
            assert any("relative offset" in why for why in result.reasons)
            assert any("26 != 20" in why for why in result.reasons)


def test_unclaimed_linker_thunk_does_not_discard_other_modules(work):
    from struct import pack, pack_into, unpack_from
    from core.tu import load_pdb_tus, ProvenanceError
    from symbols.readers.debug_fixtures import build_msf
    from symbols.readers.pdb_msf import MsfFile
    from tests.test_whole_tu_verify import _pdb

    msf = MsfFile(_pdb(False))
    streams = [msf.stream(i) for i in range(len(msf))]
    dbi = bytearray(streams[3])
    size, = unpack_from("<I", dbi, 24)
    info = bytearray(64) + b"b.obj\0b.obj\0"
    pack_into("<H", info, 34, 0xffff)
    dbi[64+size:64+size] = info
    pack_into("<II", dbi, 24, size+len(info), 60)
    dbi[-12:-12] = pack("<H2xiiIH2xII", 2, 0, 8, 0x60000020, 1, 0, 0)
    streams[3] = bytes(dbi)
    path = work / "thunks.pdb"
    headers = streams[6]

    def load(section):
        streams[6] = headers + pack("<8sII24x", section, 8, 0x2000)
        path.write_bytes(build_msf(streams, True))
        return load_pdb_tus(path, arch="x86_32", image_base=0)

    assert list(load(b".text$x")) == ["a.obj"]
    with pytest.raises(ProvenanceError, match="no attributed function"):
        load(b".text")


def test_merged_startup_and_grouped_readonly_storage():
    tu, linked, obj = sample()
    text, data, ro, bss = obj.sections
    sections = (text, replace(data, name=".CRT$XCU"), replace(ro, name=".rdata$r"), bss)
    obj = replace(obj, sections=sections)
    spans = tuple(replace(s, section=".rdata") if s.section == ".data" else s for s in tu.sections)
    items = tuple(replace(i, section=".rdata") if i.section == ".data" else i for i in tu.data_items)
    tu = replace(tu, provenance="pdb_dbi", sections=spans, data_items=items)
    assert verify_tu_object(tu, linked, obj).verified
    wrong = replace(sections[1], data=b"oops")
    assert not verify_tu_object(tu, linked, replace(obj, sections=(text, wrong, *sections[2:]))).verified


@pytest.mark.parametrize("fill", [b"\0", b"\x90", b"\xcc"])
def test_only_unoccupied_alignment_tail(fill):
    tu, linked, obj = sample()
    tu = replace(tu, provenance="dtk_splits")
    code = obj.sections[0]
    padded = replace(code, alignment=4, data=code.data+fill*3, size=12)
    obj = replace(obj, sections=(padded, *obj.sections[1:]))
    assert verify_tu_object(tu, linked, obj).verified
    occupied = replace(obj.symbols[0], storage_class="label", name="extra", offset=9)
    assert not verify_tu_object(tu, linked, replace(obj, symbols=(*obj.symbols, occupied))).verified
    bad = replace(padded, data=code.data + fill + b"!" + fill)
    assert not verify_tu_object(tu, linked, replace(obj, sections=(bad, *obj.sections[1:]))).verified


def test_map_chunk_with_short_attributed_extent():
    from types import SimpleNamespace
    from core.tu.loaders import _check_map, ProvenanceError

    lines = [" 0001:00000000 00000004H .text CODE", " Static symbols", " 0001:00000000 _s 00401000 f a.obj"]
    row = SimpleNamespace(name="_s", section=".text", unit="a.obj", va=0x401000, size=4)
    _check_map(lines, [row])
    row.size = 3
    with pytest.raises(ProvenanceError, match="incomplete map coverage"):
        _check_map(lines, [row])


def test_map_split_data_requires_one_object_origin():
    from core.tu.model import TuSectionSpan
    from matching.linked_target import LinkedTarget

    tu, linked, obj = sample()
    first = replace(tu.data_items[0], size=1)
    second = replace(first, name="next", va=0x2004, size=4)
    spans = (TuSectionSpan(".data", 0x2000, 0x2001), TuSectionSpan(".data", 0x2004, 0x2008))
    tu = replace(tu, sections=(tu.sections[0], *spans, *tu.sections[2:]),
                 data_items=(first, second, *tu.data_items[1:]))
    image = linked.image
    data = replace(image.sections[1], size=8, data=b"a\0\0\0four")
    target = LinkedTarget(replace(image, sections=(image.sections[0], data, *image.sections[2:])))
    for offset in (4, 1):
        raw = data.data[:offset] + b"four"
        storage = replace(obj.sections[1], data=raw, size=len(raw))
        a = replace(obj.symbols[3], size=1)
        b = replace(obj.symbols[3], name="next", offset=offset, va=offset)
        unit = replace(obj, sections=(obj.sections[0], storage, *obj.sections[2:]),
                       symbols=(*obj.symbols[:3], a, b, *obj.symbols[4:]))
        proof = verify_tu_object(tu, target, unit)
        assert all(row.verified for row in proof.data_items), proof
        assert proof.verified == (offset == 4), proof
        if offset == 1:
            assert "relative offset in .data: next" in proof.reasons
