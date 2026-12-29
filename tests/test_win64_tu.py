"""AMD64 DBI ownership and MSVC exception metadata controls."""
from dataclasses import replace
from struct import pack, pack_into, unpack_from

import pytest

from core.tu import (ProvenanceError, ProvenTu, TuDataItem, TuFunction, TuSectionSpan,
                     load_pdb_tus, verify_tu_object)
from formats.pe_coff import parse_coff_object
from matching.linked_target import LinkedTarget
from matching.win64_plants import BASE, TEXT
from symbols.readers.debug_fixtures import build_msf
from symbols.readers.pdb_msf import MsfFile
from tests.binary_fixtures import COFF_RDATA, COFF_TEXT, Sec, Sym, coff_object
from tests.test_whole_tu_verify import _pdb
from tests.test_win64_pipeline import pe


def _data(name, segment, offset):
    body = pack("<IIH", 0x74 if name else 0, offset, segment) + name + b"\0"
    return pack("<HH", 2 + len(body), 0x110C) + body


def _linked_pdb(path, fault, arch="x86_64"):
    msf = MsfFile(_pdb(False))
    streams = [msf.stream(i) for i in range(len(msf))]
    dbi = bytearray(streams[3])
    length, = unpack_from("<I", dbi, 24)
    end = 64 + length
    member = bytearray(dbi[64:end].replace(b"a.obj", b"b.obj"))
    pool = bytearray(64) + b"* CIL *\0obj\0"
    pack_into("<H", pool, 34, 0xffff)
    alias = bytearray(streams[5])
    if fault == "extent":
        pack_into("<I", alias, 20, 31)
    alias += _data(b"shared", 2, 14 if fault == "pool" else 12)
    streams.append(bytes(alias))
    pack_into("<HI", member, 34, 7, len(alias))
    streams[5] += _data(b"", 1, 60 if fault == "table" else 36)
    streams[5] += _data(b"counter", 2, 6 if fault == "bss" else 4)
    pack_into("<I", dbi, 100, len(streams[5]))
    streams[6] += pack("<8sII24x", b".data", 32, 0x2000)
    pack_into("<I", dbi, end + 16, 0x60000020 if fault == "comdat" else 0x60001020)
    dbi[end:end] = member + pool
    pack_into("<I", dbi, 24, length + len(member) + len(pool))
    pack_into("<I", dbi, 28, 116)
    for offset, size, flags, owner in [(4, 4, 0xc0000080, 0), (8, 4, 0xc0000040, 1),
                                        (12, 4, 0xc0000040, 2)]:
        dbi[-12:-12] = pack("<H2xiiIH2xII", 2, offset, size, flags, owner, 0, 0)
    streams[3] = bytes(dbi)
    path.write_bytes(build_msf(streams, True))
    return load_pdb_tus(path, arch=arch, image_base=BASE)


@pytest.mark.parametrize("arch", ["x86_32", "x86_64"])
def test_folded_procedure_pooled_storage_and_anonymous_table(work, arch):
    path = work / "linked.pdb"
    units = _linked_pdb(path, None, arch)
    assert list(units) == ["a.obj"]
    assert units["a.obj"].functions == (TuFunction("add", TEXT+16, 32),)
    assert units["a.obj"].data_items == (TuDataItem("counter", BASE+0x2004, 4, ".bss", bss=True),)
    for fault in ("extent", "pool", "table", "comdat", "bss"):
        with pytest.raises(ProvenanceError, match="outside DBI"):
            _linked_pdb(path, fault, arch)


def test_whole_unwind_and_addr32nb(work):
    raw = coff_object(
        [Sec(".text", bytes.fromhex("31c0c3"), COFF_TEXT),
         Sec(".pdata", pack("<III", 0, 3, 0), COFF_RDATA, ((0, 0, 3), (4, 0, 3), (8, 2, 3))),
         Sec(".xdata", pack("<I", 1), COFF_RDATA)],
        [Sym("f", 1, is_function=True), Sym("$pdata$f", 2, local=True), Sym("$unwind$f", 3, local=True)])
    obj = parse_coff_object(pack("<H", 0x8664) + raw[2:])
    spans = (TuSectionSpan(".text", TEXT, TEXT+3, executable=True),
             TuSectionSpan(".rdata", BASE+0x3000, BASE+0x3004, readonly=True))
    tu = ProvenTu("a.obj", "pdb_dbi", str(work / "a.pdb"), "x86_64", spans,
                  (TuFunction("f", TEXT, 3),), image_base=BASE)
    target = LinkedTarget(pe(rows=pack("<III", 0x1000, 0x1003, 0x3000)))
    assert verify_tu_object(tu, target, obj).verified
    code, pdata, xdata = obj.sections
    grouped = (replace(code, name=".text$mn"), replace(pdata, name=".pdata$f", associated_with=code.index),
               replace(xdata, name=".xdata$f", associated_with=code.index))
    assert verify_tu_object(tu, target, replace(obj, sections=grouped)).verified
    directory = TuSectionSpan(".pdata", BASE+0x2000, BASE+0x200c, readonly=True)
    assert verify_tu_object(replace(tu, sections=(*spans, directory)), target, obj).verified
    short = replace(directory, end_va=directory.end_va-4)
    assert not verify_tu_object(replace(tu, sections=(*spans, short)), target, obj).verified
    broken = (*grouped[:2], replace(grouped[2], associated_with=pdata.index))
    assert not verify_tu_object(tu, target, replace(obj, sections=broken)).verified
    for altered in (replace(xdata, data=pack("<I", 2)), replace(pdata, data=pack("<III", 0, 2, 0))):
        sections = tuple(altered if s.index == altered.index else s for s in obj.sections)
        assert not verify_tu_object(tu, target, replace(obj, sections=sections)).verified
    a, b, c = obj.relocs_by_section[pdata.index]
    for sites in ((a, b), (a, b, replace(c, kind="IMAGE_REL_AMD64_ADDR32")),
                  (a, b, replace(c, target_name="f")), (a, replace(b, addend=2), c)):
        broken = replace(obj, relocs_by_section={pdata.index: sites})
        assert not verify_tu_object(tu, target, broken).verified
