"""Static AMD64 PE/COFF checks. No loaded executable is run."""
from dataclasses import replace
from pathlib import Path
from struct import pack, pack_into

import pytest

from compilers.catalogue import CATALOGUE
from compilers.fingerprint import fingerprint_file
from compilers.msvc.modern import x64_places
from compilers.msvc.rich import ToolCount
from compilers.registry import CompilerRegistry
from core.schema import RelocSite
from formats import FormatError, load_binary
from formats.base import SymbolDef
from formats.pe_coff import parse_coff_object, parse_pe
from formats.win64_pdata import Win64PeImage
from matching.address_proof import PROVEN, Place, prove_by_address
from matching.fast_verify import LinkedTarget, verify_object_against_target
from matching.msvc_sym import demangled_cpp_key, msvc_cpp_keys
from matching.win64_plants import (
    BASE, REL, ROW, RVA, TEXT, bounded, candidate, image, section, win64_controls, win64_faults,
)
from symbols.function_ranges import function_ranges
from symbols.function_starts import find_starts
from tests.binary_fixtures import COFF_RDATA, COFF_TEXT, Sec, Sym, coff_object


def pe(rows=ROW, unwind=b"\x01\0\0\0"):
    data = bytearray(0x800)
    data[:2] = b"MZ"
    pack_into("<I", data, 60, 0x80)
    pack_into("<4sHHIIIHH", data, 0x80, b"PE", 0x8664, 3, 0, 0, 0, 240, 0x22)
    opt = 0x98
    pack_into("<H", data, opt, 0x20B)
    pack_into("<IIQII", data, opt + 16, 0x1000, 0x1000, BASE, 4096, 512)
    pack_into("<II", data, opt + 56, 0x4000, 512)
    pack_into("<I", data, opt + 108, 16)
    pack_into("<II", data, opt + 112 + 24, 0x2000, len(rows))
    for i, (name, blob) in enumerate(((b".text", bytes.fromhex("31c0c390 cc c3cccc")),
                                      (b".pdata", rows), (b".xdata", unwind)), 1):
        pack_into("<8sIIIIIIHHI", data, opt + 240 + 40 * (i - 1), name, len(blob), i * 4096,
                  512, 512 * i, 0, 0, 0, 0, 0x60000020 if i == 1 else 0x40000040)
        data[512*i:512*i+len(blob)] = blob
    return parse_pe(bytes(data))


def test_exact_unwind_bounds_and_leaf_gap():
    target = pe()
    assert isinstance(target, Win64PeImage) and target.base_va == BASE
    assert find_starts(target) == {TEXT, TEXT + 5}
    assert function_ranges(target, {TEXT + 1: 2}) == [(TEXT, 4), (TEXT + 5, 1)]
    assert function_ranges(bounded(), {}) == [(TEXT, 4), (TEXT + 6, 1)]


def test_pdata_cannot_be_shortened_by_caller():
    target = pe()
    obj = candidate(bytes.fromhex("31c0c3"))
    assert not verify_object_against_target(target, obj, "f", va=TEXT, size=3).verified


def test_chain_and_handler_after_padded_codes():
    chain = b"\x21\0\0\0" + pack("<III", 0x1005, 0x1006, 0x3010)
    handler = b"\x09\x01\x01\0\x01\x30\0\0" + pack("<I", 0x1000)
    record = pe(unwind=chain + handler).pdata.at(TEXT)
    assert record.chained.handler_va == TEXT
    assert record.chained.codes == b"\x01\x30"
    assert record.chained.begin_va == TEXT + 5


@pytest.mark.parametrize("unwind", [
    b"\x21\0\0\0" + ROW, b"\x01\0\x02\0", b"\x09\0\0\0", b"\x09\0\0\0" + pack("<I", 0x2000),
    b"\x29\0\0\0", b"\0\0\0\0",
])
def test_bad_unwind(unwind):
    with pytest.raises(FormatError):
        pe(unwind=unwind)


@pytest.mark.parametrize("rows", [
    ROW[:-1], ROW + ROW, pack("<III", 0x1000, 0x1000, 0x3000),
    pack("<III", 0x1000, 0x1009, 0x3000), pack("<III", 0x1000, 0x1001, 0x4000),
])
def test_bad_directory(rows):
    with pytest.raises(FormatError):
        pe(rows)


def test_plants():
    assert all(dict(win64_faults()).values())
    assert all(win64_controls().values())


def test_rva_alias():
    left, right = RelocSite(0, RVA, "data", "a", 4), RelocSite(0, RVA, "data", "b")
    entries = ([Place(TEXT, 8)], [Place(TEXT + 4, 4)])
    mask = (1 << 64) - 1
    assert prove_by_address(left, right, entries, mask=mask) == PROVEN
    assert not prove_by_address(left, replace(right, kind="IMAGE_REL_AMD64_ADDR32"), entries, mask=mask)
    assert not prove_by_address(left, right, (entries[0], [Place(TEXT + 4 + 2**32, 4)]), mask=mask)


def test_x64_qualifiers():
    _, key = demangled_cpp_key("C::f(int *, Thing const &) const", cc="x64", is_free="0")
    assert key in msvc_cpp_keys("?f@C@@QEBAXPEAHAEBVThing@@@Z")
    assert key not in msvc_cpp_keys("?f@C@@QEAAXPEAHAEBVThing@@@Z")
    assert set(msvc_cpp_keys("?g@@3PEAHEA")).isdisjoint(msvc_cpp_keys("?g@@3PAHA"))
    names = ("QEAAXH", "QEBAXH", "QAEXH", "QEAAXPEAH", "QEAAXPEBH",
             "QEAAXAEBVThing@@", "QEAAXAEAVThing@@", "QEFIAAXH")
    seen = set()
    for name in names:
        keys = msvc_cpp_keys(f"?f@C@@{name}@Z")
        assert keys and seen.isdisjoint(keys)
        seen.update(keys)


def test_coff_runtime_function_reaches_xdata():
    # The function need not reference its own unwind information in the instruction stream.
    target = LinkedTarget(pe(), {"f": TEXT})
    for version in (1, 2):
        raw = coff_object(
            [Sec(".text", bytes.fromhex("31c0c390"), COFF_TEXT),
             Sec(".pdata", pack("<III", 0, 4, 0), COFF_RDATA, ((0, 0, 3), (4, 0, 3), (8, 2, 3))),
             Sec(".xdata", pack("<I", version), COFF_RDATA)],
            [Sym("f", 1, is_function=True), Sym("runtime", 2), Sym("$unwind$f", 3, local=True)],
        )
        obj = parse_coff_object(pack("<H", 0x8664) + raw[2:])
        report = verify_object_against_target(target, obj, "runtime", va=BASE + 0x2000, size=12)
        assert report.verified == (version == 1), report


def test_nested_exception_rvas():
    names = ("$cppxdata$f", "$stateUnwindMap$f", "$ip2state$f")
    tables = tuple(SymbolDef(name, ".xdata", 2, i * 4, 0, 4, "static") for i, name in enumerate(names))
    obj = candidate(bytes.fromhex("488d0500000000c3"), (RelocSite(3, REL, "const", names[0]),),
                    (section(2, ".xdata", 0, bytes(8) + b"ABCD"),), tables,
                    {2: tuple(RelocSite(i * 4, RVA, "const", names[i+1]) for i in range(2))})
    for last in (b"ABCD", b"ABCE"):
        data = pack("<II", 0x2004, 0x2008) + last
        target = image(bytes.fromhex("488d05f90f0000c3"), section(2, ".rdata", BASE + 0x2000, data))
        report = verify_object_against_target(target, obj, "f", va=TEXT, size=8)
        assert report.verified == (last == b"ABCD"), report


def test_catalogue_and_discovery(tmp_path):
    cl = tmp_path / "2022/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/cl.exe"
    cl.parent.mkdir(parents=True)
    cl.touch()
    try:
        assert x64_places(tmp_path)["14.4x"] == [str(cl.parent)]
    finally:
        cl.unlink()
    assert ToolCount(0x10C, 35207, 2).x64_id == "msvc14.4x_x64"
    assert ToolCount(0x102, 35207, 2).x64_id is None
    assert {"msvc8.0_x64", "msvc14.5x_x64", "mingw_gcc_x64"} <= CATALOGUE.keys()
    for build, group in ((23918, "0"), (26433, "1x"), (29337, "2x"), (33130, "3x"), (35207, "4x")):
        assert ToolCount(261, build, 1).x64_id == f"msvc14.{group}_x64"


def coff(code):
    raw = coff_object([Sec(".text", code, COFF_TEXT)], [Sym("f", 1, is_function=True)])
    return parse_coff_object(pack("<H", 0x8664) + raw[2:])


def samples():
    root = Path("D:/PhangradeWork/win64-stress/demos")
    yield root / "ChocolateDoom311/chocolate-doom.exe"
    yield root / "vkQuake138/vkQuake.exe"
    for places in x64_places().values():
        yield Path(places[0]) / "cl.exe"


@pytest.mark.parametrize("path", list(samples()), ids=str)
def test_static_real_slice(path):
    if not path.is_file():
        pytest.skip("optional AMD64 sample absent")
    target = load_binary(path)
    assert isinstance(target, Win64PeImage) and target.pdata
    compiler = fingerprint_file(path).compiler_id
    assert compiler.endswith("_x64")
    if path.name == "cl.exe":
        assert compiler == f"msvc{path.parents[3].name[:4]}x_x64"
        assert CompilerRegistry(roots=(path.parent,)).resolve(compiler).is_available
    # Round-trip a self-contained span through the COFF reader, then change its first byte.
    for entry in target.pdata:
        va, size = entry.begin_va, entry.function_bytes
        if not 5 <= size <= 64 or target.slice_va(va, size, "f").relocs:
            continue
        code = target.read_va(va, size)
        if coff(code).symbol("f").size != size:
            continue
        assert verify_object_against_target(target, coff(code), "f", va=va).verified
        changed = bytes([code[0] ^ 1]) + code[1:]
        assert not verify_object_against_target(target, coff(changed), "f", va=va).verified
        return
    pytest.fail("no self-contained runtime function")
