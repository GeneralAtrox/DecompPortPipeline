"""BW1 writable header definitions in VC6 COFF, including consumers outside the owning split."""
from __future__ import annotations

import struct

import pytest

from formats.coff_object import parse_coff_object
from projects.bw1_coff_data import built_findings, coff_findings
from projects.bw1_data_lint import placed_in
from projects.bw1_lint_plants import _ROOM, _write
from projects.bw1_mac_source import Source

_SOURCE = "#include <iostream>\n#include <map>\n"
_TEMPLATE = "?s_val@?$Foo@H@@2HA"
_PSAVE = "?_Psave@?1??use_facet@std@@YAABV?$ctype@D@2@ABVlocale@2@PBV32@_N@Z@4PBVfacet@42@B"
_FACSAV = "?_Facsav@?$_Tidyfac@V?$ctype@D@std@@@std@@0PAV?$ctype@D@2@A"
_SHARED = (
    *(f"?_Nil@?$_Tree@UKey{i}@@@std@@1PAU_Node@12@A" for i in range(8)),
    "?_Nilrefs@?$_Tree@UKey0@@@std@@1IA",
    *(name.replace("ctype", facet) for name in (_PSAVE, _FACSAV) for facet in ("ctype", "num_get", "num_put", "numpunct")),
)
_SPLIT = f"{_ROOM.removeprefix('src/')}:\n\t.bss start:0x00C00000 end:0x00C00020\n"
_LOCALS = ("__Wios_init = .data:0x00C00014; // type:object size:0x1 scope:local\n"
           "data_0x00c00015 = .data:0x00C00015; // type:object size:0x1 scope:local\n")


def _coff(names=(), *, selection=2, flag=True, storage=2, section=".bss", ios=False, bss_size=32):
    """Each external has its own section definition and auxiliary record. The two statics share ordinary BSS."""
    sections, data, symbols, strings = (bytearray() for _ in range(4))
    count = len(names) + int(ios)
    start = 20 + 40 * count

    def define(name, offset, index, kind):
        symbols.extend(struct.pack("<IIIhHBB", 0, 4 + len(strings), offset, index, 0, kind, 0))
        strings.extend(name.encode() + b"\0")

    if ios:
        sections.extend(struct.pack("<8s8I", b".bss", 0, 0, bss_size, 0, 0, 0, 0, 0xc0000080))
        define("__Wios_init", 20, 1, 3)
        define("__Ios_init", 21, 1, 3)
    for index, name in enumerate(names, 1 + int(ios)):
        bss = section.startswith(".bss")
        flags = (0xc0000080 if bss else 0xc0000040) | (0x1000 if flag else 0)
        sections.extend(struct.pack("<8s8I", section.encode(), 0, 0, 4, 0 if bss else start + len(data), 0, 0, 0, flags))
        if not bss:
            data.extend(bytes(4))
        if selection is not None:
            symbols.extend(struct.pack("<8sIhHBB", section.encode(), 0, index, 0, 3, 1))
            symbols.extend(struct.pack("<I10xB3x", 4, selection))
        define(name, 0, index, storage)
    header = struct.pack("<HHIIIHH", 0x14c, count, 0, start + len(data), len(symbols) // 18, 0, 0)
    return header + sections + data + symbols + struct.pack("<I", len(strings) + 4) + strings


def _build(work, obj, rows, build="BW1W120", split=_SPLIT):
    path = (work / "build" / build / _ROOM).with_suffix(".o")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(obj)
    _write(work, {f"config/{build}/symbols.txt": rows, f"config/{build}/splits.txt": split})


def _globals(names):
    return "".join(f"{name} = .data:0x{0xB00000 + 4*i:08X}; // type:object size:0x4 scope:global\n"
                   for i, name in enumerate(names))


def test_two_builds_share_seventeen_comdats_but_own_their_ios_pair(work):
    for build in ("BW1W100", "BW1W120"):
        rows = _globals(_SHARED)
        if build == "BW1W120":
            rows = rows.replace("scope:global", "scope:global comdat")
        _build(work, _coff(_SHARED, ios=True), _LOCALS + rows, build)
    found = built_findings(work, _ROOM, _SOURCE, placed_in([]))
    assert len(found) == 0


@pytest.mark.parametrize("section", [".data", ".bss", ".data$x"])
def test_only_exactly_placed_external_comdats_are_shared(section):
    unit = parse_coff_object(_coff((_TEMPLATE, _PSAVE), section=section, selection=2))
    source = Source(_ROOM, _SOURCE)
    assert not coff_findings(unit, source, placed_in([]), {_TEMPLATE, _PSAVE})
    for names in (None, set(), {_TEMPLATE + "x", _PSAVE[1:]}):
        found = coff_findings(unit, source, placed_in([]), names)
        assert len(found) == 2 and all(f.severity == "ban" for f in found)


@pytest.mark.plant
@pytest.mark.parametrize("section", [".data", ".bss", ".data$x"])
@pytest.mark.parametrize("selection", [None, 0, 1, 3, 4, 5, 6, 7])
def test_non_any_comdats_cannot_borrow_a_name(section, selection):
    unit = parse_coff_object(_coff((_TEMPLATE, _PSAVE), section=section, selection=selection))
    found = coff_findings(unit, Source(_ROOM, _SOURCE), placed_in([]), {_TEMPLATE, _PSAVE})
    assert len(found) == 2 and all(f.severity == "ban" for f in found)


@pytest.mark.plant
@pytest.mark.parametrize("kwargs", [
    {"flag": False}, {"storage": 3}, {"flag": False, "storage": 3, "section": ".data"},
])
def test_unshareable_storage_cannot_borrow_a_name(kwargs):
    unit = parse_coff_object(_coff(("_Game", _PSAVE), **kwargs))
    found = coff_findings(unit, Source(_ROOM, _SOURCE), placed_in([]), {"_Game", _PSAVE})
    assert len(found) == 2 and all(f.severity == "ban" for f in found)


@pytest.mark.plant
def test_new_storage_and_wrong_build_or_kind_still_banned(work):
    names = (_TEMPLATE, _PSAVE, "_New", "_Local", "_Function", "_ReadOnly", "_Comment", "_Zero")
    _build(work, _coff(names), _globals(names), "BW1W100")
    rows = (_globals(["_Local"]).replace("global", "local") + _globals(["_Function"]).replace("object", "function")
            + _globals(["_ReadOnly"]).replace(".data", ".rdata") + "// " + _globals(["_Comment"])
            + _globals(["_Zero"]).replace("00B00000", "00000000"))
    _build(work, _coff(names), rows)
    found = built_findings(work, _ROOM, _SOURCE, placed_in([]))
    assert [f.text.split(":")[0] for f in found] == [f"BW1W120 .bss {n}" for n in names]
    assert all(f.severity == "ban" for f in found)


@pytest.mark.plant
def test_direct_definition_still_needs_its_annotation(work):
    _build(work, _coff(("_Game",)), _globals(["_Game"]))
    (one,) = built_findings(work, _ROOM, _SOURCE + "int Game = 5;", placed_in([]))
    assert one.line == 3 and one.severity == "ban"


@pytest.mark.plant
def test_one_placed_specialization_does_not_place_another(work):
    other = "?s_val@?$Foo@I@@2HA"
    _build(work, _coff((_TEMPLATE, other)), _globals([_TEMPLATE]).replace("scope:global", "comdat"))
    (one,) = built_findings(work, _ROOM, _SOURCE, placed_in([]))
    assert one.severity == "ban" and other in one.text


@pytest.mark.plant
@pytest.mark.parametrize("rows", [
    pytest.param(_LOCALS.replace("size:0x1", "size:0x10"), id="oversized"),
    pytest.param(_LOCALS.replace("size:0x1", "size:0x0", 1), id="wide-zero"),
    pytest.param(_LOCALS.replace("00C00015; // type:object size:0x1", "00C00015; // type:object"), id="narrow-missing"),
])
def test_ios_pair_requires_one_byte_records(work, rows):
    _build(work, _coff(ios=True), rows)
    found = built_findings(work, _ROOM, _SOURCE, placed_in([]))
    assert len(found) == 2 and all(f.severity == "ban" for f in found)


@pytest.mark.plant
@pytest.mark.parametrize("bss_size, split_end, bans", [(21, 32, 2), (32, 21, 2), (22, 22, 0)])
def test_ios_pair_must_fit_both_bss_ranges(work, bss_size, split_end, bans):
    split = _SPLIT.replace("00C00020", f"00C000{split_end:02X}")
    _build(work, _coff(ios=True, bss_size=bss_size), _LOCALS, split=split)
    found = built_findings(work, _ROOM, _SOURCE, placed_in([]))
    assert len(found) == bans and all(f.severity == "ban" for f in found)


@pytest.mark.plant
@pytest.mark.parametrize("split, rows, text", [
    ("Other.cpp:\n\t.bss start:0x00C00000 end:0x00C00020\n", _LOCALS, _SOURCE),
    (_SPLIT, _LOCALS.replace("00C00015", "00C00016"), _SOURCE),
    (_SPLIT, _LOCALS.replace("data_0x00c00015", "_Game"), _SOURCE),
    (_SPLIT, _LOCALS, "// #include <iostream>\n"),
    (_SPLIT, _LOCALS, "#if 0\n#include <iostream>\n#endif\n"),
    (_SPLIT, _LOCALS, _SOURCE + "static int _Ios_init;\nstatic int _Wios_init;\n"),
])
def test_ios_pair_requires_corresponding_local_slots(work, split, rows, text):
    _build(work, _coff(ios=True), rows, split=split)
    found = built_findings(work, _ROOM, text, placed_in([]))
    assert len(found) == 2 and all(f.severity == "ban" for f in found)
