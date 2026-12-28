"""Synthetic lookup constructors and delimited table reader tests."""
from dataclasses import replace
from types import SimpleNamespace as Obj

import pytest

from matching import win32_factory as wf
from matching.win32_float_table import FloatTable
from matching.win32_lookup import Lookup


LOOKUP = Lookup(100, 104, 108, 32, (1, 2, 3, 4, 1, 5, 6), flag=(5, 8))
TABLE = FloatTable(256, 4, 512, 560, 12, 128, 132, (1, 2, 3, 4, 3, 3, 4, 4, 5, 3, 6))


def test_constructor_variants():
    kind, src, targets, offsets = LOOKUP.source()
    assert kind == "flag" and targets["_extra"] == 6 and offsets["_slot"] == (0,)
    assert src.index("table=head") < src.index("extra();", src.index("inline")) < src.index("flags[1]")
    tagged = replace(LOOKUP, calls=LOOKUP.calls[:-1], allocation=(128, 7))
    kind, src, targets, offsets = tagged.source()
    assert kind == "tagged" and targets["_file"] == 128 and "_file" in offsets
    assert "new (file,7) Item" in src
    base = replace(LOOKUP, callback=200, calls=(1, 2, 3, 4, 5, 6))
    assert base.source()[0] == "base"
    kind, src, targets, offsets = replace(LOOKUP, callback=200, flag=None).source()
    assert kind == "callback" and "unsigned char flags[24]" in src
    assert targets["_callback"] == 200 and offsets["_callback"] == (0,)


@pytest.mark.parametrize("change", [
    dict(size=9), dict(slot=0), dict(calls=(1, 2, 3, 4, 7, 5, 6)),
    dict(flag=(32, 8)), dict(flag=(4, 256)), dict(allocation=(120, 2)),
])
def test_bad_lookup(change):
    with pytest.raises(ValueError):
        replace(LOOKUP, **change).source()


def test_table_loop():
    src, targets = TABLE.source(b'A"b\0')
    assert 'i<4' in src and 'table[i*3]' in src
    assert r'\101\042\142' in src
    assert targets["_line"] == 3 and targets["_token"] == 4


@pytest.mark.parametrize("change", [
    dict(end=561), dict(stride=0), dict(length=7), dict(mode=0),
    dict(calls=TABLE.calls[:5]+(7,)+TABLE.calls[6:]),
])
def test_bad_table(change):
    with pytest.raises(ValueError):
        replace(TABLE, **change).source(b"abc\0")


def test_literal_requires_whole_readonly_section(monkeypatch):
    name = "??_C@_0test"
    symbols = [Obj(name="_run", section_index=1, offset=0), Obj(name=name, section_index=2, offset=0)]
    code = Obj(index=1, name=".text", data=b"\xb8\0\0\0\0\xc3")
    literal = Obj(index=2, name=".rdata", readonly=True, executable=False, is_comdat=True, data=b"abc\0")
    site = Obj(offset=1, target_name=name, addend=0, kind="IMAGE_REL_I386_DIR32")
    unit = Obj(symbols=symbols, symbol=lambda n: symbols[1], sections=[code, literal],
               relocs_by_section={1: [site]})
    monkeypatch.setattr(wf, "parse_coff_object", lambda raw: unit)

    def link(value):
        return wf.link_body(b"", 128, {name: 256}, data_offsets={name: (0,)}, literals={name: value})

    assert link(b"abc\0") == b"\xb8\0\1\0\0\xc3"
    with pytest.raises(ValueError):
        link(b"abd\0")
    literal.readonly = False
    with pytest.raises(ValueError):
        link(literal.data)
    literal.readonly = True
    unit.relocs_by_section[2] = [site]
    with pytest.raises(ValueError):
        link(literal.data)
