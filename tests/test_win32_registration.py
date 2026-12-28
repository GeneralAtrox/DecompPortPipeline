"""Synthetic VC71 field registration and guard tests."""
from dataclasses import replace

import pytest

from matching.win32_registration import Field, registration_source


FIELD = Field(16, 256, (1, 512, 1, 4, 0, 0), 768, 1024)
HELPERS = list(range(16, 24))


def emit(groups, helpers=HELPERS, **kw):
    return registration_source(32, 36, 40, 0, groups, helpers, **kw)


def test_distinct_field_helpers_and_repeated_names():
    other = replace(FIELD, offset=20, create=772)
    src, bindings = emit([(128, [FIELD, other]), (132, [FIELD])])
    assert src.count("cursor[-1]=1;") == 2
    assert "name0, storage+20" in src and "name1, storage+16" in src
    assert "char storage[21]" in src
    assert bindings["_field0"] == 768 and bindings["_field1"] == 772
    assert bindings["?apply0@Item@@QAEXIIIPAXIIIII@Z"] == 1024
    assert src.count("void apply0(U,U,U,void*,U,U,U,U,U);") == 1
    assert src.index("if (ready) return;") < src.index("begin(m,this)") < src.index("base(0)")
    assert src.rindex("cursor[-1]") < src.index("if (first) end(m)")


def test_empty_group_still_reads_name_and_closes():
    src, bindings = emit([(128, []), (132, [FIELD])], parent=144)
    assert "((Name*)0x80u)->read();" in src and "name0" not in src
    assert src.count("cursor[-1]=1;") == 2
    assert bindings["_parent"] == 144 and "p->init(0x28u)" in src


def test_optional_base_and_singleton():
    helpers = HELPERS.copy()
    helpers[5] = None
    src, bindings = emit([(128, [])], helpers, singleton=(64, 56, 256, 512))
    assert "base(0)" not in src and "?base@Self@@QAEXH@Z" not in bindings
    assert "if (!instance) instance=new Owner;" in src
    assert bindings["??2@YAPAXI@Z"] == 256
    assert bindings["??0Owner@@QAE@XZ"] == 512
    assert bindings["_instance"] == 64


@pytest.mark.parametrize("bad", [
    replace(FIELD, offset=-1), replace(FIELD, offset=0x100001),
    replace(FIELD, lookup=0), replace(FIELD, create=0), replace(FIELD, apply=0),
    replace(FIELD, arguments=(1, 2)),
])
def test_missing_field_evidence(bad):
    with pytest.raises(ValueError):
        emit([(128, [bad])])


@pytest.mark.parametrize("kwargs", [
    {"parent": 0}, {"singleton": (64, 3, 128, 256)},
    {"singleton": (64, 32, 128, 256), "parent": 512},
    {"helpers": HELPERS[:-1]}, {"helpers": [None] + HELPERS[1:]},
])
def test_invalid_helpers(kwargs):
    with pytest.raises(ValueError):
        emit([(128, [FIELD])], **kwargs)


def test_registration_decodes_push_order_and_rejects_changed_lookup():
    import capstone
    from matching.win32_registration import registration_candidate

    # Synthetic windows with two name reads and a single field.
    code = (
        "53 55 56 8bf1 e810000000 8be8 6a04 8bcd e820000000 8a5c2410 84db 7400 "
        "803d0010000000 7500 56 55 c6050010000001 e830000000 83c408 e840000000 "
        "6a00 8bc8 e850000000 57 6a00 8bce e860000000 b900200000 e800010000 "
        "6a00 b910200000 8bf8 e800010000 50 6a00 6a04 6a01 83c610 56 57 "
        "6800300000 6a01 e870000000 8bc8 e880000000 84db a100400000 c740fc01000000 "
        "5f 7400 55 e890000000 83c404 5e 5d 5b c20400"
    )
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    raw = bytearray.fromhex(code)
    reads = [i for i in md.disasm(raw, 0) if i.mnemonic == "call"][6:8]
    displacement = reads[0].operands[0].imm - reads[1].address - 5
    pos = reads[1].address + 1
    raw[pos:pos+4] = displacement.to_bytes(4, "little")
    src, bindings = registration_candidate(list(md.disasm(raw, 0)))
    assert "field0()->apply0(1, 0x3000u, name0, storage+16, 1, 4, 0," in src
    assert bindings["_ready"] == 0x1000 and bindings["_cursor"] == 0x4000
    raw[pos] ^= 1
    assert registration_candidate(list(md.disasm(raw, 0))) is None
