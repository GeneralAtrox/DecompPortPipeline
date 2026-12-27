"""Rank 9 operand and control-flow checks on synthetic ELF and raw slices."""
from dataclasses import replace

import pytest

from arch import get_adapter
from core.schema import RelocSite
from formats.elf import parse_elf_object
from matching.fast_verify import verify_slice
from tests.binary_fixtures import Sec, Sym, elf_file
from tests.test_ps_rank9 import FLAGS, MIPS, VA, X64, le, linked, mips_rel, record, site


@pytest.mark.plant
@pytest.mark.parametrize("prefix", ["67 ff 15", "67 ff 25", "67 8b 05", "48 8b 05"])
@pytest.mark.parametrize("number,kind,relative", [
    (10, "R_X86_64_32", False), (11, "R_X86_64_32S", False),
    (2, "R_X86_64_PC32", True), (9, "R_X86_64_GOTPCREL", True),
])
def test_ip_relative_elf(prefix, number, kind, relative):
    op = bytes.fromhex(prefix)
    sec = Sec(".text", op + le(0), FLAGS, ((3, "dest", number, -4 if relative else 0),))
    data = elf_file([sec], [Sym("entry", 1, 0, True), Sym("dest", 0)], 62, wide=True)
    unit = parse_elf_object(data).slice_symbol("entry")
    assert unit.relocs == (site(kind, 3),)
    code = op + le(0x1000)
    address = VA + 7 + 0x1000 if relative else 0x1000
    assert verify_slice(unit, unit).verified == relative
    assert verify_slice(linked(unit, code, address), unit).verified == relative
    assert not verify_slice(linked(unit, code, address + 4), unit).verified


@pytest.mark.plant
@pytest.mark.parametrize("kind,valid", [("IMAGE_REL_AMD64_ADDR32", False), ("IMAGE_REL_AMD64_REL32", True)])
def test_eip_coff(kind, valid):
    op = bytes.fromhex("67 ff 25")
    unit = record(X64, op + le(0), [site(kind, 3)])
    code = op + le(0x1000)
    assert verify_slice(unit, unit).verified == valid
    assert verify_slice(linked(unit, code, VA + 7 + 0x1000), unit).verified == valid


def test_eip_wrap_and_absolute_sib():
    adapter = get_adapter(X64)
    for op, expected in [("67 8b 05", 0x17), ("48 8b 05", 0x200000017)]:
        field, = adapter.pcrel_fields(bytes.fromhex(op) + le(32), 0x1FFFFFFF0)
        assert field.target == expected
    op = bytes.fromhex("67 8b 04 25")
    unit = record(X64, op + le(0), [site("R_X86_64_32", 4)])
    assert verify_slice(unit, unit).verified
    assert verify_slice(linked(unit, op + le(0x1000), 0x1000), unit).verified


@pytest.mark.plant
@pytest.mark.parametrize("transfer,reg,valid", [
    (0x03201009, 2, False), (0x0320F809, 2, True), (0x03201009, 31, True),
    (0x0320F809, 31, False), (0x03200009, 31, True), (0x1000FFFE, 31, True),
    (0x1440FFFE, 2, True),
    *((0x0410FFFE + (i << 16), 31, False) for i in range(4)),
])
def test_link_before_delay_slot(transfer, reg, valid):
    high, low = 0x3C000000 | reg << 16, 0x8C030000 | reg << 21
    raw = le(high, transfer, low)
    unit = mips_rel(raw, [(0, 5), (8, 6)]).slice_symbol("entry")
    assert len(unit.relocs) == 2
    code = le(high | 0x8002, transfer, low | 0x8000)
    assert verify_slice(unit, unit).verified == valid
    assert verify_slice(linked(unit, code, VA + 0x8000), unit).verified == valid


@pytest.mark.plant
@pytest.mark.parametrize("reg,valid", [(31, False), (2, True)])
def test_jal_link_before_delay_slot(reg, valid):
    high, low = 0x3C000000 | reg << 16, 0x8C030000 | reg << 21
    sites = [site("R_MIPS_HI16"), site("R_MIPS_LO16", 8)]
    unit = replace(record(MIPS, le(high, 0x0C004000, low), sites), va=VA)
    code = le(high | 0x8002, 0x0C004000, low | 0x8000)
    assert verify_slice(unit, unit).verified == valid
    assert verify_slice(linked(unit, code, VA + 0x8000), unit).verified == valid


@pytest.mark.plant
@pytest.mark.parametrize("words,at,valid", [
    ((0x0320E009, 0x8F820000), 4, False), ((0x0320F809, 0x8F820000), 4, True),
    ((0x8F820000, 0x241C0000, 0x1440FFFD, 0), 0, False),
    ((0x8F820000, 0x1000FFFE, 0x241C0000), 0, False),
    ((0x8F820000, 0x08004000, 0x241C0000), 0, False),
    ((0x8F820000, 0x1000FFFE, 0), 0, True),
    ((0x8F820000, 0x1440FFFE, 0, 0x241C0000, 0x1000FFFC, 0), 0, False),
])
def test_gp_link_and_loop(words, at, valid):
    unit = replace(record(MIPS, le(*words), [site("R_MIPS_GPREL16", at)]), va=VA)
    direct = replace(unit, linked=True, gp_base=VA)
    assert verify_slice(direct, unit, known_symbols={"dest": [(VA, 0)]}).verified == valid
    code = unit.raw_bytes[:at] + le(0x8F820020) + unit.raw_bytes[at + 4:]
    assert verify_slice(linked(unit, code, VA + 32, _gp=VA), unit).verified == valid


@pytest.mark.plant
@pytest.mark.parametrize("transfer,valid", [
    (0x10000002, False), (0x14800002, False), (0x08004003, False),
    (0x10000001, True), (0x14800001, True), (0x08004002, True),
])
def test_incoming_edge(transfer, valid):
    raw = le(transfer, 0, 0x3C020000, 0x8C430000)
    if transfer >> 26 == 2:
        unit = replace(record(MIPS, raw, [site("R_MIPS_HI16", 8), site("R_MIPS_LO16", 12)]), va=VA)
    else:
        unit = mips_rel(raw, [(8, 5), (12, 6)]).slice_symbol("entry")
    assert len(unit.relocs) == 2
    code = le(transfer, 0, 0x3C028002, 0x8C438000)
    assert verify_slice(unit, unit).verified == valid
    assert verify_slice(linked(unit, code, VA + 0x8000), unit).verified == valid


@pytest.mark.plant
def test_relocated_jump_to_low():
    sites = [RelocSite(0, "R_MIPS_26", "self", "entry", 12),
             site("R_MIPS_HI16", 8), site("R_MIPS_LO16", 12)]
    unit = record(MIPS, le(0x08000000, 0, 0x3C020000, 0x8C430000), sites)
    code = le(0x08004003, 0, 0x3C028002, 0x8C438000)
    assert not verify_slice(unit, unit).verified
    assert not verify_slice(linked(unit, code, VA + 0x8000), unit).verified
