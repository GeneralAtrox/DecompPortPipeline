"""Rank 11. Synthetic ELF tables and raw instruction words only."""
import base64
import struct
from dataclasses import replace
from pathlib import Path

import pytest

from arch import get_adapter
from core.schema import SliceRecord
from formats import BinaryImage, FormatError, SectionView
from formats.elf import parse_elf_image, parse_elf_object
from formats.elf_addends import implicit_addends
from matching.address_proof import Place
from matching.fast_verify import verify_slice
from matching.linked_target import LinkedTarget
from projects.splat import adapter as splat
from symbols.sdk_callees import target_of
from tests.binary_fixtures import Sec, Sym, elf_file
from tests.test_ps_rank9 import FLAGS, VA, be, le, record, site

ARM, THUMB, A64, BE = "arm_32_le", "thumb_32_le", "arm_64_le", "mips_32_be"
PAGE, ADD = "R_AARCH64_ADR_PREL_PG_HI21", "R_AARCH64_ADD_ABS_LO12_NC"
CALL, JUMP = "R_AARCH64_CALL26", "R_AARCH64_JUMP26"
AC, AJ, TC, TJ = "R_ARM_CALL", "R_ARM_JUMP24", "R_ARM_THM_CALL", "R_ARM_THM_JUMP24"
NOP = 0xD503201F


def elf(machine, code, rows=(), kind=1, thumb=False):
    va = VA if kind != 1 else 0
    section = Sec(".text", code, FLAGS, tuple((at + va, "dest", n, a) for at, n, a in rows), va)
    symbols = [Sym("entry", 1, va + int(thumb), True), Sym("dest", 0)]
    data = bytearray(elf_file([section], symbols, machine, kind, wide=machine == 183))
    if thumb:
        struct.pack_into("<I", data, 52 + len(code) + 16 + 8, len(code))
    return bytes(data)


def image(arch, code, executable=True):
    sec = SectionView(1, ".text" if executable else ".data", VA, len(code), 0, code, executable)
    return BinaryImage("elf", arch, "big" if arch == BE else "little", (sec,))


def linked(unit, code, dest, **extra):
    binary = image(unit.arch, code, unit.executable)
    return LinkedTarget(binary, {"dest": dest, **extra}).slice_for(unit, va=VA, size=len(code))


def changed(unit, raw):
    return replace(unit, raw_bytes_b64=base64.b64encode(raw).decode())


def prove(unit, code, dest, **extra):
    target = linked(unit, code, dest, **extra)
    assert verify_slice(SliceRecord.from_json(target.to_json()), unit).verified
    assert not verify_slice(linked(unit, code, dest + 4, **extra), unit).verified
    if unit.arch != BE:
        # No LinkedTarget metadata. The numeric claim must agree with the instruction bytes.
        rows = tuple(replace(s, target_name=f"0x{dest:08X}") for s in unit.relocs)
        direct = replace(changed(unit, code), va=VA, linked=True, relocs=rows)
        assert verify_slice(direct, replace(unit, relocs=rows)).verified
        if unit.executable and not any(s.kind == "R_ARM_ABS32" for s in rows):
            assert not verify_slice(replace(direct, va=VA + 4096), replace(unit, relocs=rows)).verified
    return target


@pytest.mark.parametrize("kind", [1, 2, 3])
def test_thumb_symbol(kind):
    data = elf(40, b"\x70\x47", kind=kind, thumb=True)
    if kind == 1:
        unit = parse_elf_object(data)
        symbol = unit.symbol("entry")
        result = unit.slice_symbol("entry")
    else:
        binary = parse_elf_image(data)
        symbol, = [s for s in binary.symbols if s.is_function]
        result = binary.slice_va(symbol.va, symbol.size, "entry")
    assert symbol.offset == 0 and symbol.is_thumb
    assert result.arch == THUMB and result.raw_bytes == b"\x70\x47"
    assert get_adapter(THUMB).disasm(result.raw_bytes)[0].mnemonic == "bx"


def test_thumb_elf_call():
    raw = bytes.fromhex("fff7feff")
    obj = parse_elf_object(elf(40, raw, [(0, 10, -4)], thumb=True)).slice_symbol("entry")
    assert obj.relocs == (site(TC),)
    binary = parse_elf_image(elf(40, bytes.fromhex("00f07ef8"), kind=2, thumb=True))
    target = LinkedTarget(binary, {"dest": VA + 256}).slice_for(obj)
    assert verify_slice(target, obj).verified
    assert not verify_slice(target, replace(obj, arch=ARM)).verified


def test_ldst128_elf():
    raw = le(0x90000002, 0x3DC00043)
    obj = parse_elf_object(elf(183, raw, [(0, 275, 0), (4, 299, 0)])).slice_symbol("entry")
    assert obj.relocs == (site(PAGE), site("R_AARCH64_LDST128_ABS_LO12_NC", 4))
    prove(obj, le(0xB0000002, 0x3DC00443), VA + 0x1010)


@pytest.mark.plant
@pytest.mark.parametrize("machine,rows", [
    (183, [(1, 283)]), (183, [(8, 282)]), (183, [(0, 283), (0, 283)]),
    (183, [(0, 257), (4, 258)]), (183, [(4, 257)]), (40, [(2, 28)]),
    (40, [(1, 10)]), (40, [(6, 30)]), (40, [(0, 10), (2, 30)]),
    (8, [(2, 4)]), (62, [(0, 1), (3, 2)]),
])
def test_elf_sites(machine, rows):
    with pytest.raises(FormatError):
        parse_elf_object(elf(machine, bytes(8), [(at, n, 0) for at, n in rows]))


def test_splat_ids(monkeypatch):
    root = Path.cwd()
    paths = ["demo.us.yaml", "sub/demo.us.yaml", "sub-demo.us.yaml", "sub_demo.us.yaml"]
    paths += [f"folder{n}/demo.us.yaml" for n in range(7)]
    files = {root / path: f"options:\n  platform: n64\n  target_path: {n}.bin\n"
             f"  src_path: {'../' if '/' in path else ''}src\nsegments:\n  - [0, c, common]\n"
             for n, path in enumerate(paths)}
    monkeypatch.setattr(Path, "glob", lambda self, p: [f for f in files if f.parent == root]
                        if p == "*.yaml" else [f for f in files if f.parent != root])
    monkeypatch.setattr(splat, "read_input", files.__getitem__)
    monkeypatch.setattr(splat, "read_config", lambda r, f: splat._config_as_of(r, f, 99))
    adapter = splat.SplatAdapter()
    builds = adapter.discover_project(root).builds
    assert len(builds) == len({b.id for b in builds}) == len(files)
    assert {b.binaries[0].name for b in builds} == {f"{n}.bin" for n in range(11)}
    unit, = adapter.list_units(root)
    assert unit.builds == tuple(b.id for b in builds)


@pytest.mark.parametrize("arch,kind,raw,code,delta", [
    (A64, CALL, le(0x94000000), le(0x94000040), 256),
    (A64, JUMP, le(0x14000000), le(0x17FFFFC0), -256),
    (A64, "R_AARCH64_CONDBR19", le(0x54000001), le(0x54000801), 256),
    (A64, "R_AARCH64_CONDBR19", le(0xB4000003), le(0xB4000803), 256),
    (A64, "R_AARCH64_TSTBR14", le(0x36000003), le(0x36000803), 256),
    (ARM, AC, le(0xEBFFFFFE), le(0xEB00003E), 256),
    (ARM, AC, le(0xFAFFFFFE), le(0xFB00003E), 258),
    (ARM, AJ, le(0xEAFFFFFE), le(0xEAFFFFBE), -256),
    (THUMB, TC, le(0xFFFEF7FF), le(0xF87EF000), 256),
    (THUMB, TC, le(0xEFFEF7FF), le(0xE87EF000), 256),
    (THUMB, TJ, le(0xBFFEF7FF), le(0xBF7EF7FF), -256),
    (ARM, "R_ARM_LDR_PC_G0", le(0xE59F3000), le(0xE51F3048), -64),
    (THUMB, "R_ARM_THM_PC8", b"\0\x48", b"\x3f\x48", 256),
    (THUMB, "R_ARM_THM_PC12", le(0x1000F8DF), le(0x10FCF8DF), 256),
])
def test_direct_fields(arch, kind, raw, code, delta):
    unit = record(arch, raw, [site(kind)])
    target = prove(unit, code, VA + delta)
    assert not verify_slice(changed(target, raw), unit).verified
    plain = replace(changed(unit, code), va=VA, linked=True)
    assert verify_slice(plain, unit, known_symbols={"dest": [Place(VA + delta, 0)]}).verified
    assert not verify_slice(plain, unit, known_symbols={"dest": [Place(VA + delta + 4, 0)]}).verified


@pytest.mark.plant
@pytest.mark.parametrize("arch,kind,word", [
    (A64, CALL, 0x14000000), (A64, JUMP, 0x94000000), (A64, CALL, NOP),
    (A64, "R_AARCH64_CONDBR19", 0x36000000), (A64, "R_AARCH64_TSTBR14", 0x54000000),
    (A64, "R_AARCH64_ABS32", NOP), (A64, "R_AARCH64_ABS64", NOP),
    (A64, "R_AARCH64_PREL32", NOP), (ARM, AC, 0xEA000000), (ARM, AJ, 0xEB000000),
    (ARM, AJ, 0xFA000000), (ARM, AC, 0xE12FFF30), (ARM, "R_ARM_ABS32", 0xE1A00000),
    (THUMB, "R_ARM_ABS32", 0x47702000), (THUMB, TC, 0xB800F000), (THUMB, TJ, 0xF800F000),
    (THUMB, TC, 0xE801F000), (THUMB, TC, 0xF8002000), (ARM, TC, 0xF800F000),
    (THUMB, AC, 0xEB000000), (ARM, "R_ARM_LDR_PC_G0", 0xE5913000),
])
def test_bad_form(arch, kind, word):
    unit = record(arch, le(word, 0), [site(kind)])
    assert not verify_slice(unit, unit).exact_relocs
    assert not verify_slice(linked(unit, unit.raw_bytes, VA + 16), unit).verified


@pytest.mark.plant
@pytest.mark.parametrize("arch,kind,at", [(A64, CALL, 1), (ARM, AC, 2), (THUMB, TC, 1),
                                            (THUMB, TC, 2), (BE, "R_MIPS_26", 2)])
def test_bad_position(arch, kind, at):
    raw = {ARM: le(0xEB000000), THUMB: le(0xF800F000), A64: le(0x94000000),
           BE: be(0x0C000000, 0)}[arch]
    # At 2 the Thumb field starts inside another wide instruction.
    unit = record(arch, (b"\x00\xf0" if at == 2 and arch == THUMB else bytes(at)) + raw, [site(kind, at)])
    assert not verify_slice(unit, unit).verified
    dup = record(arch, raw, [site(kind), site(kind)])
    assert not verify_slice(dup, dup).verified
    assert not verify_slice(linked(dup, raw, VA + 4), dup).verified


@pytest.mark.parametrize("bits,low", [
    (0, 0x91000043), (8, 0x39400043), (16, 0x79000043), (32, 0xB9400043),
    (64, 0xF9000043), (128, 0x3DC00043), (128, 0x3D800043),
])
def test_page_pairs(bits, low):
    kind = f"R_AARCH64_LDST{bits}_ABS_LO12_NC" if bits else ADD
    unit = record(A64, le(0x90000002, NOP, low), [site(PAGE), site(kind, 8)])
    assert verify_slice(unit, unit).verified
    target = prove(unit, le(0xF0FFFFE2, NOP, low | (2 << 10)), VA - 4096 + 2 * max(bits // 8, 1))
    assert not verify_slice(changed(target, le(0x90000002, NOP, low | (2 << 10))), unit).verified
    assert not verify_slice(changed(target, le(0xF0FFFFE2, NOP, low)), unit).verified


@pytest.mark.plant
@pytest.mark.parametrize("high,middle,low,kind", [
    (0x10000002, NOP, 0x91000043, ADD), (0x90000002, NOP, 0x91000063, ADD),
    (0x90000002, NOP, 0xD1000043, ADD), (0x90000002, NOP, 0x91400043, ADD),
    (0x90000002, 0xAA0103E2, 0x91000043, ADD), (0x90000002, 0x52800002, 0x91000043, ADD),
    (0x90000002, 0xF9400022, 0x91000043, ADD), (0x90000002, 0xD61F0000, 0x91000043, ADD),
    (0x90000002, NOP, 0xB9400043, "R_AARCH64_LDST64_ABS_LO12_NC"),
    (0x90000002, NOP, 0xF8400043, "R_AARCH64_LDST64_ABS_LO12_NC"),
    (0x90000002, NOP, 0x39400043, "R_AARCH64_LDST128_ABS_LO12_NC"),
])
def test_bad_page(high, middle, low, kind):
    raw = le(high, middle, low)
    unit = record(A64, raw, [site(PAGE), site(kind, 8)])
    assert not verify_slice(unit, unit).verified
    assert not verify_slice(linked(unit, raw, VA + 16), unit).verified


@pytest.mark.plant
@pytest.mark.parametrize("branch", [0x14000002, 0x54000040, 0x34000040, 0x36000040])
def test_incoming(branch):
    unit = record(A64, le(branch, 0x90000002, 0x91000043), [site(PAGE, 4), site(ADD, 8)])
    assert not verify_slice(unit, unit).verified


def test_interleaving():
    raw = le(0x90000002, 0x90000004, 0x91000043, 0x91000085)
    unit = record(A64, raw, [site(PAGE), site(PAGE, 4, "other"), site(ADD, 8), site(ADD, 12, "other")])
    assert verify_slice(unit, unit).verified
    for change in ({"target_name": "other"}, {"addend": 4}):
        bad = replace(unit, relocs=(*unit.relocs[:2], replace(unit.relocs[2], **change), unit.relocs[3]))
        assert not verify_slice(bad, bad).verified


@pytest.mark.parametrize("arch,head", [(ARM, le(0xE59F0000, 0xE12FFF1E)), (THUMB, b"\0\x48\x70\x47")])
def test_literal_pool(arch, head):
    unit = record(arch, head + le(0), [site("R_ARM_ABS32", len(head))])
    target = prove(unit, head + le(VA + 256), VA + 256)
    assert not verify_slice(changed(target, head + le(VA + 260)), unit).verified
    width = len(head) // 2
    for pos in (0, width):
        bad = changed(unit, head[:pos] + bytes(width) + head[pos + width:] + le(0))
        assert not verify_slice(bad, bad).verified


@pytest.mark.parametrize("kind,word,dest", [
    ("26", 0x0C004080, VA + 512), ("PC16", 0x1000FFFE, VA - 4), ("GPREL16", 0x8F828010, VA + 0x8010),
])
def test_mips_be(kind, word, dest):
    raw = be(word, 0)
    reloc = site("R_MIPS_" + kind)
    unit = record(BE, get_adapter(BE).mask_relocs(raw, [reloc]), [reloc])
    prove(unit, raw, dest, _gp=VA + 0x10000)
    if kind == "26":
        assert get_adapter(BE).disasm(raw)[0].mnemonic == "jal"
        assert target_of(image(BE, raw), VA, reloc) == dest
    if kind == "GPREL16":
        assert not verify_slice(linked(unit, raw, dest), unit).verified


@pytest.mark.plant
@pytest.mark.parametrize("middle,valid", [(0, True), (0x03201009, False), (0x0320F809, True), (0x24020000, False)])
def test_mips_be_pairs(middle, valid):
    sites = [site("R_MIPS_HI16"), site("R_MIPS_LO16", 8)]
    unit = record(BE, be(0x3C020000, middle, 0x24420000), sites)
    code = be(0x3C028002, middle, 0x24428010)
    assert verify_slice(unit, unit).verified == valid
    assert verify_slice(linked(unit, code, VA + 0x8010), unit).verified == valid
    assert not verify_slice(linked(unit, code, VA + 0x18010), unit).verified
    assert implicit_addends(BE, ">", code, [(0, sites[0].kind, 1), (8, sites[1].kind, 1)]) == [
        -0x7FFE7FF0, -0x7FFE7FF0]


@pytest.mark.plant
def test_mips_be_incoming_and_gp():
    unit = record(BE, be(0x10000002, 0, 0x3C020000, 0x8C430000),
                  [site("R_MIPS_HI16", 8), site("R_MIPS_LO16", 12)])
    assert not verify_slice(unit, unit).verified
    unit = record(BE, be(0x0320E009, 0x8F820000), [site("R_MIPS_GPREL16", 4)])
    assert not verify_slice(linked(unit, be(0x0320E009, 0x8F820020), VA + 32, _gp=VA), unit).verified


@pytest.mark.parametrize("arch,kind,code,dest", [
    (A64, "R_AARCH64_ABS64", le(0x45678000, 0x12), 0x1245678000),
    (A64, "R_AARCH64_ABS32", le(0x12340000), 0x12340000),
    (A64, "R_AARCH64_PREL32", le(0xFFFFFFE0), VA - 32),
    (ARM, "R_ARM_ABS32", le(0x12340000), 0x12340000),
])
def test_data(arch, kind, code, dest):
    unit = record(arch, bytes(len(code)), [site(kind)], False)
    target = prove(unit, code, dest)
    assert not verify_slice(changed(target, bytes(len(code))), unit).verified


@pytest.mark.plant
def test_branch_into_pool():
    code = le(0xE59F0000, 0xEAFFFFFF, 0)
    unit = record(ARM, code, [site("R_ARM_ABS32", 8)])
    assert not verify_slice(unit, unit).verified
    assert not verify_slice(linked(unit, code, 0), unit).verified


@pytest.mark.plant
@pytest.mark.parametrize("arch,raw,code,sites,dest", [
    (A64, le(0x90000001, 0x91000020), le(0xB0000001, 0x91008020), [site(PAGE), site(ADD, 4)], VA + 4128),
    (ARM, le(0xEBFFFFFE), le(0xEB00003E), [site(AC)], VA + 256),
    (THUMB, le(0xFFFEF7FF), le(0xF87EF000), [site(TC)], VA + 256),
])
def test_stripped_direct(arch, raw, code, sites, dest):
    target = image(arch, code).slice_va(VA, len(code), "entry")
    unit = record(arch, raw, sites)
    assert not verify_slice(target, unit).verified
    assert verify_slice(target, unit, known_symbols={"dest": [Place(dest, 0)]}).verified
    for vas in ([dest + 4], [dest, dest + 4]):
        assert not verify_slice(target, unit, known_symbols={"dest": [Place(v, 0) for v in vas]}).verified


@pytest.mark.plant
@pytest.mark.parametrize("arch,raw,kind", [(ARM, le(0xEB000000), AC), (THUMB, le(0xF800F000), TC),
                                            (A64, le(0x94000000), CALL), (BE, be(0x0C000000), "R_MIPS_26")])
def test_cut_field(arch, raw, kind):
    unit = record(arch, raw, [site(kind)])
    cut = replace(unit, size=3, raw_bytes_b64=base64.b64encode(raw[:3]).decode())
    assert not verify_slice(cut, cut).verified


def test_thumb_aligned_pc():
    code = b"\x00\xbf" + le(0xE87EF000)
    unit = record(THUMB, b"\x00\xbf" + le(0xEFFEF7FF), [site(TC, 2)])
    prove(unit, code, VA + 256)
    assert implicit_addends(ARM, "<", unit.raw_bytes, [(2, TC, 1)]) == [-4]


@pytest.mark.plant
def test_page_carry_and_register_lifetime():
    sites = [site(PAGE), site(ADD, 4), site(ADD, 8)]
    for first, valid in ((0x91000043, True), (0x91000042, False)):
        unit = record(A64, le(0x90000002, first, 0x91000043), sites)
        assert verify_slice(unit, unit).verified == valid
    raw = le(0x90000002, 0xF9480043)
    unit = record(A64, raw, [site(PAGE), site("R_AARCH64_LDST64_ABS_LO12_NC", 4)])
    assert not verify_slice(unit, unit).verified
    assert not verify_slice(linked(unit, raw, VA + 4096), unit).verified


def test_mips_be_elf_frame_and_slot():
    raw = be(0x67BDFFE0, 0xFFBF0018, 0x0C000000, 0x24840001, 0x03E00008, 0x67BD0020)
    assert [i.mnemonic for i in get_adapter(BE).disasm(raw)][:2] == ["daddiu", "sd"]
    data = bytearray(elf(20, raw, [(8, 4, 0)]))
    struct.pack_into(">H", data, 18, 8)
    unit = parse_elf_object(bytes(data)).slice_symbol("entry")
    assert unit.arch == BE and unit.frame_bytes == 32 and "ra" in unit.saved_regs
    code = raw[:8] + be(0x0C004080) + raw[12:]
    target = prove(unit, code, VA + 512)
    assert not verify_slice(changed(target, code[:12] + be(0) + code[16:]), unit).verified
    assert get_adapter(BE).extract_outgoing_refs(be(0x08000010, 0), 0x8FFFFFFC) == [0x90000040]


@pytest.mark.parametrize("kind,number,word,thumb", [
    (AC, 28, 0xEBFFFFFE, False), (AJ, 29, 0xEAFFFFFE, False),
    (TC, 10, 0xFFFEF7FF, True), (TJ, 30, 0xBFFEF7FF, True),
])
def test_arm_rel_bias(kind, number, word, thumb):
    data = bytearray(elf(40, le(word), [(0, number, 0)], thumb=thumb))
    header = struct.unpack_from("<I", data, 32)[0] + 4 * 40
    struct.pack_into("<I", data, header + 4, 9)  # SHT_REL uses the in-place displacement
    struct.pack_into("<I", data, header + 20, 8)
    struct.pack_into("<I", data, header + 36, 8)
    unit = parse_elf_object(bytes(data)).slice_symbol("entry")
    assert unit.relocs == (site(kind),)
    assert verify_slice(unit, unit).verified


def test_explicit_thumb_address():
    unit = record(THUMB, le(0xFFFEF7FF), [site(TC)])
    binary = image(ARM, le(0xF87EF000))
    target = LinkedTarget(binary, {"dest": VA + 256})
    assert verify_slice(target.slice_for(unit, va=VA | 1, size=4), unit).verified
    assert not verify_slice(target.slice_for(unit, va=VA, size=4), unit).verified


@pytest.mark.plant
def test_relocated_branch_into_pair():
    raw = le(0x14000000, 0x90000002, 0x91000043)
    branch = replace(site(JUMP), target_kind="self", target_name="entry", addend=8)
    unit = record(A64, raw, [branch, site(PAGE, 4), site(ADD, 8)])
    assert not verify_slice(unit, unit).verified
    assert not verify_slice(linked(unit, le(0x14000002, 0xB0000002, 0x91000043), VA + 4096), unit).verified
