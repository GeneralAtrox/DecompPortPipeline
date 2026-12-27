"""PlayStation proof gates. Every object, instruction and image is synthetic."""
import struct
from dataclasses import replace

import pytest

from arch import get_adapter
from compilers.fingerprint import fingerprint_functions, fingerprint_image, fingerprint_object
from core.schema import RelocSite, SliceRecord
from formats import BinaryImage, FormatError, SectionView, _binary_parser
from formats.base import make_slice
from formats.elf import parse_elf_image, parse_elf_object
from formats.elf_addends import implicit_addends
from matching.fast_verify import verify_slice
from matching.linked_target import LinkedTarget
from matching.reloc_compare import RelocComparer
from symbols.sdk_callees import target_of
from symbols.sdk_signature import Library, add_units
from tests.binary_fixtures import SHF_ALLOC, SHF_EXEC, Sec, Sym, elf_file

PPC, X64, MIPS = "ppc_64_be", "x86_64", "mips_32_le"
VA = 0x80010000
FLAGS = SHF_EXEC | SHF_ALLOC


def be(*words):
    return struct.pack(f">{len(words)}I", *words)


def le(*words):
    return struct.pack(f"<{len(words)}I", *words)


def site(kind, at=0, name="dest", addend=0):
    return RelocSite(at, kind, "extern", name, addend)


def image(arch, code, executable=True, va=VA):
    sec = SectionView(1, ".text" if executable else ".data", va, len(code), 0, code, executable)
    return BinaryImage("elf", arch, "big" if arch.startswith("ppc") else "little", (sec,))


def record(arch, code, sites, executable=True):
    section = image(arch, code, executable).sections[0]
    return make_slice(arch, section, code, 0, "entry", sites, "", "")


def linked(unit, code, address, **symbols):
    binary = image(unit.arch, code, unit.executable)
    target = LinkedTarget(binary, {"dest": address, **symbols})
    return target.slice_for(unit, va=VA, size=len(code))


@pytest.mark.plant
@pytest.mark.parametrize("arch,code,kind,at,dest", [
    (PPC, be(0x48000101), "R_PPC64_ADDR24", 0, VA + 256),
    (PPC, be(0x48000101), "R_PPC64_REL14", 0, VA + 256),
    (PPC, be(0x48000101), "R_PPC64_REL24", 2, VA + 256),
    (PPC, be(0x60000000), "R_PPC64_ADDR32", 0, 0x60000000),
    (PPC, be(0x38600004), "R_PPC64_ADDR32", 0, 0x38600004),
    (PPC, be(0x60000000, 0), "R_PPC64_ADDR64", 0, 0x6000000000000000),
    (PPC, be(0xE8620010), "R_PPC64_TOC16", 2, 16),
    (PPC, be(0x80620010), "R_PPC64_TOC16_DS", 2, 16),
    (X64, bytes.fromhex("e8 fb000000"), "R_X86_64_32", 1, VA + 256),
    (X64, bytes.fromhex("e9 fb000000"), "R_X86_64_32", 1, VA + 256),
    (X64, bytes.fromhex("e8 fb000000"), "R_X86_64_16", 1, VA + 256),
    (X64, bytes.fromhex("e8 fb000000"), "R_X86_64_PC16", 1, VA + 256),
    (X64, bytes.fromhex("e8 fb000000 90"), "R_X86_64_PC32", 2, VA + 256),
    (X64, bytes.fromhex("b8 fb000000"), "R_X86_64_PC32", 1, VA + 256),
    (X64, bytes.fromhex("488b05 f9000000"), "R_X86_64_32", 3, VA + 256),
    (X64, bytes.fromhex("b8 fb000000"), "R_X86_64_16", 1, 251),
])
@pytest.mark.parametrize("direct", [True, False])
def test_wrong_instruction_or_width(arch, code, kind, at, dest, direct):
    unit = record(arch, code, [site(kind, at)])
    target = unit if direct else linked(unit, code, dest)
    if not direct:
        assert target.relocs[0].target_kind == "invalid"
    assert not verify_slice(target, unit).exact_relocs


@pytest.mark.parametrize("arch,code,kind,at,dest,executable", [
    (PPC, be(0x48000101), "R_PPC64_REL24", 0, VA + 256, True),
    (PPC, be(0x41820100), "R_PPC64_REL14", 0, VA + 256, True),
    (PPC, be(0x48000103), "R_PPC64_ADDR24", 0, 256, True),
    (PPC, be(0x48000101), "R_PPC64_ADDR32", 0, 0x48000101, False),
    (X64, bytes.fromhex("e8 fb000000"), "R_X86_64_PC32", 1, VA + 256, True),
    (X64, bytes.fromhex("e9 fb000000"), "R_X86_64_PLT32", 1, VA + 256, True),
    (X64, bytes.fromhex("488b05 f9000000"), "R_X86_64_PC32", 3, VA + 256, True),
    (X64, bytes.fromhex("b8 12000000"), "R_X86_64_32", 1, 18, True),
    (X64, bytes.fromhex("e8 000000"), "R_X86_64_32", 0, 232, False),
])
def test_linked_fields(arch, code, kind, at, dest, executable):
    sites = [site(kind, at)]
    unit = record(arch, get_adapter(arch).mask_relocs(code, sites), sites, executable)
    assert verify_slice(unit, unit).verified
    assert verify_slice(linked(unit, code, dest), unit).verified
    assert not verify_slice(linked(unit, code, dest + 4), unit).verified


@pytest.mark.plant
@pytest.mark.parametrize("suffix,word", [
    ("", 0x80620010), ("_LO", 0x38630010), ("_HA", 0x3C620010),
    ("_HI", 0x3C620010), ("_DS", 0xE8620010), ("_LO_DS", 0xE8630010),
])
def test_toc_exact_offset_and_no_invented_base(suffix, word):
    kind, adapter = "R_PPC64_TOC16" + suffix, get_adapter(PPC)
    good, bad = (record(PPC, be(word), [site(kind, at)]) for at in (2, 0))
    assert list(RelocComparer(adapter, adapter).compare(good.relocs, bad.relocs))
    assert not verify_slice(good, bad).verified
    assert not verify_slice(bad, bad).verified
    assert verify_slice(good, good).verified
    target = linked(good, be(word), 16)
    assert target.relocs[0].target_kind == "invalid"
    assert not verify_slice(target, good).verified


def test_ppc64_elf_retains_halfword_extent():
    sec = Sec(".text", be(0xE8620010, 0x4E800020), FLAGS, ((VA + 2, "dest", 63, 0),), VA)
    data = bytearray(elf_file([sec], [Sym("dest", 0)], kind=2, wide=True))
    struct.pack_into(">H", data, 18, 21)
    binary = parse_elf_image(bytes(data))
    assert binary.slice_va(VA + 4, 4, "next").relocs == ()
    with pytest.raises(FormatError):
        binary.fixups_in(VA + 3, 1)


@pytest.mark.parametrize("kind", [1, 2, 3])
def test_nonzero_section_va(kind):
    offset = 1 if kind == 1 else VA + 1
    sec = Sec(".text", b"\xe8" + bytes(4), FLAGS, ((offset, "dest", 4, -4),), VA)
    data = elf_file([sec], [Sym("entry", 1, 0, True), Sym("dest", 0)], 62, kind, wide=True)
    if kind == 1:
        unit = parse_elf_object(data)
        assert unit.relocs_by_section[1] == (site("R_X86_64_PLT32", 1),)
        assert unit.slice_symbol("entry").relocs == unit.relocs_by_section[1]
    else:
        assert parse_elf_image(data).fixups == ((VA + 1, site("R_X86_64_PLT32")),)


@pytest.mark.parametrize("arch,expected", [(PPC, "unknown"), ("ppc_32_be", "mwcc_2.4.x")])
@pytest.mark.parametrize("source", ["object", "functions", "image"])
def test_frame_fingerprint(arch, expected, source):
    code = be(0x9421FFC0, 0x7C0802A6, 0x90010044) * 3
    if source == "object":
        unit = parse_elf_object(elf_file([Sec(".text", code, FLAGS)], []))
        found = fingerprint_object(replace(unit, arch=arch))
    elif source == "functions":
        found = fingerprint_functions([record(arch, code, [])])
    else:
        found = fingerprint_image(b"", image(arch, code))
    assert found.compiler_id == expected


@pytest.mark.parametrize("arch,code,kind,at,expected", [
    (PPC, be(0x4BFFFFF1), "R_PPC64_REL24", 0, VA - 16),
    (X64, bytes.fromhex("e8 fb000000"), "R_X86_64_PLT32", 1, VA + 256),
    (X64, bytes.fromhex("e9 fbffffff"), "R_X86_64_PC32", 1, VA),
    (MIPS, le(0x0C004080, 0), "R_MIPS_26", 0, VA + 512),
])
def test_sdk_target(arch, code, kind, at, expected):
    assert target_of(image(arch, code), VA, site(kind, at, addend=8)) == expected - 8


@pytest.mark.plant
@pytest.mark.parametrize("arch,code,kind", [
    (PPC, be(0x48000103), "R_PPC64_REL24"),
    (MIPS, le(0x24020004, 0), "R_MIPS_26"),
])
def test_sdk_refuses_wrong_branch(arch, code, kind):
    assert target_of(image(arch, code), VA, site(kind)) is None


def mips_rel(code, rows):
    """Convert the fixture's single ELF32 RELA table to REL, leaving the payload in place."""
    sec = Sec(".text", code, FLAGS, tuple((at, "dest", kind, 0) for at, kind in rows), VA)
    data = bytearray(elf_file([sec], [Sym("entry", 1, 0, True), Sym("dest", 0)], 8))
    header = struct.unpack_from("<I", data, 32)[0] + 4 * 40
    table = struct.unpack_from("<I", data, header + 16)[0]
    struct.pack_into("<I", data, header + 4, 9)
    struct.pack_into("<I", data, header + 20, len(rows) * 8)
    struct.pack_into("<I", data, header + 36, 8)
    for index, (at, kind) in enumerate(rows):
        struct.pack_into("<II", data, table + index * 8, at, 2 << 8 | kind)
    return parse_elf_object(bytes(data))


@pytest.mark.plant
def test_mips_rel_signed_pair_and_branch_bias():
    unit = mips_rel(le(0x3C020001, 0x24428010, 0x1000FFFF, 0), [(0, 5), (4, 6), (8, 10)])
    ours = unit.slice_symbol("entry")
    assert [r.addend for r in ours.relocs] == [0x8010, 0x8010, 0]
    code = le(0x3C028002, 0x24428110, 0x1000003D, 0)
    assert verify_slice(linked(ours, code, VA + 256), ours).verified
    assert not verify_slice(linked(ours, code, VA + 260), ours).verified
    with pytest.raises(FormatError, match="HI16"):
        mips_rel(le(0x3C020001), [(0, 5)])


@pytest.mark.plant
def test_mips_pair_can_end_in_delay_slot_but_not_after_it():
    code = le(0x3C028002, 0x03E00008, 0x24428010)
    sites = [site("R_MIPS_HI16"), site("R_MIPS_LO16", 8)]
    unit = record(MIPS, le(0x3C020000, 0x03E00008, 0x24420000), sites)
    assert verify_slice(linked(unit, code, VA + 0x8010), unit).verified
    bad = record(MIPS, code[:8] + le(0) + code[8:], [sites[0], replace(sites[1], offset=12)])
    assert not verify_slice(bad, bad).verified
    cut = record(MIPS, le(0x0C000000), [site("R_MIPS_26")])
    assert not verify_slice(cut, cut).verified


def mips_object():
    code = le(0x27BDFFE0, 0xAFBF001C, 0x0C000000, 0x24840001, 0x8FBF001C, 0x03E00008, 0x27BD0020)
    sec = Sec(".text", code, FLAGS, ((8, "dest", 4, 0),), VA)
    return parse_elf_object(elf_file([sec], [Sym("entry", 1, 0, True), Sym("dest", 0)], 8))


@pytest.mark.parametrize("arch", [MIPS, "mips_r3000", "mips_r5900", "mips_allegrex"])
def test_profile_slice_signature_and_delay(arch):
    unit = mips_object()
    adapter = get_adapter(arch)
    ours = unit.slice_symbol("entry")
    assert ours.frame_bytes == 32 and "ra" in ours.saved_regs
    assert ours.relocs == (site("R_MIPS_26", 8),)
    assert adapter.disasm(ours.raw_bytes)[2].mnemonic == "jal"
    code = ours.raw_bytes[:8] + le(0x0C004080) + ours.raw_bytes[12:]
    target = linked(ours, code, VA + 512)
    assert verify_slice(target, replace(ours, arch=arch)).verified
    sig, = add_units(Library("lib"), [replace(unit, arch=arch)]).signatures
    assert sig.matches(code)
    for at in (11, 12, 24):
        bad = bytearray(code)
        bad[at] ^= 4
        assert not sig.matches(bad)
        assert not verify_slice(linked(ours, bytes(bad), VA + 512), ours).verified
    assert adapter.trailing_padding(le(0x03E00008, 0)) == 0


@pytest.mark.parametrize("kind,word,mask,dest", [
    ("32", 0x0C004080, 0, 0x0C004080),
    ("26", 0x0C004080, 0xFC000000, VA + 512),
    ("PC16", 0x1000FFFE, 0xFFFF0000, VA - 4),
    ("GPREL16", 0x8F828010, 0xFFFF0000, VA + 0x8010),
])
def test_mips_addresses(kind, word, mask, dest):
    reloc = site("R_MIPS_" + kind)
    code = le(word, 0)
    assert get_adapter(MIPS).mask_relocs(code, [reloc]) == le(word & mask, 0)
    unit = record(MIPS, le(word & mask, 0), [reloc], kind != "32")
    for delta in (0, 4):
        target = linked(unit, code, dest + delta, _gp=VA + 0x10000)
        assert verify_slice(SliceRecord.from_json(target.to_json()), unit).verified == (delta == 0)


@pytest.mark.plant
@pytest.mark.parametrize("kind,word,at", [
    ("26", 0x10000010, 0), ("PC16", 0x0C000004, 0), ("32", 0x24030000, 0),
    ("GPREL16", 0x8C620010, 0), ("HI16", 0x3C020001, 0), ("LO16", 0x0C000000, 0),
    ("26", 0x0C000004, 2),
])
def test_mips_invalid_field(kind, word, at):
    unit = record(MIPS, le(word, 0, 0), [site("R_MIPS_" + kind, at)])
    assert not verify_slice(unit, unit).verified
    assert not verify_slice(linked(unit, unit.raw_bytes, VA + 16, _gp=VA), unit).verified


@pytest.mark.plant
@pytest.mark.parametrize("evidence", [{}, {"_gp": {VA, VA + 4}}, {"_gp": 1 << 32}])
def test_gp_cannot_come_from_desired_address(evidence):
    unit = record(MIPS, le(0x8F820000), [site("R_MIPS_GPREL16")])
    target = linked(unit, le(0x8F820010), VA + 16, **evidence)
    assert not verify_slice(target, unit).verified
    assert not verify_slice(unit, unit).verified


@pytest.mark.plant
def test_explicit_gp_does_not_survive_a_register_write():
    for first, ok in [(0x24030000, True), (0x241C0000, False)]:
        unit = record(MIPS, le(first, 0x8F820000), [site("R_MIPS_GPREL16", 4)])
        binary = image(MIPS, le(first, 0x8F820010))
        target = LinkedTarget(binary, {"dest": VA + 16}, gp_base=VA)
        assert verify_slice(target.slice_for(unit, va=VA, size=8), unit).verified == ok


def test_mips_jump_region_uses_delay_slot_pc():
    adapter = get_adapter(MIPS)
    assert adapter.extract_outgoing_refs(le(0x08000010, 0), 0x8FFFFFFC) == [0x90000040]


@pytest.mark.plant
def test_orphan_hi16():
    with pytest.raises(FormatError, match="HI16"):
        implicit_addends(MIPS, "<", le(0x3C020001, 0x24420001),
                         [(0, "R_MIPS_HI16", 1), (4, "R_MIPS_LO16", 2)])


@pytest.mark.plant
def test_signed_low_and_register_proof():
    words = le(0x3C020001, 0x24428010)
    rows = [(0, "R_MIPS_HI16", 1), (4, "R_MIPS_LO16", 1)]
    assert implicit_addends(MIPS, "<", words, rows) == [0x8010, 0x8010]
    sites = [site("R_MIPS_HI16"), site("R_MIPS_LO16", 8)]
    unit = record(MIPS, le(0x3C020000, 0, 0x24420000), sites)
    code = le(0x3C028002, 0, 0x24428010)
    assert verify_slice(linked(unit, code, VA + 0x8010), unit).verified
    assert not verify_slice(linked(unit, code, VA + 0x18010), unit).verified
    for middle, low in [(0x24020000, 0x24420000), (0, 0x24620000)]:
        bad = record(MIPS, le(0x3C020000, middle, low), sites)
        assert not verify_slice(bad, bad).verified
    wrong = replace(unit, relocs=(sites[0], replace(sites[1], target_name="other")))
    assert not verify_slice(wrong, wrong).verified


@pytest.mark.plant
@pytest.mark.parametrize("arch,raw,sites,code,dest", [
    (X64, bytes.fromhex("67 ff 15") + le(0), [site("R_X86_64_32", 3)],
     bytes.fromhex("67 ff 15") + le(0x1000), 0x1000),
    (MIPS, le(0x3C020000, 0x03201009, 0x8C430000), [site("R_MIPS_HI16"), site("R_MIPS_LO16", 8)],
     le(0x3C028002, 0x03201009, 0x8C438000), VA + 0x8000),
    (MIPS, le(0x0320E009, 0x8F820000), [site("R_MIPS_GPREL16", 4)],
     le(0x0320E009, 0x8F820020), VA + 32),
    (MIPS, le(0x10000002, 0, 0x3C020000, 0x8C430000), [site("R_MIPS_HI16", 8), site("R_MIPS_LO16", 12)],
     le(0x10000002, 0, 0x3C028002, 0x8C438000), VA + 0x8000),
], ids=["eip-absolute", "jalr-high", "jalr-gp", "skipped-high"])
def test_r1_invalid_operand(arch, raw, sites, code, dest):
    unit = record(arch, raw, sites)
    target = linked(unit, code, dest, _gp=VA)
    assert not verify_slice(target, unit).verified
    assert target.relocs[-1].target_kind == "invalid"
    assert not verify_slice(unit, unit).verified


@pytest.mark.plant
@pytest.mark.parametrize("prefix", [
    "66 67 8b 05", "66 67 89 05", "66 67 48 8b 05", "66 67 0f b6 05", "66 8b 05", "67 66 8b 05",
])
@pytest.mark.parametrize("kind", ["R_X86_64_PC16", "R_X86_64_PC32", "R_X86_64_32"])
def test_ip_relative_disp32_with_operand_override(prefix, kind):
    op = bytes.fromhex(prefix)
    unit = record(X64, op + le(0), [site(kind, len(op))])
    code = op + le(0x1000)
    dest = 0x1000 if kind == "R_X86_64_32" else VA + len(code) + 0x1000
    target = linked(unit, code, dest)
    valid = kind == "R_X86_64_PC32"
    assert (verify_slice(unit, unit).verified, verify_slice(target, unit).verified) == (valid, valid)
    field, = get_adapter(X64).pcrel_fields(code, VA)
    assert (field.offset, field.width, field.kind) == (len(op), 4, "PCREL32")


def psx(pc=VA, start=VA, size=8, bss=VA + 16, length=4, sp=VA + 64, delta=8):
    data = bytearray(0x800)
    data[:8] = b"PS-X EXE"
    struct.pack_into("<10I", data, 16, pc, VA + 0x100, start, size, 0, 0, bss, length, sp, delta)
    return bytes(data) + le(0x8F820010, 0)


def test_psx_load_and_gp():
    binary = _binary_parser(psx())(psx(), "fixture", "ps1")
    assert (binary.arch, binary.format_name, binary.endianness) == (MIPS, "psx_exe", "little")
    assert (binary.entry_point, binary.gp0, binary.s_addr) == (VA, VA + 256, VA + 64)
    assert binary.read_va(VA, 8) == psx()[0x800:]
    assert binary.read_va(VA + 16, 4) == bytes(4)
    assert binary.section_at(VA + 16).bss
    ours = record(MIPS, le(0x8F820000, 0), [site("R_MIPS_GPREL16")])
    for symbols, ok in [({"dest": VA + 272}, True), ({"dest": VA + 272, "_gp": VA}, False)]:
        target = LinkedTarget(binary, symbols).slice_for(ours, va=VA, size=8)
        assert verify_slice(target, ours).verified == ok


@pytest.mark.plant
@pytest.mark.parametrize("bad", [
    psx()[:16], psx()[:0x7FF], psx()[:-1], psx(size=0), psx(pc=VA + 8),
    psx(start=0xFFFFFFFC, pc=0xFFFFFFFC), psx(bss=0xFFFFFFFC, length=8),
    psx(bss=VA + 4), psx(sp=0xFFFFFFFC), b"BADMAGIC" + psx()[8:],
], ids=["short", "header", "payload", "empty", "pc", "wrap", "bss-wrap", "overlap", "sp", "magic"])
def test_psx_refuses_bad_image(bad):
    parse = _binary_parser(psx())
    with pytest.raises(FormatError):
        parse(bad)
