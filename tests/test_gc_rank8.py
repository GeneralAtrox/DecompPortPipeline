"""Synthetic GameCube/Wii linked-code proofs, container boundaries and SDK signatures."""
import statistics
import struct

import pytest

from core.schema import RelocSite
from formats import FormatError, SectionView
from formats.base import make_slice
from formats.elf import parse_elf_object
from formats.nintendo import ARCH, parse_dol, parse_rel
from matching.fast_verify import verify_object_against_target, verify_slice
from matching.linked_target import LinkedTarget
from symbols.sdk_signature import Library, add_units
from tests.binary_fixtures import SHF_ALLOC, SHF_EXEC, Sec, Sym, dol_file, elf_file, rel_file

VA, BLR = 0x80003100, 0x4E800020
HA, HI, LO = "R_PPC_ADDR16_HA", "R_PPC_ADDR16_HI", "R_PPC_ADDR16_LO"
SDA = "R_PPC_EMB_SDA21"
plant = pytest.mark.plant


def words(*values):
    return struct.pack(f">{len(values)}I", *values)


def compiled(code, sites):
    text = SectionView(1, ".text", 0, len(code), 0, code, executable=True)
    return make_slice(ARCH, text, code, 0, "f", sites, "plant", "unit")


def check(image, unit, symbols, sections=None):
    linked = LinkedTarget(image, symbols, sections)
    target = linked.slice_for(unit, va=image.entry_point, size=unit.size)
    return verify_slice(target, unit)


@pytest.mark.parametrize("word,kind", [(0x48000001, "R_PPC_REL24"), (0x41820000, "R_PPC_REL14")])
def test_branch_form(word, kind):
    image = parse_dol(dol_file(words(word | 8), b""))
    unit = compiled(words(word), [RelocSite(0, kind, "extern", "dest")])
    assert check(image, unit, {"dest": VA + 8}).verified


@plant
@pytest.mark.parametrize("kind", ["R_PPC_ADDR32", "R_PPC_REL14", HA, HI, LO, SDA])
@pytest.mark.parametrize("candidate", [0, 0x48000001])
def test_branch_cannot_lend_its_destination_to_another_kind(candidate, kind):
    image = parse_dol(dol_file(words(0x48000009), b""))
    unit = compiled(words(candidate), [RelocSite(2 if kind in (HA, HI, LO) else 0, kind, "extern", "dest")])
    report = check(image, unit, {"dest": VA + 8})
    assert not report.verified and not report.exact_relocs


@plant
def test_external_rel_cannot_override_instruction_form():
    data = bytearray(rel_file(words(0x48000001), [(0, 1, 1, 0)]))
    data[0x58:0x5C] = words(19)
    unit = compiled(words(0), [RelocSite(0, "R_PPC_ADDR32", "extern", "module19:section1")])
    assert not check(parse_rel(bytes(data)), unit, {}).verified


@plant
@pytest.mark.parametrize("addends", [(4, 4), (4, 8), (8, 4)])
def test_rel_duplicate_records_never_choose_a_winner(addends):
    code = words(0x48000001, BLR, BLR)
    unit = compiled(code[:4], [RelocSite(0, "R_PPC_REL24", "extern", "dest")])
    assert check(parse_rel(rel_file(code, [(0, 10, 1, 4)])), unit, {"dest": 0x104}).verified
    with pytest.raises(FormatError, match="duplicate|overlap"):
        image = parse_rel(rel_file(code, [(0, 10, 1, value) for value in addends]))
        check(image, unit, {"dest": 0x104})


def halves(rows):
    sites = [RelocSite(i * 4 + 2, kind, "extern", "base", addend)
             for i, (_, kind, addend) in enumerate(rows)]
    unit = compiled(words(*(word & 0xFFFF0000 for word, _, _ in rows)), sites)
    return check(parse_dol(dol_file(words(*(word for word, _, _ in rows)), b"")),
                 unit, {"base": 0x80008010})


@pytest.mark.parametrize("order", [(0, 1, 2, 3), (0, 2, 1, 3), (0, 2, 3, 1)])
@pytest.mark.parametrize("kind,high,low", [(HA, 0x3C808004, 0x80C48010), (HI, 0x3C808003, 0x60868010)])
def test_interleaved_registers_and_sequential_pairs(order, kind, high, low):
    rows = [(0x3C608001, HA, 0), (0x38A38010, LO, 0), (high, kind, 0x30000), (low, LO, 0x30000)]
    assert halves([rows[i] for i in order]).verified


@plant
@pytest.mark.parametrize("high,low", [(0x3C608001, 0x38A48010), (0x38608001, 0x38A38010),
                                      (0x3C608001, 0x4C038010), (0x3C608001, 0x38A38014)])
def test_half_pair_needs_matching_register_opcode_and_address(high, low):
    assert not halves([(high, HA, 0), (low, LO, 0)]).verified


@plant
def test_future_high_does_not_supply_a_low():
    assert not halves([(0x38A38010, LO, 0), (0x3C608001, HA, 0)]).verified


BANKS = [(2, "_SDA2_BASE_", ".sdata2"), (13, "_SDA_BASE_", ".sdata")]
STARTUP = words(0x3C408000, 0x60424000, 0x3DA08000, 0x61AD4000)


def small_data(register, anchors, startup=b"", bank=None, source=0):
    code = words(0x8060FFFC | register << 16, BLR) + startup
    unit = compiled(words(0x80600000 | source << 16, BLR), [RelocSite(0, SDA, "extern", "item")])
    sections = {bank: (0x80003FFC, 4)} if bank else {}
    return check(parse_dol(dol_file(code, b"")), unit, {"item": 0x80003FFC, **anchors}, sections)


@pytest.mark.parametrize("reg,name,bank", BANKS)
def test_unique_anchor_without_startup(reg, name, bank):
    assert small_data(reg, {name: [0x80004000]}, bank=bank).verified
    assert small_data(reg, {name: 0x80004000}, STARTUP, bank).verified


@plant
@pytest.mark.parametrize("reg,name,bank", BANKS)
def test_conflicting_startup_anchor(reg, name, bank):
    assert small_data(reg, {}, STARTUP, bank).verified
    assert not small_data(reg, {name: 0x80005000}, STARTUP, bank).verified


@plant
@pytest.mark.parametrize("reg,name,bank", BANKS)
def test_sda_bank_register_and_ambiguous_anchor(reg, name, bank):
    assert not small_data(reg, {name: [0x80004000, 0x80005000]}).verified
    assert not small_data(reg, {}, STARTUP, source=15 - reg).verified
    assert not small_data(15 - reg, {}, STARTUP, bank).verified


@pytest.mark.parametrize("kind", [4, 5, 6])
def test_rel_halfword_ends_before_next_function(kind):
    image = parse_rel(rel_file(words(0x3C600000, BLR), [(2, kind, 2, 0)]))
    assert image.slice_va(0x104, 4, "next").raw_bytes == words(BLR)


@plant
@pytest.mark.parametrize("offset,kind", [(2, 4), (2, 5), (2, 6), (0, 1), (0, 10), (0, 11), (0, 109)])
def test_mid_field_overlap(offset, kind):
    image = parse_rel(rel_file(words(0x3C600000, BLR), [(offset, kind, 2, 0)]))
    with pytest.raises(FormatError, match="inside the field"):
        image.fixups_in(0x103, 1)


@plant
@pytest.mark.parametrize("offset,kind", [(2, 4), (0, 1), (0, 10)])
def test_end_of_slice_cannot_split_a_field(offset, kind):
    image = parse_rel(rel_file(words(0, BLR), [(offset, kind, 2, 0)]))
    with pytest.raises(FormatError, match="inside the field"):
        image.fixups_in(0x100, 3)


def module(version=1):
    data = bytearray(rel_file(words(0x3C600000, BLR), [(6, 4, 2, 0)]))
    data[0x50:0x70] = data[0x40:0x60]
    data[0x40:0x50] = bytes(16)
    struct.pack_into(">I", data, 0x10, 0x50)
    struct.pack_into(">I", data, 0x1C, version)
    struct.pack_into(">I", data, 0x28, 0x68)
    return data


@pytest.mark.parametrize("version", [1, 2, 3])
def test_rel_versions_lifecycle_and_external_identity(version):
    data = module(version)
    data[0x30:0x33] = bytes([1, 1, 1])
    data[0x34:0x40] = words(4, 0, 4)
    data[0x68:0x6C] = words(19)
    image = parse_rel(bytes(data))
    assert image.entry_point == 0x104
    assert image.fixups == ((0x106, RelocSite(0, LO, "extern", "module19:section2", 0)),)


@plant
@pytest.mark.parametrize("offset,kind", [(6, 1), (6, 10), (6, 109), (7, 4), (7, 5), (7, 6)])
def test_rel_relocation_extent(offset, kind):
    with pytest.raises(FormatError):
        parse_rel(rel_file(words(0, BLR), [(offset, kind, 2, 0)]))


@plant
@pytest.mark.parametrize("start,size", [(0x68, 1), (0x68, 9), (0x11C, 8)])
def test_rel_import_table(start, size):
    data = module()
    data[0x28:0x30] = words(start, size)
    with pytest.raises(FormatError):
        parse_rel(bytes(data))


@plant
@pytest.mark.parametrize("index", range(3), ids=["prolog", "epilog", "unresolved"])
@pytest.mark.parametrize("section,offset", [(1, 8), (1, 12), (3, 0), (0, 4), (2, 0)])
def test_rel_lifecycle(index, section, offset):
    data = module()
    data[0x30 + index] = section
    struct.pack_into(">I", data, 0x34 + 4 * index, offset)
    with pytest.raises(FormatError):
        parse_rel(bytes(data))


def dol(data_va=VA + 0x24, bss=VA + 0x14, length=0x100):
    data = bytearray(dol_file(words(BLR), b"ABCD"))
    struct.pack_into(">I", data, 4 * (18 + 7), data_va)
    struct.pack_into(">II", data, 4 * 54, bss, length)
    return bytes(data)


@pytest.mark.parametrize("start", [VA + 4, 0x817FFFFC, 0x90000000, 0x93FFFFFC])
def test_dol_initialized_boundaries(start):
    assert parse_dol(dol(start)).read_va(start, 4) == b"ABCD"


@plant
@pytest.mark.parametrize("start", [VA, VA + 2, 0x817FFFFE, 0x85000000, 0x93FFFFFE, 0x97FFFFFE, 0xFFFFFFFE])
def test_dol_bad_initialized_extent(start):
    with pytest.raises(FormatError):
        parse_dol(dol(start))


@plant
@pytest.mark.parametrize("start,length", [(0xFFFFFFF0, 0x100), (0x80000000, 0x800000F0),
                                         (0x817FFFFC, 8), (0x97FFFFFE, 4)])
def test_dol_bad_bss_extent(start, length):
    with pytest.raises(FormatError):
        parse_dol(dol(bss=start, length=length))


@plant
def test_dol_bss_cannot_hide_an_initialized_section():
    image = parse_dol(dol())
    assert image.read_va(VA + 0x20, 4) == bytes(4)
    assert image.read_va(VA + 0x24, 4) == b"ABCD"
    for at in (0x20, 0x24, 0x26):
        with pytest.raises(FormatError):
            image.read_va(VA + at, 8)


def sdk():
    code = words(0x80600000, 0x38630001, 0x38840002, 0x38A50003, BLR)
    text = Sec(".text", code, SHF_ALLOC | SHF_EXEC, ((0, "item", 109, 0),))
    unit = parse_elf_object(elf_file([text], [Sym("f", 1, 0, True), Sym("item", 0)]), "unit")
    return add_units(Library("sdk"), [unit])


@pytest.mark.parametrize("register", [0, 2, 13])
def test_signature_masks_only_sda_base_and_displacement(register):
    library = sdk()
    signature, = library.signatures
    linked = words(0x8060FFFC | register << 16) + signature.code[4:]
    assert signature.mask[:4] == words(0xFFE00000)
    assert signature.matches(linked) and library.defined["f"][0].matches(linked)


@plant
@pytest.mark.parametrize("word", [0x80820004, 0x906D0004])
def test_signature_preserves_destination_and_opcode(word):
    signature, = sdk().signatures
    assert not signature.matches(words(word) + signature.code[4:])


@pytest.mark.parametrize("container", ["dol", "rel"])
def test_synthetic_slice_and_verify_latency(container):
    """Measure the Ground B slice and verification budget on 50 in-memory ELF functions."""
    times = []
    for i in range(50):
        raw = words(0x3C600000, 0x38630000, 0x80800000, 0x48000001, 0x38A00000 | i, BLR)
        sites = ((2, "base", 6, 0), (6, "base", 4, 0), (8, "item", 109, 0), (12, "dest", 10, 0))
        text = Sec(".text", raw, SHF_ALLOC | SHF_EXEC, sites)
        symbols = [Sym("f", 1, 0, True), Sym("base", 0), Sym("item", 0), Sym("dest", 0)]
        unit = parse_elf_object(elf_file([text], symbols), "unit")
        sections = None
        if container == "dol":
            linked = words(0x3C608001, 0x38638010, 0x808D0004, 0x4800000D) + raw[16:]
            image = parse_dol(dol_file(linked + words(BLR), b""))
            names = {"base": 0x80008010, "item": 0x80004004, "_SDA_BASE_": 0x80004000}
        else:
            records = [(2, 6, 2, 0), (6, 4, 2, 0), (8, 109, 2, 4), (12, 10, 1, 24)]
            linked = raw[:8] + words(0x808D0000) + raw[12:]
            image = parse_rel(rel_file(linked + words(BLR), records))
            bss = image.sections[-1].va
            names = {"base": bss, "item": bss + 4}
            sections = {".sbss": (bss, 0x20)}
        target = LinkedTarget(image, names | {"dest": image.entry_point + 24}, sections)
        report = verify_object_against_target(target, unit, "f", va=image.entry_point, size=24)
        assert report.verified, report
        times.append(report.elapsed_ms)
    p95 = statistics.quantiles(times, n=100)[94]
    print(f"ELF to {container} synthetic slice and verify p95 {p95:.3f} ms")
    assert p95 < 50


def rel_check(word, offset, number, kind, at=0, *, candidate=None, bank=None):
    image = parse_rel(rel_file(words(word, BLR), [(offset, number, 2, 0)]))
    dest = image.sections[-1].va
    code = words(word if candidate is None else candidate, BLR)
    unit = compiled(code, [RelocSite(at, kind, "extern", "dest")])
    return check(image, unit, {"dest": dest}, {bank: (dest, 4)} if bank else {})


@plant
@pytest.mark.parametrize("word", [0x38630004, 0x5464103A, 0x48000001])
def test_r1_1_addr32_cannot_mask_instructions(word):
    kind = "R_PPC_ADDR32"
    assert rel_check(0, 0, 1, kind).verified
    assert not rel_check(word, 0, 1, kind).verified
    assert not rel_check(0, 0, 1, kind, candidate=word).verified
    assert not rel_check(word, 0, 1, kind, candidate=0).verified


def test_r1_1_addr32_in_data_keeps_its_full_value():
    value = 0x38630004
    image = parse_dol(dol_file(words(BLR), words(value)))
    data = image.sections[1]
    unit = make_slice(ARCH, data, words(0), 0, "ptr", [RelocSite(0, "R_PPC_ADDR32", "extern", "dest")],
                      "plant", "unit")
    target = LinkedTarget(image, {"dest": value}).slice_for(unit, va=data.va, size=4)
    assert verify_slice(target, unit).verified


def pair(middle, high=0x3C600000):
    sites = [RelocSite(2, HA, "extern", "base"), RelocSite(10, LO, "extern", "base")]
    unit = compiled(words(high, middle, 0x38A30000), sites)
    code = words(high | 0x8001, middle, 0x38A38010)
    return check(parse_dol(dol_file(code, b"")), unit, {"base": 0x80008010})


@plant
@pytest.mark.parametrize("middle", [0x38600000, 0x3C601234, 0x38640004, 0x80640000, 0x60830000,
                                    0x48000005, 0x41820004, BLR, 0x7C0004AC])
def test_r1_2_clobber_or_barrier_kills_high(middle):
    assert not pair(middle).verified


@plant
def test_r1_2_only_lis_supplies_absolute_high():
    for middle in (0x60000000, 0x38800000, 0x80830000, 0x90640000):
        assert pair(middle).verified
    assert not pair(0x60000000, 0x3C640000).verified
    assert not rel_check(0x3C640000, 2, 5, HI, 2).verified
    rows = [(0x3C608001, HA, 0), (0x38638010, LO, 0), (0x38A38010, LO, 0)]
    assert not halves(rows).verified  # the first low overwrote r3


@plant
@pytest.mark.parametrize("reg,name,bank", BANKS)
def test_r1_3_conflicting_startups_block_anchor(reg, name, bank):
    other = words(0x3C408000, 0x60425000, 0x3DA08000, 0x61AD5000)
    assert small_data(reg, {name: 0x80004000}, STARTUP * 2, bank).verified
    assert not small_data(reg, {name: 0x80004000}, STARTUP + other, bank).verified
    same_bank = STARTUP[:8] + other[8:] if reg == 2 else other[:8] + STARTUP[8:]
    assert small_data(reg, {}, STARTUP + same_bank, bank).verified


@plant
@pytest.mark.parametrize("index", range(3), ids=["prolog", "epilog", "unresolved"])
def test_r1_4_executable_flag_does_not_make_bss_code(index):
    data = module()
    data[0x60:0x64] = words(1)
    data[0x30 + index] = 2
    with pytest.raises(FormatError, match="invalid REL"):
        parse_rel(bytes(data))


@plant
@pytest.mark.parametrize("word,number,kind", [(0x3C600000, 6, HA), (0x3C600000, 5, HI), (0x38630000, 4, LO)])
def test_r1_5_halfword_must_write_the_exact_low_field(word, number, kind):
    assert rel_check(word, 2, number, kind, 2).verified
    for offset, at in ((1, 2), (0, 2), (2, 1), (1, 1), (0, 0)):
        assert not rel_check(word, offset, number, kind, at).verified


@plant
@pytest.mark.parametrize("word,number,kind", [(0, 1, "R_PPC_ADDR32"), (0x48000001, 10, "R_PPC_REL24")])
def test_r1_5_word_writes_must_be_aligned(word, number, kind):
    assert not rel_check(word, 1, number, kind, 1).verified


@plant
def test_r1_5_direct_slices_preserve_the_rel_write_offset():
    code = words(0x3C600000)
    for offset, at in ((1, 1), (1, 2), (2, 1), (2, 2)):
        image = parse_rel(rel_file(code, [(offset, 6, 2, 0)]))
        target = image.slice_va(0x100, 4, "f")
        unit = compiled(code, [RelocSite(at, HA, "address", f"0x{image.sections[-1].va:08X}")])
        assert verify_slice(target, unit).verified == (offset == at == 2)


@plant
@pytest.mark.parametrize("reg", [0, 5, 31])
def test_r1_6_rel_sda_requires_a_linked_bank(reg):
    assert not rel_check(0x80600000 | reg << 16, 0, 109, SDA).verified


@pytest.mark.parametrize("reg,bank", [(2, ".sbss2"), (13, ".sbss")])
def test_r1_6_rel_sda_accepts_only_its_bank(reg, bank):
    assert rel_check(0x80600000 | reg << 16, 0, 109, SDA, candidate=0x80600000, bank=bank).verified
    assert not rel_check(0x80600000 | (15 - reg) << 16, 0, 109, SDA, bank=bank).verified
