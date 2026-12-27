"""Confirmation gate regressions using only synthetic instruction bytes and ELF tables."""
import struct
from dataclasses import replace

import pytest

from arch import get_adapter
from core.schema import SliceRecord
from formats import FormatError
from formats.elf import parse_elf_image
from matching.address_proof import Place
from matching.fast_verify import verify_slice
from matching.linked_target import LinkedTarget
from tests.binary_fixtures import Sec, Sym, elf_file
from tests.test_nintendo_rank11 import AC, AJ, ARM, BE, TC, THUMB, TJ, changed, elf, linked
from tests.test_ps_rank9 import FLAGS, MIPS, VA, be, le, record, site


@pytest.mark.plant
@pytest.mark.parametrize("head", [
    (0xB110, 0xBF00, 0x4900, 0x4770),  # CBZ
    (0xB918, 0xBF00, 0x4900, 0x4770),  # CBNZ into the second halfword
    (0xD002, 0xBF00, 0x4900, 0x4770),  # BEQ
    (0xE002, 0xBF00, 0x4900, 0x4770),  # B
    (0xF000, 0x8002, 0x4900, 0x4770),  # BEQ.W
    (0xF000, 0xB802, 0x4900, 0x4770),  # B.W
    (0xF000, 0xF802, 0x4900, 0x4770),  # BL
    (0xF000, 0xE802, 0x4900, 0x4770),  # BLX
    (0x4901, 0xBF00, 0xBF08, 0x4770),  # IT EQ; BXEQ LR
    (0x4901, 0xBF04, 0xBF00, 0xBD00),  # ITT EQ; NOPEQ; POPEQ {pc}
    (0xBF04, 0xF8DF, 0x1004, 0x4770),  # ITT EQ; LDREQ.W; BXEQ LR
], ids=["cbz", "cbnz", "beq", "b", "beq.w", "b.w", "bl", "blx", "it", "itt", "itt-wide"])
def test_thumb_executable_pool(head):
    prefix = struct.pack("<4H", *head)
    unit = record(THUMB, prefix + le(0), [site("R_ARM_ABS32", 8)])
    target = linked(unit, prefix + le(VA + 256), VA + 256)
    assert not verify_slice(target, unit).verified
    assert not verify_slice(unit, unit).verified


def test_thumb_it_ends_before_unconditional_return():
    prefix = struct.pack("<4H", 0xBF08, 0xBF00, 0x4900, 0x4770)
    unit = record(THUMB, prefix + le(0), [site("R_ARM_ABS32", 8)])
    assert verify_slice(linked(unit, prefix + le(VA + 256), VA + 256), unit).verified


@pytest.mark.plant
@pytest.mark.parametrize("arch,pack", [(BE, be), (MIPS, le)])
@pytest.mark.parametrize("kinds,words,index,dest", [
    (("26",), (0x0C004100, 0), 0, VA + 0x400),
    (("PC16",), (0x100000FF, 0), 0, VA + 0x400),
    (("HI16", "LO16"), (0x3C028002, 0x24428010), 0, VA + 0x8010),
    (("HI16", "LO16"), (0x3C028002, 0x24428010), 1, VA + 0x8010),
    (("GPREL16",), (0x8F828010,), 0, VA + 0x8010),
    (("32",), (VA + 0x400,), 0, VA + 0x400),
], ids=["jal", "pc16", "hi", "lo", "gp", "data"])
def test_direct_mips_fields(arch, pack, kinds, words, index, dest):
    sites = [site("R_MIPS_" + kind, i * 4) for i, kind in enumerate(kinds)]
    raw = pack(*words)
    unit = record(arch, get_adapter(arch).mask_relocs(raw, sites), sites, kinds != ("32",))
    gp = VA + 0x10000
    direct = replace(changed(unit, raw), va=VA, linked=True, gp_base=gp)
    known = {"dest": [Place(dest, 0)]}
    altered = pack(*(word + (i == index) for i, word in enumerate(words)))
    assert verify_slice(direct, unit, known_symbols=known).verified
    assert not verify_slice(changed(direct, altered), unit, known_symbols=known).verified
    replay = SliceRecord.from_json(linked(unit, raw, dest, _gp=gp).to_json())
    assert verify_slice(replay, unit).verified
    assert not verify_slice(changed(replay, altered), unit).verified
    if "GPREL16" in kinds:
        assert not verify_slice(replace(direct, gp_base=gp + 4), unit, known_symbols=known).verified
        assert not verify_slice(direct, unit, known_symbols={**known, "_gp": [Place(gp + 4, 0)]}).verified


@pytest.mark.plant
@pytest.mark.parametrize("kind", [2, 3])
@pytest.mark.parametrize("size,rows", [
    (4, [(0, 283), (0, 283)]), (4, [(1, 283)]), (4, [(4, 283)]),
    (8, [(1, 283)]), (8, [(0, 257), (4, 258)]), (4, [(0, 257)]),
], ids=["duplicate", "unaligned-cut", "outside", "unaligned", "overlap", "cut"])
def test_linked_elf_extent(kind, size, rows):
    code = le(0x94000040) + bytes(size - 4)
    with pytest.raises(FormatError):
        parse_elf_image(elf(183, code, [(at, n, 0) for at, n in rows], kind=kind))


@pytest.mark.parametrize("kind", [2, 3])
def test_linked_elf_valid(kind):
    binary = parse_elf_image(elf(183, le(0x94000040), [(0, 283, 0)], kind=kind))
    assert binary.fixups == ((VA, site("R_AARCH64_CALL26")),)


@pytest.mark.plant
@pytest.mark.parametrize("arch,kind,word,thumb", [
    (ARM, AC, 0xEB000002, False), (ARM, AJ, 0xEA000002, False),
    (THUMB, TC, 0xF806F000, True), (THUMB, TJ, 0xB806F000, True),
    (ARM, AC, 0xFA000002, True), (THUMB, TC, 0xE806F000, False),
], ids=["arm-bl", "arm-b", "thumb-bl", "thumb-b", "arm-blx", "thumb-blx"])
def test_linked_function_mode(arch, kind, word, thumb):
    code = le(word)
    unit = record(arch, get_adapter(arch).mask_relocs(code, [site(kind)]), [site(kind)])
    section = Sec(".text", code + bytes(16), FLAGS, va=VA)
    for mode in (not thumb, thumb):
        symbols = [Sym("entry", 1, VA + (arch == THUMB), True), Sym("dest", 1, VA + 16 + mode, True)]
        binary = parse_elf_image(elf_file([section], symbols, 40, 2))
        target = SliceRecord.from_json(LinkedTarget(binary).slice_for(unit, size=4).to_json())
        assert verify_slice(target, unit).verified == (mode == thumb)
        direct = binary.slice_va(VA, 4, "entry")
        known = {"dest": [Place(VA + 16, 0)]}
        assert verify_slice(direct, unit, known_symbols=known).verified == (mode == thumb)
        assert target.relocs[0].target_thumb == mode
        if mode == thumb and kind in (AC, TC):
            # Same numeric destination and new opcode on both sides of a replay.
            switch = 0x11000000 if kind == AC else 0x10000000
            new_code = le(word ^ switch)
            assert not verify_slice(changed(target, new_code), changed(unit, new_code)).verified


@pytest.mark.plant
def test_thumb_branch_reaches_second_pool_by_fallthrough():
    # CBZ into the first tentative literal. The next word can be reached by falling through it.
    head = struct.pack("<4H", 0xB110, 0x4901, 0x4A01, 0x4770)
    code = head + le(0xBF00BF00, 0)
    unit = record(THUMB, code, [site("R_ARM_ABS32", 12)])
    assert not verify_slice(unit, unit).verified


@pytest.mark.plant
@pytest.mark.parametrize("kind", [2, 3])
def test_linked_elf_tables(kind):
    # An address in the next section is out of bounds for a section-specific table.
    first = Sec(".text", le(0x94000040), FLAGS, ((VA + 4, "dest", 283, 0),), VA)
    second = Sec(".next", le(0x94000040), FLAGS, ((VA + 4, "dest", 283, 0),), VA + 4)
    raw = bytearray(elf_file([first, second], [Sym("dest", 0)], 183, kind, wide=True))
    with pytest.raises(FormatError, match="outside"):
        parse_elf_image(bytes(raw))
    # Dynamic relocation tables without sh_info must still collide across tables.
    header = struct.unpack_from("<Q", raw, 40)[0] + 5 * 64
    struct.pack_into("<I", raw, header + 44, 0)
    with pytest.raises(FormatError, match="overlapping"):
        parse_elf_image(bytes(raw))
    table = struct.unpack_from("<Q", raw, header + 24)[0]
    struct.pack_into("<Q", raw, table, VA)
    assert [at for at, _ in parse_elf_image(bytes(raw)).fixups] == [VA, VA + 4]
