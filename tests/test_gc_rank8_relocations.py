"""GameCube jump-table pointers and direct REL instruction checks."""
from dataclasses import replace

import pytest

from core.schema import RelocSite
from formats.base import make_slice
from formats.nintendo import ARCH, parse_rel
from matching.fast_verify import verify_slice
from matching.jump_flow_plants import _JUMP, _SCALE, _address, _written
from matching.jump_table_plants import _linked
from tests.binary_fixtures import rel_file
from tests.test_gc_rank8 import HA, HI, LO, SDA, compiled, words

ADDR32 = "R_PPC_ADDR32"


@pytest.mark.parametrize("section,storage", [(".data", "data"), (".rodata", "const")])
def test_r2_1_unclassified_table_entries_are_pointers(section, storage):
    unit = _written(_SCALE, *_address(5, "@1"), *_JUMP)
    unit = replace(unit, relocs=tuple(replace(s, target_kind=storage) for s in unit.relocs))
    target = _linked(unit, section, has_sections=False)
    assert target.relocs[0].target_kind == "unclassified"
    assert verify_slice(target, unit).verified
    swapped = _linked(unit, section, lambda w: [w[1], w[0], *w[2:]], has_sections=False)
    assert not verify_slice(swapped, unit).verified


def direct(word, candidate, number, kind, offset=0):
    image = parse_rel(rel_file(words(word), [(offset, number, 2, 0)]))
    target = image.slice_va(0x100, 4, "f")
    unit = compiled(words(candidate), [RelocSite(offset, kind, "address", "0x00000120")])
    return verify_slice(target, unit)


@pytest.mark.plant
@pytest.mark.parametrize("word", [0x38630004, 0x5464103A, 0x48000001])
@pytest.mark.parametrize("side", ["target", "compiled", "both"])
def test_r2_2_addr32_cannot_erase_an_instruction(word, side):
    report = direct(0 if side == "compiled" else word, 0 if side == "target" else word, 1, ADDR32)
    assert not report.verified and not report.exact_relocs


def test_r2_2_addr32_zero_placeholder_and_nonzero_data():
    assert direct(0, 0, 1, ADDR32).verified
    module = bytearray(rel_file(words(0x38630004), [(0, 1, 2, 0)]))
    module[0x30] = 0  # no prolog
    module[0x48:0x4C] = words(0x100)  # clear section 1's executable flag
    image = parse_rel(bytes(module))
    target = image.slice_va(0x100, 4, "ptr")
    site = RelocSite(0, ADDR32, "address", "0x00000120")
    unit = make_slice(ARCH, image.sections[0], words(0), 0, "ptr", [site], "plant", "unit")
    assert verify_slice(target, unit).verified


@pytest.mark.plant
@pytest.mark.parametrize("number,kind", [(6, HA), (5, HI)])
def test_r2_3_absolute_high_requires_zero_base(number, kind):
    assert direct(0x3C600000, 0x3C600000, number, kind, 2).verified
    report = direct(0x3C640000, 0x3C640000, number, kind, 2)
    assert not report.verified and not report.exact_relocs


@pytest.mark.plant
@pytest.mark.parametrize("number,kind,offset,good,bad", [
    (4, LO, 2, 0x38630000, 0x3C600000),
    (11, "R_PPC_REL14", 0, 0x41820000, 0x48000001),
    (10, "R_PPC_REL24", 0, 0x48000001, 0x41820000),
    (109, SDA, 0, 0x806D0000, 0x646D0000),
])
def test_r2_3_direct_rel_requires_the_right_opcode(number, kind, offset, good, bad):
    candidate = 0x80600000 if kind == SDA else good
    assert direct(good, candidate, number, kind, offset).verified
    assert not direct(bad, bad, number, kind, offset).verified


@pytest.mark.plant
@pytest.mark.parametrize("word", [0x38630004, 0x5463003E, 0x48000009])
def test_r3_executable_candidate_against_data_target_rejects_addr32(word):
    buf = bytearray(rel_file(words(0), [(0, 1, 2, 0)]))
    buf[0x30] = 0
    buf[0x48:0x4C] = words(0x100)
    target = parse_rel(bytes(buf)).slice_va(0x100, 4, "f")
    cand = compiled(words(word), target.relocs)
    assert not target.executable and cand.executable
    assert not verify_slice(target, cand).verified
    assert verify_slice(target, compiled(words(0), target.relocs)).verified
