"""Where a function ends, which of its references are seen, and what a .rel module refers to."""
from __future__ import annotations

import random

import pytest

from arch import ArchError
from formats import FormatError, load_archive, load_binary
from formats.archive import archive_members
from formats.elf import parse_elf_image, parse_elf_object
from matching.fast_verify import LinkedTarget, verify_object_against_target
from tests.binary_fixtures import (
    COFF_COMDAT,
    COFF_TEXT,
    SHF_ALLOC,
    SHF_EXEC,
    SHF_WRITE,
    Sec,
    Sym,
    ar_file,
    coff_object,
    elf_file,
    rel_file,
)
from tests.test_formats_and_arch import ADDR32, HA, LO, REL24, coff_unit, load, ppc_unit, words

plant = pytest.mark.plant


def one_function(code: str, comdat: bool = False) -> bytes:
    flags = COFF_TEXT | (COFF_COMDAT if comdat else 0)
    return coff_object([Sec(".text", bytes.fromhex(code), flags)], [Sym("_f", 1, 0, True)])


def compare(work, target: bytes, compiled: bytes, symbol: str = "_f"):
    units = load(work, target, name="target.obj"), load(work, compiled)
    return verify_object_against_target(*units, symbol)


# --- the end of a function --------------------------------------------------------------------

BODY = "40" * 0x80  # inc eax


@plant
@pytest.mark.parametrize(
    ("target", "compiled", "comdat"),
    [
        (BODY + "eb90", BODY + "ebcc", False),  # jmp short, 34h or 70h bytes back
        (BODY + "eb90 9090", BODY + "ebcc cccc", False),
        ("b801000000 90", "b801000000 cc", False),  # runs into the int3
        ("c3 90", "c3 cc", True),
        (BODY + "c3", BODY + "c3 cc", True),
    ],
    ids=["jump", "jump, padded", "falls into int3", "COMDAT", "COMDAT, longer"],
)
def test_plant_real_bytes_are_not_padding(work, target, compiled, comdat):
    same = one_function(target, comdat)
    assert compare(work, same, same).verified
    assert not compare(work, one_function(target, comdat), one_function(compiled, comdat)).verified


@pytest.mark.parametrize(
    ("code", "comdat", "size"),
    [
        ("40 c3 cccccc", False, 2),
        ("40 c3 90909090", False, 2),
        ("e800000000 9090", False, 5),  # a call that never returns
        ("e800000000 cccc", False, 7),  # it might return
        ("40 c3 cccccc", True, 5),
        ("40 c3 909090", True, 5),
        ("b890909090", False, 5),
        ("eb01 c3 cc", False, 4),  # jumps to it
    ],
)
def test_function_size(work, code, comdat, size):
    assert load(work, one_function(code, comdat)).slice_symbol("_f").size == size


def test_alignment_of_a_comdat_is_not_a_difference(work):
    """MSVC 6 fills a COMDAT up with `nop`s, which a target split from a program may lack."""
    report = compare(work, one_function("40 c3"), one_function("40 c3 9090", True))
    assert report.verified and report.compiled_size == report.target_size == 2


@pytest.mark.parametrize(
    ("last", "padding", "size"),
    [
        (0x4E800020, (0, 0), 8),
        (0x4E800020, (0,) * 8, 40),  # more than any alignment needs
        (0x38600001, (0, 0), 16),  # runs into it
    ],
)
def test_ppc_function_size(work, last, padding, size):
    code = words(0x38600000, last, *padding)
    data = elf_file([Sec(".text", code, SHF_ALLOC | SHF_EXEC)], [Sym("f", 1, 0, True)])
    assert load(work, data).slice_symbol("f").size == size


# --- a struct field is not a jump table -------------------------------------------------------


@plant
@pytest.mark.parametrize("load_insn", ["8b8610010000", "8b843110010000"], ids=["base", "indexed"])
def test_plant_call_after_a_struct_field_is_checked(work, load_insn):
    """`_f` is at 100h, so 110h could be an offset in it. Neither call has a relocation."""

    def unit(callee: str) -> bytes:
        code = bytes.fromhex(load_insn) + b"\x90" * 12
        distance = 0x140 - (0x100 + len(code) + 5)
        code += b"\xe8" + distance.to_bytes(4, "little") + b"\xc3"
        text = (b"\xc3" * 0x100 + code).ljust(0x140, b"\x90") + b"\xc3"
        symbols = [Sym("_e", 1, 0, True), Sym("_f", 1, 0x100, True), Sym(callee, 1, 0x140, True)]
        return coff_object([Sec(".text", text, COFF_TEXT)], symbols)

    assert compare(work, unit("_g"), unit("_g")).verified
    report = compare(work, unit("_g"), unit("_h"))
    assert not report.verified and "refers to _h, target has _g" in report.reloc_mismatches[0]


# --- .rel modules -----------------------------------------------------------------------------

BASE = 0x100  # of the code in `rel_file`


def rel_target(work, relocs, symbols=None) -> LinkedTarget:
    """f: lis r3; addi r3, r3; bl; blr, then g and h. All relocated fields are zero."""
    code = words(0x3C600000, 0x38630000, 0x48000001, 0x4E800020, 0x4E800020, 0x4E800020)
    image = load(work, rel_file(code, relocs), load_binary, "module.rel")
    known = {"f": BASE, "g": BASE + 16, "h": BASE + 20, "counter": image.sections[-1].va + 8}
    return LinkedTarget(image, {**known, **(symbols or {})})


def rel_unit(work, callee: str = "g", variable: str = "counter"):
    code = words(0x3C600000, 0x38630000, 0x48000001, 0x4E800020)
    relocs = ((2, variable, HA, 0), (6, variable, LO, 0), (8, callee, REL24, 0))
    symbols = [Sym("f", 1, 0, True), Sym(callee, 0), Sym(variable, 0)]
    return load(work, elf_file([Sec(".text", code, SHF_ALLOC | SHF_EXEC, relocs)], symbols))


GOOD = [(2, HA, 2, 8), (6, LO, 2, 8), (8, REL24, 1, 16)]


def test_rel_function_is_verified(work):
    report = verify_object_against_target(rel_target(work, GOOD), rel_unit(work), "f", size=16)
    assert report.verified, report


@plant
@pytest.mark.parametrize(
    ("relocs", "unit", "text"),
    [
        (GOOD, {"callee": "h"}, "wrong symbol: refers to h, target has g"),
        ([*GOOD[:2], (8, REL24, 1, 20)], {}, "wrong symbol: refers to g, target has h"),
        ([GOOD[0], (6, LO, 2, 12), GOOD[2]], {}, "refers to counter, target has 0x"),
        ([(2, HA, 2, 12), (6, LO, 2, 12), GOOD[2]], {}, "refers to counter, target has 0x"),
        ([GOOD[0], (6, HA, 2, 8), GOOD[2]], {}, "ADDR16_LO, target has R_PPC_ADDR16_HA"),
        (GOOD[1:], {}, "refers to counter, target has unresolved"),
        ([*GOOD, (12, ADDR32, 1, 0)], {}, "(R_PPC_ADDR32) is missing"),
    ],
    ids=["callee", "moved call", "low half", "both halves", "kind", "no record", "extra record"],
)
def test_plant_wrong_reference_of_a_rel(work, relocs, unit, text):
    right = verify_object_against_target(rel_target(work, GOOD), rel_unit(work), "f", size=16)
    assert right.verified  # so that a verifier that rejects every .rel does not pass
    compiled = rel_unit(work, **unit)
    report = verify_object_against_target(rel_target(work, relocs), compiled, "f", size=16)
    assert not report.verified
    assert any(text in message for message in report.reloc_mismatches), report.reloc_mismatches


# --- damaged files ----------------------------------------------------------------------------


@plant
@pytest.mark.parametrize("field", [slice(48, 58), slice(0, 16)], ids=["size", "name"])
def test_plant_damaged_archive_is_a_format_error(work, field):
    data = bytearray(ar_file([("a_long_member_name.obj", coff_unit())]))
    second = 8 + 60 + int(data[8 + 48 : 8 + 58])
    data[second + field.start : second + field.stop] = b"#1/x".ljust(field.stop - field.start)
    with pytest.raises(FormatError):
        list(archive_members(bytes(data)))
    with pytest.raises(FormatError):
        load(work, bytes(data), load_archive)


@plant
def test_plant_damaged_elf_is_a_format_error():
    """Whatever is wrong with the file, parsers raise nothing else."""
    pick, whole, refused = random.Random(2), ppc_unit(), 0
    for _ in range(1500):
        data = bytearray(whole)
        for _ in range(pick.choice((1, 1, 3))):
            data[pick.randrange(4, len(data))] = pick.choice((0, 1, 0x7F, 0xFF))
        for parse in (parse_elf_object, parse_elf_image):
            try:
                parse(bytes(data[: pick.choice((len(data), len(data) // 2))]))
            except (FormatError, ArchError):
                refused += 1
    assert refused > 1500
