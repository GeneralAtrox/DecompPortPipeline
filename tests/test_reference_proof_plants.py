"""References that look alike: a target is accepted only where something proves it is the same one."""
from __future__ import annotations

import struct
from pathlib import Path

import pytest

from formats import load_binary, load_object
from matching.fast_verify import LinkedTarget, verify_object_against_target, verify_slice
from matching.plants import x86_sample
from projects.dtk_files import symbol_vas_of
from tests.binary_fixtures import (
    COFF_DATA,
    COFF_RDATA,
    COFF_TEXT,
    SHF_ALLOC,
    SHF_EXEC,
    SHF_WRITE,
    Sec,
    Sym,
    coff_object,
    elf_file,
    pe_file,
)
from tests.test_fast_verify_plants import F_SIZE, VA, linked_ppc, replaced
from tests.test_formats_and_arch import HA, LO, load, ppc_unit, words

ONE = struct.pack("<f", 1.0)
DIR32, REL32 = 6, 20
TEXT_VA, RDATA_VA, DATA_VA = 0x401000, 0x402000, 0x403000

METRES = "_MetresPerMapCell"  # a header's `const float`, of which every file has its own copy
BW1 = Path(r"D:\bw1-decomp")
BW1_FILES = [
    BW1 / "build/BW1W120/obj/Black/AnimalReaction.o",
    BW1 / "config/BW1W120/symbols.txt",
    BW1 / "build/BW1W120/runblack-preprocessed.exe",  # only read
]

plant = pytest.mark.plant


def reads(*fields: int) -> bytes:
    """`fld dword [field]` for each field, then `ret`."""
    return b"".join(b"\xd9\x05" + struct.pack("<I", field) for field in fields) + b"\xc3"


def reader_unit(
    names: list[str], constants: dict[str, bytes], addends=(0, 0), flags=COFF_RDATA, local=False
) -> bytes:
    """`_f` reads the named constants, which follow each other in one section."""
    symbols, content = [Sym("_f", 1, 0, True)], b""
    for name, value in constants.items():
        symbols.append(Sym(name, 2, len(content), local=local))
        content += value
    index = {symbol.name: i for i, symbol in enumerate(symbols)}
    relocs = tuple((6 * i + 2, index[name], DIR32) for i, name in enumerate(names))
    code = reads(*addends[: len(names)])
    sections = [Sec(".text", code, COFF_TEXT, relocs), Sec(".rdata", content, flags)]
    return coff_object(sections, symbols)


def linked_reader(work, *addresses: int, symbols=None) -> LinkedTarget:
    """`_f` in a program that has 1.0 twice, zeros, and variables that hold 1.0 at the start."""
    sections = [
        Sec(".text", reads(*addresses), COFF_TEXT, va=TEXT_VA),
        Sec(".rdata", ONE * 2 + bytes(8) + bytes(32), COFF_RDATA, va=RDATA_VA),
        Sec(".data", ONE * 2, COFF_DATA, va=DATA_VA),
    ]
    image = load(work, pe_file(sections), load_binary, "linked.bin")
    return LinkedTarget(image, {"_f": TEXT_VA, **(symbols or {})})


def verify_reader(work, compiled: bytes, *addresses: int, symbols=None):
    target = linked_reader(work, *addresses, symbols=symbols)
    size = 6 * len(addresses) + 1
    return verify_object_against_target(target, load(work, compiled), "_f", size=size)


def rejected(report, text: str) -> bool:
    return not report.verified and any(text in message for message in report.reloc_mismatches)


# --- a literal is not a variable with the same value ------------------------------------------


@plant
@pytest.mark.parametrize("name", ["__real@4@3fff8000000000000000", "_kOne", "$SG12"])
def test_plant_literal_against_a_variable_of_a_linked_program(work, name):
    compiled = reader_unit([name], {name: ONE})
    assert verify_reader(work, compiled, RDATA_VA).verified
    assert rejected(verify_reader(work, compiled, DATA_VA), "target is in writable data")


@plant
@pytest.mark.parametrize("target_name", ["lbl_00403000", "$SG7", "__real@4@3fff8000000000000000"])
def test_plant_literal_against_a_variable_of_a_coff_object(work, target_name):
    name = "__real@4@3fff8000000000000000"
    compiled = load(work, reader_unit([name], {name: ONE}))

    def target(flags: int):
        data = reader_unit([target_name], {target_name: ONE}, flags=flags, local=True)
        return load(work, data, name="target.obj")

    assert verify_object_against_target(target(COFF_RDATA), compiled, "_f").verified
    report = verify_object_against_target(target(COFF_DATA), compiled, "_f")
    assert rejected(report, "target is in writable data")


@plant
def test_plant_literal_against_a_variable_of_an_elf_object(work):
    def unit(name: str, section: str, flags: int):
        code = words(0x3C600000, 0xC0230000, 0x4E800020)  # lis r3; lfs f1, 0(r3); blr
        relocs = ((2, name, HA, 0), (6, name, LO, 0))
        sections = [
            Sec(".text", code, SHF_ALLOC | SHF_EXEC, relocs),
            Sec(section, words(0x3F800000), flags),
        ]
        symbols = [Sym("f", 1, 0, True), Sym(name, 2, local=True)]
        return load(work, elf_file(sections, symbols), name=f"{name}.o")

    compiled = unit("@12", ".rodata", SHF_ALLOC)
    constant = unit("lbl_80310B3C", ".rodata", SHF_ALLOC)
    variable = unit("lbl_80310B3C", ".data", SHF_ALLOC | SHF_WRITE)
    assert verify_object_against_target(constant, compiled, "f").verified
    assert rejected(verify_object_against_target(variable, compiled, "f"), "in writable data")


@plant
def test_plant_dol_does_not_say_what_is_read_only(work):
    """Without the original sections, a jump table behind `lis`/`addi` could be anything."""
    known = {"f": VA, "g": VA + 24, "callee": VA + 28}
    bare = LinkedTarget(linked_ppc(work).image, known)
    report = verify_object_against_target(bare, load(work, ppc_unit()), "f", size=F_SIZE)
    assert rejected(report, "may be writable or not")
    assert not any("@12" in message for message in report.reloc_mismatches)  # r2 is .sdata2


# --- equal content at another address ---------------------------------------------------------


@plant
def test_plant_equal_constant_at_an_address_that_is_not_its_own(work):
    compiled, known = reader_unit(["_kOne"], {"_kOne": ONE}), {"_kOne": RDATA_VA}
    assert verify_reader(work, compiled, RDATA_VA, symbols=known).verified
    report = verify_reader(work, compiled, RDATA_VA + 4, symbols=known)
    assert rejected(report, "refers to _kOne, target has 0x00402004")


def test_constant_that_a_header_puts_into_many_files(work):
    compiled, known = reader_unit(["_kOne"], {"_kOne": ONE}), {"_kOne": [RDATA_VA, RDATA_VA + 4]}
    assert verify_reader(work, compiled, RDATA_VA + 4, symbols=known).verified
    assert not verify_reader(work, compiled, DATA_VA, symbols=known).verified


@plant
def test_plant_wrong_place_in_a_table_of_zeros(work):
    table, known = {"_table": bytes(16)}, {"_table": RDATA_VA + 16}
    right = reader_unit(["_table"], table, addends=(4,))
    assert verify_reader(work, right, RDATA_VA + 20, symbols=known).verified
    for addend in (0, 8):
        wrong = reader_unit(["_table"], table, addends=(addend,))
        assert not verify_reader(work, wrong, RDATA_VA + 20, symbols=known).verified


@plant
@pytest.mark.parametrize(
    ("names", "addresses"),
    [(["_kA", "_kA"], (RDATA_VA, RDATA_VA + 4)), (["_kA", "_kB"], (RDATA_VA, RDATA_VA))],
    ids=["one name, two addresses", "two names, one address"],
)
def test_plant_equal_constants_are_paired_one_to_one(work, names, addresses):
    constants = {"_kA": ONE, "_kB": ONE}
    good = reader_unit(["_kA", "_kB"], constants)
    assert verify_reader(work, good, RDATA_VA, RDATA_VA + 4).verified
    report = verify_reader(work, reader_unit(names, constants), *addresses)
    assert rejected(report, "elsewhere")


# --- a constant of which every file has its own copy ------------------------------------------


def static_reader(*names: str, flags=COFF_RDATA) -> bytes:
    return reader_unit(list(names), dict.fromkeys(names, ONE), flags=flags, local=True)


@pytest.mark.parametrize(
    "known",
    [RDATA_VA + 16, [RDATA_VA + 16, RDATA_VA + 20], [RDATA_VA, RDATA_VA + 4]],
    ids=["one other file's", "two other files'", "listed"],
)
def test_static_const_is_proven_by_its_content(work, known):
    symbols = {METRES: known}
    assert verify_reader(work, static_reader(METRES), RDATA_VA + 4, symbols=symbols).verified


@plant
@pytest.mark.parametrize("known", [RDATA_VA + 8, [RDATA_VA, RDATA_VA + 8]], ids=["one", "many"])
def test_plant_static_const_at_a_listed_address_with_other_bytes(work, known):
    report = verify_reader(work, static_reader(METRES), RDATA_VA + 8, symbols={METRES: known})
    assert rejected(report, "constant differs")


@plant
@pytest.mark.parametrize("known", [RDATA_VA, [RDATA_VA, RDATA_VA + 4]], ids=["one", "many"])
def test_plant_static_const_against_wrong_named_rdata_symbol(work, known):
    for others in ({}, {"_kWrong": RDATA_VA + 16}):
        symbols = {METRES: known, **others}
        report = verify_reader(work, static_reader("_kWrong"), RDATA_VA, symbols=symbols)
        assert rejected(report, "wrong symbol")


@plant
@pytest.mark.parametrize("known", [[RDATA_VA, RDATA_VA + 4], [RDATA_VA, DATA_VA]])
def test_plant_static_const_against_writable_data_with_multi_va_table(work, known):
    report = verify_reader(work, static_reader(METRES), DATA_VA, symbols={METRES: known})
    assert rejected(report, "target is in writable data")


@plant
@pytest.mark.parametrize("known", [[RDATA_VA, RDATA_VA + 4], RDATA_VA, RDATA_VA + 16])
def test_plant_multi_va_static_const_cannot_bind_two_addresses_in_one_fn(work, known):
    compiled, symbols = static_reader(METRES, METRES), {METRES: known}
    assert verify_reader(work, compiled, RDATA_VA, RDATA_VA, symbols=symbols).verified
    report = verify_reader(work, compiled, RDATA_VA, RDATA_VA + 4, symbols=symbols)
    assert rejected(report, "elsewhere")


@plant
@pytest.mark.parametrize("local", [True, False], ids=["static", "extern"])
def test_plant_one_made_up_name_at_two_addresses_of_one_listed_name(work, local):
    def unit(*names: str) -> bytes:
        return reader_unit(list(names), dict.fromkeys(names, ONE), local=local)

    symbols, places = {"_foo": [RDATA_VA, RDATA_VA + 4]}, (RDATA_VA, RDATA_VA + 4)
    assert verify_reader(work, unit("$S5", "$S6"), *places, symbols=symbols).verified
    assert verify_reader(work, unit("$S5", "$S5"), RDATA_VA, RDATA_VA, symbols=symbols).verified
    for names, at in ((("$S5", "$S5"), places), (("$S5", "$S6"), (RDATA_VA, RDATA_VA))):
        assert rejected(verify_reader(work, unit(*names), *at, symbols=symbols), "elsewhere")
    assert rejected(verify_reader(work, unit("_bar"), RDATA_VA, symbols=symbols), "wrong symbol")


@plant
def test_plant_static_variable_is_one_of_its_listed_addresses(work):
    """Content proves nothing about a variable, so its name and a listed address have to."""
    compiled = static_reader("_count", "_count", flags=COFF_DATA)
    symbols = {"_count": [DATA_VA, DATA_VA + 4]}
    assert verify_reader(work, compiled, DATA_VA + 4, DATA_VA + 4, symbols=symbols).verified
    report = verify_reader(work, compiled, DATA_VA, DATA_VA + 4, symbols=symbols)
    assert rejected(report, "elsewhere")
    unlisted = {"_count": [DATA_VA, DATA_VA + 16]}
    report = verify_reader(work, compiled, DATA_VA + 4, DATA_VA + 4, symbols=unlisted)
    assert rejected(report, "unproven")


@plant
def test_plant_extern_const_at_an_address_that_is_not_listed(work):
    compiled = reader_unit([METRES], {METRES: ONE})
    symbols = {METRES: [RDATA_VA, RDATA_VA + 16]}
    assert rejected(verify_reader(work, compiled, RDATA_VA + 4, symbols=symbols), "unproven")


@pytest.mark.skipif(not all(map(Path.is_file, BW1_FILES)), reason="BW1W120 is not here")
def test_static_const_of_a_real_unit():
    name = "?GetFleeingPositionFromMovingObject@Animal@@UAEXPAUMapCoords@@PAVGameThingWithPos@@M@Z"
    unit, symbols = load_object(BW1_FILES[0]), symbol_vas_of(BW1_FILES[1])
    assert len(symbols[METRES]) > 1
    target = LinkedTarget(load_binary(BW1_FILES[2]), symbols)
    size = unit.slice_symbol(name).size
    report = verify_object_against_target(target, unit, name, size=size)
    assert report.verified, report.reloc_mismatches


# --- deleting destructors ---------------------------------------------------------------------

SCALAR, VECTOR = "??_GThing@@UAEPAXI@Z", "??_EThing@@UAEPAXI@Z"


def deleter(callee: str, defined=(), weak: str | None = None) -> bytes:
    """`_f` calls `callee`; `defined` have bodies here, and `weak` is the default of `callee`."""
    code = bytes.fromhex("e800000000 c3 c3 c3")
    symbols = [Sym("_f", 1, 0, True)]
    symbols += [Sym(name, 1, 6 + i, True) for i, name in enumerate(defined)]
    if weak:
        symbols.append(Sym(weak, 0, 0, True))
        symbols.append(Sym(callee, 0, 0, True, weak_default=len(symbols) - 1))
    elif callee not in defined:
        symbols.append(Sym(callee, 0, 0, True))
    index = {symbol.name: i for i, symbol in enumerate(symbols)}
    return coff_object([Sec(".text", code, COFF_TEXT, ((1, index[callee], REL32),))], symbols)


def test_weak_vector_destructor_becomes_the_scalar_one(work):
    target = load(work, deleter(SCALAR), name="target.obj")
    compiled = load(work, deleter(VECTOR, weak=SCALAR))
    assert verify_object_against_target(target, compiled, "_f").verified


@plant
@pytest.mark.parametrize(
    ("target", "compiled"),
    [
        (deleter(SCALAR), deleter(VECTOR, defined=[VECTOR])),
        (deleter(SCALAR), deleter(VECTOR)),
        (deleter(SCALAR), deleter(VECTOR, weak="??_GOther@@UAEPAXI@Z")),
        (deleter(SCALAR, defined=[SCALAR, VECTOR]), deleter(VECTOR, weak=SCALAR)),
    ],
    ids=["compiled has a body", "not weak", "other default", "target has both"],
)
def test_plant_vector_destructor_that_is_a_function_of_its_own(work, target, compiled):
    report = verify_object_against_target(
        load(work, target, name="target.obj"), load(work, compiled), "_f"
    )
    assert rejected(report, "wrong symbol")


# --- names ------------------------------------------------------------------------------------


@plant
def test_plant_made_up_name_alone_proves_nothing():
    record = replaced(x86_sample(), 3, target_kind="bss", target_name="_$S5")
    assert rejected(verify_slice(record, record), "unproven")


@plant
def test_plant_64_bit_addresses_are_compared_whole():
    def at(name: str):
        return replaced(x86_sample(), 3, target_name=name)

    assert verify_slice(at("0x0000000140001000"), at("lbl_140001000")).verified
    assert not verify_slice(at("0x0000000140001000"), at("lbl_240001000")).verified
