"""Loaders and architecture adapters: exact masks, no missed reference, no missed constant."""
from __future__ import annotations

import struct
from pathlib import Path

import pytest

from arch import ArchError, get_adapter
from core.schema import RelocSite, SliceRecord
from formats import FormatError, load_archive, load_binary, load_object
from tests.binary_fixtures import (
    COFF_RDATA,
    COFF_TEXT,
    SHF_ALLOC,
    SHF_EXEC,
    SHF_RPL_ZLIB,
    Sec,
    Sym,
    ar_file,
    coff_object,
    dol_file,
    elf_file,
    rel_file,
)

BW1 = Path("D:/bw1-decomp/build/BW1W120")
SKIES_DOL = Path(
    "C:/Projects/Phangrade/Integrations/GameCube/SkiesOfArcadia/decomp/disc/main.dol"
)
X86, X64, PPC = get_adapter("x86_32"), get_adapter("x86_64"), get_adapter("ppc_32_be")


def words(*values: int) -> bytes:
    return struct.pack(f">{len(values)}I", *values)


def site(kind: str, offset: int) -> RelocSite:
    return RelocSite(offset, kind, "extern", "target")


def load(work: Path, data: bytes, loader=load_object, name="unit.bin"):
    path = work / name
    path.write_bytes(data)
    return loader(path)


def needs(path: Path):
    return pytest.mark.skipif(not path.exists(), reason=f"{path} is not on this machine")


# --- masks ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "offset", "kept"),
    [
        ("R_PPC_ADDR16_HA", 6, 0xFFFF0000),
        ("R_PPC_ADDR16_HI", 6, 0xFFFF0000),
        ("R_PPC_ADDR16_LO", 6, 0xFFFF0000),
        ("R_PPC_ADDR16_LO", 4, 0xFFFF0000),
        ("R_PPC_EMB_SDA21", 4, 0xFFFF0000),
        ("R_PPC_REL24", 4, 0xFC000003),
        ("R_PPC_REL14", 4, 0xFFFF0003),
        ("R_PPC_ADDR32", 4, 0),
    ],
)
def test_ppc_mask_is_exactly_the_field(kind, offset, kept):
    masked = PPC.mask_relocs(b"\xff" * 12, [site(kind, offset)])
    assert masked == words(0xFFFFFFFF, kept, 0xFFFFFFFF)


@pytest.mark.parametrize(
    ("adapter", "kind", "width"),
    [
        (X86, "IMAGE_REL_I386_DIR32", 4),
        (X86, "IMAGE_REL_I386_DIR32NB", 4),
        (X86, "IMAGE_REL_I386_REL32", 4),
        (X64, "IMAGE_REL_AMD64_REL32", 4),
        (X64, "IMAGE_REL_AMD64_ADDR64", 8),
    ],
)
def test_x86_mask_is_exactly_the_field(adapter, kind, width):
    masked = adapter.mask_relocs(b"\xff" * 12, [site(kind, 1)])
    assert masked == b"\xff" + bytes(width) + b"\xff" * (11 - width)


@pytest.mark.plant
@pytest.mark.parametrize("adapter", [X86, PPC], ids=lambda adapter: adapter.name)
def test_plant_relocation_that_cannot_be_masked(adapter):
    kind = "IMAGE_REL_I386_REL32" if adapter is X86 else "R_PPC_ADDR32"
    for bad in (site("R_UNKNOWN", 0), site(kind, 6)):
        with pytest.raises(ArchError):
            adapter.mask_relocs(bytes(8), [bad])


# --- outgoing references and frames -----------------------------------------------------------


def test_outgoing_references_of_x86():
    #                     call out   jz +2 (in)     jmp out    jz -16 (in)  jmp +16 out
    code = bytes.fromhex("e8fb0f0000 7402 90 90 e90c000000 0f84f0ffffff eb10 c3")
    expected = [0x402000, 0x40101A, 0x401026]
    assert X86.extract_outgoing_refs(code, 0x401000) == expected


def test_outgoing_references_of_ppc():
    #      bl +0x100    b -8 (out)   beq +8 (in)  beq +0x40    ba 0x100     blr
    code = words(0x48000101, 0x4BFFFFF8, 0x41820008, 0x41820040, 0x48000102, 0x4E800020)
    assert PPC.extract_outgoing_refs(code, 0x80001000) == [0x80001100, 0x80000FFC, 0x8000104C]


@pytest.mark.parametrize(
    ("code", "stack", "saved", "frame_ptr"),
    [
        ("55 8bec 83ec24 53 56 57 c3", 0x24, ("ebp", "ebx", "esi", "edi"), True),
        ("83ec28 53 c3", 0x28, ("ebx",), False),
        ("83c480 56 c3", 0x80, ("esi",), False),
        ("c8100000 c3", 0x10, ("ebp",), True),
        ("b800200000 e800000000 53 c3", 0x2000, ("ebx",), False),
        ("8b742404 56 e800000000 c3", 0, (), False),
    ],
)
def test_x86_frame(code, stack, saved, frame_ptr):
    frame = X86.analyze_frame(bytes.fromhex(code))
    assert (frame.stack_size, frame.saved_regs, frame.uses_frame_ptr) == (stack, saved, frame_ptr)


def test_ppc_frame():
    # stwu r1,-0x38(r1); mflr r0; stw r0,0x3c(r1); stmw r29,0x2c(r1); stfd f31,0x20(r1); mr r31,r1
    code = words(0x9421FFC8, 0x7C0802A6, 0x9001003C, 0xBFA1002C, 0xDBE10020, 0x7C3F0B78)
    frame = PPC.analyze_frame(code)
    assert frame.stack_size == 0x38 and frame.uses_frame_ptr
    assert frame.saved_regs == ("lr", "r29", "r30", "r31", "f31")
    helper = RelocSite(4, "R_PPC_REL24", "extern", "_savegpr_30")
    assert PPC.analyze_frame(words(0x9421FFE0, 0x48000001), [helper]).saved_regs == ("r30", "r31")


# --- COFF -------------------------------------------------------------------------------------

ONE = struct.pack("<f", 1.0)


def coff_unit(real=ONE, entry=0, callee="_callee", big=False) -> bytes:
    """`_f` uses a float constant, an inline jump table and a call; `_g` follows it."""
    code = bytes.fromhex("83ec08 d80500000000 ff248500000000 e800000000 e80f000000 c3")
    table = len(code)
    code += struct.pack("<II", entry, 0) + b"\x90" * 6 + b"\xc3" + b"\x90" * 5
    symbols = [
        Sym("_f", 1, 0, True),
        Sym("$L1", 1, 3, local=True),
        Sym("$L2", 1, table, local=True),
        Sym("_g", 1, table + 14, True),
        Sym("__real@4@3fff8000000000000000", 2),
        Sym(callee, 0, 0, True),
    ]
    relocs = ((5, 4, 6), (12, 2, 6), (17, 5, 20), (table, 1, 6), (table + 4, 1, 6))
    sections = [Sec(".text", code, COFF_TEXT, relocs), Sec(".rdata", real, COFF_RDATA)]
    return coff_object(sections, symbols, big)


@pytest.mark.plant
def test_bigobj_class_id_before_anonymous_payload(work):
    from formats.coff_ppc import is_ltcg

    data = bytearray(coff_unit(big=True))
    data[12:28] = bytes.fromhex("c7a1bad1eebaa94baf20faf66aa4dcb8")
    assert load(work, data).slice_symbol("_f").arch == "x86_32"
    data[6:8] = b"\xf2\x01"
    data[28:32] = struct.pack("<I", 4)
    assert not is_ltcg(bytes(data))
    data[6:8] = b"\x4c\x01"
    data[12] ^= 1
    with pytest.raises(FormatError, match="anonymous COFF"):
        load(work, data)


@pytest.mark.parametrize("big", [False, True])
def test_coff_slice_resolves_every_reference(work, big):
    unit = load(work, coff_unit(big=big))
    record = unit.slice_symbol("_f")
    assert (record.arch, record.frame_bytes, record.size) == ("x86_32", 8, 35)
    real, table, callee, neighbour, *entries = record.relocs
    assert (real.target_kind, real.target_const_bytes) == ("const", ONE)
    assert (table.target_kind, table.addend) == ("self", 27)
    assert (callee.target_kind, callee.target_name) == ("extern", "_callee")
    # The assembler resolved this call itself, so the file has no relocation for it.
    assert (neighbour.kind, neighbour.target_name) == ("PCREL32", "_g")
    assert [(entry.target_kind, entry.addend) for entry in entries] == [("self", 3)] * 2
    assert unit.resolve_const_bytes(unit.relocs_by_section[1][0]) == ONE
    assert SliceRecord.from_json(record.to_json()) == record


@pytest.mark.plant
@pytest.mark.parametrize(
    "change",
    [
        {"real": struct.pack("<I", 0x3F800001)},  # 1.0 plus one unit in the last place
        {"entry": 6},
        {"callee": "_other"},
    ],
    ids=["float", "jump-table", "callee"],
)
def test_plant_change_behind_a_relocation_is_visible(work, change):
    good = load(work, coff_unit()).slice_symbol("_f")
    bad = load(work, coff_unit(**change)).slice_symbol("_f")
    assert good.relocs != bad.relocs
    masked = [X86.mask_relocs(record.raw_bytes, record.relocs) for record in (good, bad)]
    assert masked[0] == masked[1]  # so only the relocations can show the difference


@pytest.mark.plant
@pytest.mark.parametrize("cut", [10, 90, 150, -1])
def test_plant_truncated_object_is_rejected(work, cut):
    with pytest.raises(FormatError):
        load(work, coff_unit()[:cut])


def test_archive_members_are_loaded_by_name(work):
    long_name = "a_member_with_a_long_name.obj"
    units = load(work, ar_file([(long_name, coff_unit()), ("b.obj", coff_unit())]), load_archive)
    assert [unit.binary_id for unit in units] == [f"unit.bin({long_name})", "unit.bin(b.obj)"]
    assert units[1].slice_symbol("_g").size == 1


# --- ELF --------------------------------------------------------------------------------------

SDA21, REL24, HA, LO, ADDR32 = 109, 10, 6, 4, 1
CODE_FLAGS = SHF_ALLOC | SHF_EXEC


def ppc_unit(real=0x3F800000, case=12) -> bytes:
    #            stwu r1    lfs f1,0(0) lis r3     addi r3,r3  bl        b +8 (to g)  g: blr
    code = words(0x9421FFD0, 0xC0200000, 0x3C600000, 0x38630000, 0x48000001, 0x48000004, 0x4E800020)
    relocs = (
        (4, "@12", SDA21, 0), (10, "@20", HA, 0), (14, "@20", LO, 0), (16, "callee", REL24, 0),
    )  # fmt: skip
    table = ((0, "f", ADDR32, 8), (4, "f", ADDR32, case))
    sections = [
        Sec(".text", code, CODE_FLAGS, relocs),
        Sec(".sdata2", words(real), SHF_ALLOC),
        Sec(".rodata", bytes(8), SHF_ALLOC, table),
    ]
    symbols = [
        Sym("f", 1, 0, True), Sym("g", 1, 24, True), Sym("callee", 0),
        Sym("@12", 2, local=True), Sym("@20", 3, local=True),
    ]  # fmt: skip
    return elf_file(sections, symbols)


def test_big_endian_elf_slice(work):
    record = load(work, ppc_unit()).slice_symbol("f")
    assert (record.arch, record.frame_bytes, record.size) == ("ppc_32_be", 0x30, 24)
    real, high, low, callee, neighbour = record.relocs
    assert (real.kind, real.target_const_bytes) == ("R_PPC_EMB_SDA21", words(0x3F800000))
    assert high.target_relocs == low.target_relocs
    assert [(r.target_kind, r.addend) for r in high.target_relocs] == [("self", 8), ("self", 12)]
    assert (callee.target_kind, callee.target_name) == ("extern", "callee")
    assert (neighbour.kind, neighbour.target_name) == ("R_PPC_REL24", "g")
    masked = PPC.mask_relocs(record.raw_bytes, record.relocs)
    assert masked == record.raw_bytes[:20] + words(0x48000000)  # the other fields held zero


@pytest.mark.plant
@pytest.mark.parametrize("change", [{"real": 0x3F800001}, {"case": 16}], ids=["float", "case"])
def test_plant_change_in_ppc_constant_is_visible(work, change):
    good = load(work, ppc_unit()).slice_symbol("f")
    assert good.relocs != load(work, ppc_unit(**change)).slice_symbol("f").relocs


def test_x86_64_elf_addend_is_measured_from_the_end_of_the_instruction(work):
    # cmp dword [rip+x], 5 has an immediate after the field, so its addend is -5 and not -4.
    code = bytes.fromhex("833d00000000 05 c3")
    sections = [
        Sec(".text", code, CODE_FLAGS, ((2, "table", 2, 4 - 5),)),
        Sec(".rodata", bytes(range(8)), SHF_ALLOC),
    ]
    data = elf_file(sections, [Sym("f", 1, 0, True), Sym("table", 2)], machine=62, wide=True)
    (reloc,) = load(work, data).slice_symbol("f").relocs
    assert (reloc.addend, reloc.target_const_bytes) == (4, bytes(range(8)))


# --- linked images ----------------------------------------------------------------------------


def test_dol_sections_and_slice(work):
    code = words(0x9421FFE0, 0x48000101, 0x4E800020, 0x4BFFFFF4)
    image = load(work, dol_file(code, b"DATA"), load_binary)
    assert (image.format_name, image.entry_point) == ("dol", 0x80003100)
    assert image.read_va(0x80003130, 4) == b"DATA"  # inside the .bss range, which must not win
    assert image.read_va(0x80003124, 8) == bytes(8)
    record = image.slice_va(0x80003100, 12, "f")
    assert record.frame_bytes == 0x20
    assert [(r.offset, r.target_name) for r in record.relocs] == [(4, "0x80003204")]
    with pytest.raises(FormatError):
        image.read_va(0x80003108, 0x20)


def test_rel_relocations_are_found_by_slice(work):
    code = words(0x3C600000, 0x38630000, 0x48000001, 0x4E800020, 0x4E800020)
    relocs = [(2, HA, 2, 8), (6, LO, 2, 8), (8, REL24, 1, 16)]
    image = load(work, rel_file(code, relocs), load_binary)
    record = image.slice_va(0x100, 16, "f")
    bss = image.sections[-1]
    assert bss.bss and [(r.offset, r.kind, r.target_name) for r in record.relocs] == [
        (2, "R_PPC_ADDR16_HA", f"0x{bss.va + 8:08X}"),
        (6, "R_PPC_ADDR16_LO", f"0x{bss.va + 8:08X}"),
        (8, "R_PPC_REL24", "0x00000110"),
    ]


def rpx_file() -> bytes:
    flags = CODE_FLAGS | SHF_RPL_ZLIB
    code = Sec(".text", words(0x9421FFF0, 0x48000100, *[0x60000000] * 30), flags, va=0x2000000)
    symbols = [Sym("f", 1, 0x2000000, True)]
    return elf_file([code], symbols, kind=0xFE01, osabi=0xCA, entry=0x2000000)


def test_rpx_sections_are_inflated(work):
    image = load(work, rpx_file(), load_binary)
    assert (image.format_name, image.sections[0].size) == ("rpx", 128)
    record = image.slice_va(image.symbols[0].va, 8, "f")
    assert record.frame_bytes == 0x10 and record.relocs[0].target_name == "0x02000104"


@pytest.mark.plant
def test_plant_damaged_rpx_section_is_rejected(work):
    data = bytearray(rpx_file())
    data[55] ^= 1  # the section's stated size
    with pytest.raises(FormatError):
        load(work, bytes(data), load_binary)


@pytest.mark.plant
def test_plant_clean_room_binary_is_not_read(work):
    (work / "CLEANROOM.md").write_text("test truth only", encoding="utf-8")
    with pytest.raises(PermissionError):
        load(work, coff_unit())


# --- real files, only read --------------------------------------------------------------------


@needs(BW1)
def test_real_split_object():
    unit = load_object(BW1 / "LHAudio/obj/auto__00__1002389C__text.o")
    record = unit.slice_symbol("pad_00_1002389C_text")
    assert record.size == 0x532 and len(record.relocs) >= 77
    insns = X86.disasm(record.raw_bytes)
    assert sum(insn.size for insn in insns) == record.size


@needs(BW1)
def test_real_compiled_function_matches_its_target():
    """Inline jump tables, compiled by MSVC 6 and split from the game: the same slice."""
    name, path = "?Read@CatInfo@@QAEDPAU_iobuf@@@Z", "Black/CreatureAnimInfo.o"
    ours, target = (load_object(BW1 / side / path).slice_symbol(name) for side in ("src", "obj"))
    code, padding = (X86.mask_relocs(ours.raw_bytes, ours.relocs), ours.alignment_nops)
    assert code[-padding:] == b"\x90" * padding  # the target was split without its alignment
    assert code[:-padding] == X86.mask_relocs(target.raw_bytes, target.relocs)
    tables = [[r for r in rec.relocs if r.target_kind == "self"] for rec in (ours, target)]
    assert len(tables[0]) == 8 and tables[0] == tables[1]


@needs(BW1)
def test_real_float_constant_section():
    unit = load_object(BW1 / "LHAudio/obj/Lionhead/LHAudio/ver7.0/LHAudioAtmos.o")
    reals = {
        reloc.target_name: reloc.target_const_bytes
        for symbol in unit.symbols
        if symbol.is_function and symbol.section
        for reloc in unit.slice_symbol(symbol.name).relocs
        if reloc.target_name.startswith("__real@")
    }
    assert reals["__real@4@00000000000000000000"] == bytes(4) and len(reals) > 1


@needs(BW1)
def test_real_dll_base_relocations():
    image = load_binary(BW1 / "LHAudio.dll")
    record = image.slice_va(image.entry_point, 0x80, "entry")
    assert record.saved_regs == ("ebp", "ebx", "esi", "edi")
    kinds = {reloc.kind for reloc in record.relocs}
    assert kinds >= {"IMAGE_REL_I386_DIR32", "PCREL32"}


@needs(SKIES_DOL)
def test_real_dol():
    image = load_binary(SKIES_DOL)
    assert [section.name for section in image.sections[:2]] == [".text0", ".text1"]
    record = image.slice_va(0x801F58B8, 0x100, "sample")
    assert (record.frame_bytes, record.saved_regs) == (0x20, ("lr", "r31"))
    assert PPC.disasm(record.raw_bytes)[0].mnemonic == "stwu"
    outgoing = PPC.extract_outgoing_refs(record.raw_bytes, record.va)
    assert [int(reloc.target_name, 16) for reloc in record.relocs] == outgoing != []
