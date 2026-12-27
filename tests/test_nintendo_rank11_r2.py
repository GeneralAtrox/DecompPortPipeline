"""Synthetic ELF64 dynamic writes and ELF32 ARM interworking evidence."""
import struct
from dataclasses import replace

import pytest

from core.schema import SliceRecord
from formats import FormatError
from formats.elf import parse_elf_image
from matching.address_proof import Place
from matching.fast_verify import verify_slice
from matching.linked_target import LinkedTarget
from tests.binary_fixtures import SHF_ALLOC, SHF_WRITE, Sec, Sym, elf_file
from tests.test_nintendo_rank11 import AC, ARM, TC, THUMB, changed
from tests.test_ps_rank9 import FLAGS, VA, le, record, site


@pytest.mark.parametrize("kind", [2, 3], ids=["exec", "dyn"])
@pytest.mark.parametrize("number,name,width", [
    (1025, "GLOB_DAT", 8), (1026, "JUMP_SLOT", 8), (1027, "RELATIVE", 8),
    (1028, "TLS_DTPREL64", 8), (1029, "TLS_DTPMOD64", 8), (1030, "TLS_TPREL64", 8),
    (1031, "TLSDESC", 16), (1032, "IRELATIVE", 8),
])
@pytest.mark.parametrize("case", [
    pytest.param("truncated", marks=pytest.mark.plant),
    pytest.param("overlap", marks=pytest.mark.plant), "adjacent",
])
def test_dynamic_write(kind, number, name, width, case):
    rows = [(VA, "dest", number, 0)]
    size = width // 2
    if case != "truncated":
        size = 2 * width
        rows.append((VA + (width if case == "adjacent" else width // 2), "dest", number, 0))
    section = Sec(".data", bytes(size), SHF_WRITE | SHF_ALLOC, tuple(rows), VA)
    data = elf_file([section], [Sym("dest", 0)], 183, kind, wide=True)
    if case == "adjacent":
        image = parse_elf_image(data)
        assert image.fixups == tuple((va, site("R_AARCH64_" + name)) for va in (VA, VA + width))
        assert image.fixups_in(VA + width, width) == [site("R_AARCH64_" + name)]
        if name == "TLSDESC":
            with pytest.raises(FormatError, match="inside the field"):
                image.fixups_in(VA + 12, 4)
            with pytest.raises(FormatError, match="inside the field"):
                image.fixups_in(VA, 12)
    else:
        with pytest.raises(FormatError, match="invalid or overlapping relocation"):
            parse_elf_image(data)


@pytest.mark.parametrize("absolute", [False, True], ids=["internal", "absolute"])
@pytest.mark.parametrize("arch,kind,word,unlinked,thumb", [
    (ARM, AC, 0xEB000000, 0xEBFFFFFE, False),
    (THUMB, TC, 0xF802F000, 0xFFFEF7FF, True),
    (ARM, AC, 0xFA000000, 0xFAFFFFFE, True),
    (THUMB, TC, 0xE802F000, 0xEFFEF7FF, False),
], ids=["arm-bl", "thumb-bl", "arm-blx", "thumb-blx"])
@pytest.mark.parametrize("valid", [pytest.param(False, marks=pytest.mark.plant), True],
                         ids=["wrong-mode", "valid"])
def test_function_mode(absolute, arch, kind, word, unlinked, thumb, valid):
    mode = thumb if valid else not thumb
    tail = le(0xE12FFF1E if arch == ARM else 0xBF004770, 0x47704770 if mode else 0xE12FFF1E)
    raw = le(word) + (b"" if absolute else tail)
    syms = [Sym("entry", 1, VA + (arch == THUMB), True),
            Sym("dest", 0xFFF1 if absolute else 1, VA + 8 + mode, True)]
    image = parse_elf_image(elf_file([Sec(".text", raw, FLAGS, va=VA)], syms, 40, 2))
    obj = record(arch, le(unlinked) + raw[4:], [site(kind)])
    known = {"dest": [Place(VA + 8, 0)]}
    direct = image.slice_va(VA, len(raw), "entry")
    assert verify_slice(direct, obj, known_symbols=known).verified == valid
    linked = LinkedTarget(image).slice_for(obj, size=len(raw))
    assert verify_slice(linked, obj).verified == valid
    for target, symbols in ((direct, known), (linked, None)):
        replay = SliceRecord.from_json(target.to_json())
        assert replay.relocs[0].target_thumb is mode
        assert verify_slice(replay, obj, known_symbols=symbols).verified == valid
        if valid:
            switch = 0x11000000 if arch == ARM else 0x10000000
            other = le(word ^ switch) + raw[4:]
            assert not verify_slice(changed(replay, other), changed(obj, other),
                                    known_symbols=symbols).verified


def test_local_call_with_and_without_self_relocation():
    raw = le(0xEB000000, 0xE12FFF1E, 0xE12FFF1E)
    syms = [Sym("entry", 1, VA, True), Sym("dest", 1, VA + 8, True)]
    image = parse_elf_image(elf_file([Sec(".text", raw, FLAGS, va=VA)], syms, 40, 2))
    target = image.slice_va(VA, len(raw), "entry")
    assert verify_slice(target, record(ARM, raw, [])).verified
    exchanged = le(0xFA000000) + raw[4:]
    assert not verify_slice(changed(target, exchanged), record(ARM, exchanged, [])).verified
    local = replace(site(AC), target_kind="self", target_name="entry", addend=8)
    obj = record(ARM, le(0xEBFFFFFE) + raw[4:], [local])
    assert verify_slice(target, obj).verified
    assert not verify_slice(target, replace(obj, relocs=(replace(local, addend=4),))).verified


def _split_symbols(text, syms, section, value):
    """ELF32 with a named function in .dynsym and the caller in .symtab."""
    rows = bytes(16) + struct.pack("<IIIBBH", 1, value, 0, 0x12, 0, section)
    sections = [text, Sec(".dynsym", rows, 0), Sec(".dynstr", b"\0dest\0", 0)]
    data = bytearray(elf_file(sections, syms, 40, 2))
    dynsym = struct.unpack_from("<I", data, 32)[0] + 2 * 40
    struct.pack_into("<I", data, dynsym + 4, 11)  # SHT_DYNSYM
    struct.pack_into("<4I", data, dynsym + 24, 3, 1, 4, 16)  # link, info, alignment, entry size
    struct.pack_into("<I", data, dynsym + 40 + 4, 3)  # SHT_STRTAB
    return bytes(data)


@pytest.mark.parametrize("source", ["unnamed-abs", "dyn-internal", "dyn-abs"])
@pytest.mark.parametrize("arch,kind,word,unlinked", [
    (ARM, AC, 0xEB000000, 0xEBFFFFFE), (THUMB, TC, 0xF802F000, 0xFFFEF7FF),
], ids=["arm", "thumb"])
@pytest.mark.parametrize("path", ["direct", "linked", "direct-json", "linked-json"])
@pytest.mark.parametrize("case", [
    pytest.param("wrong", marks=pytest.mark.plant),
    pytest.param("conflict", marks=pytest.mark.plant), "valid",
])
def test_elf_mode_evidence(source, arch, kind, word, unlinked, path, case):
    thumb = arch == THUMB
    mode = thumb if case == "valid" else not thumb
    internal = source == "dyn-internal"
    section = 1 if internal else 0xFFF1
    raw = le(word)
    if internal:
        raw += le(0xBF004770 if thumb else 0xE12FFF1E, 0x47704770 if mode else 0xE12FFF1E)
    text = Sec(".text", raw, FLAGS, va=VA)
    syms = [Sym("entry", 1, VA + thumb, True)]
    if case == "conflict":
        syms.append(Sym("alias", section, VA + 8 + thumb, True))
    if source == "unnamed-abs":
        syms.append(Sym("", section, VA + 8 + mode, True, True))
        data = elf_file([text], syms, 40, 2)
    else:
        data = _split_symbols(text, syms, section, VA + 8 + mode)
    image = parse_elf_image(data)
    # Local BL needs no relocation. An absolute BL can prove its address without a name.
    obj = (record(arch, raw, []) if internal else
           record(arch, le(unlinked), [site(kind, name=f"0x{VA + 8:08X}")]))
    if path.startswith("direct"):
        target = image.slice_va(VA, len(raw), "entry")
    else:
        target = LinkedTarget(image).slice_for(obj, size=len(raw))
    if path.endswith("-json"):
        target = SliceRecord.from_json(target.to_json())
    assert verify_slice(target, obj).verified == (case == "valid")
    if case == "conflict":
        assert target.relocs[0].target_name == "ambiguous ARM mode"
    else:
        assert target.relocs[0].target_thumb is mode
