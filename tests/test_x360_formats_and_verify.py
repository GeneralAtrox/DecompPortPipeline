"""Xbox 360 objects, programs and unwind records, the byte-exact check, its faults, lint and probe."""
from __future__ import annotations

import dataclasses
import json
import struct

import pytest

import dp
from arch import get_adapter
from arch.ppc_vmx128 import decode_vector, is_vector, is_vmx128
from compilers.catalogue import CATALOGUE
from compilers.x360.drivers import check_flags, find_compiler, installed_compilers, staged, x360_compiler_ids
from compilers.x360.matrix import Anchor, disagreements, flag_sets, run_matrix
from compilers.x360.probe import add_flags, probe_program, read_anchor_file, report_text
from compilers.x360.stand_ins import stand_in_object
from formats import FormatError, LtcgObjectError, load_binary
from formats.coff_object import parse_coff_object
from formats.coff_ppc import LTCG_MAGIC, REFHI, REFLO, REFLO_DS, REL24, halves, split_address
from formats.xenon_pdata import MILLICODE_COUNT, MILLICODE_NAMES, PdataEntry, decode_info, encode_info, parse_pdata
from formats.xenon_pe import LOAD_BASE, parse_xenon_pe, read_overlays
from matching.reloc_compare import RelocComparer, normal_kind
from matching.x360.binding import KnownNames
from matching.x360.code_map import CODE, TABLE, map_code
from matching.x360.flow import upper_halves, written_registers
from matching.x360.plants import CONTROLS, FAULTS, run_x360_plants, stale_base
from matching.x360.programs import SCALAR_NAME, build_programs
from matching.x360.source import check_source, extra_functions
from matching.x360.unit import ObjectCode
from matching.x360.verify import verify_function
from projects.x360.lint import DUPLICATE_TYPE, FORCED, PLACEHOLDER, lint_x360

TEXT, DATA = 0x60000020, 0xC0000040
BLR = 0x4E800020


def coff(sections, symbols) -> bytes:
    """A small object. `sections` are (name, contents, flags, [(offset, symbol, type)]), `symbols`
    are (name, value, section, type, storage)."""
    at, head, body = 20 + 40 * len(sections), b"", b""
    for name, content, flags, relocs in sections:
        rows = b"".join(struct.pack("<IIH", *row) for row in relocs)
        raw = at + len(body)
        head += struct.pack("<8s6I2HI", name.encode(), 0, 0, len(content), raw, raw + len(content), 0, len(relocs), 0, flags)
        body += content + rows
    table, strings = b"", bytearray(4)
    for name, value, section, kind, storage in symbols:
        table += struct.pack("<IIIhHBB", 0, len(strings), value, section, kind, storage, 0)
        strings += name.encode() + b"\0"
    struct.pack_into("<I", strings, 0, len(strings))
    header = struct.pack("<HHIIIHH", 0x01F2, len(sections), 0, at + len(body), len(symbols), 0, 0)
    return header + head + body + table + bytes(strings)


def words(*values: int) -> bytes:
    return struct.pack(f">{len(values)}I", *values)


# lis r11, sym; lwa r11, sym(r11); bl callee; blr
SPLIT = words(0x3D600000, 0xE96B0002, 0x4BFFFFF9, BLR)
SPLIT_RELOCS = [(0, 1, 16), (0, 0, 18), (4, 1, 17), (4, 0, 18), (8, 2, 6)]
SPLIT_SYMBOLS = [("f", 0, 1, 0x20, 2), ("value", 0, 0, 0, 2), ("callee", 0, 0, 0x20, 2)]


def split_object(relocs=SPLIT_RELOCS, code=SPLIT) -> bytes:
    return coff([(".text", code, TEXT, relocs)], SPLIT_SYMBOLS)


def test_split_addresses_take_their_pair_and_branches_lose_their_bias():
    unit = parse_coff_object(split_object(), "", "")
    assert (unit.arch, unit.endianness) == ("ppc_xenon_be", "big")
    sites = [(s.offset, s.kind, s.target_name, s.addend) for s in unit.relocs_by_section[1]]
    assert sites == [(0, REFHI, "value", 0), (4, REFLO_DS, "value", 0), (8, REL24, "callee", 0)]


def test_a_displacement_beyond_a_half_is_put_together_from_field_and_pair():
    high, low = halves(0x18004)
    code = words(0x3D600000 | high, 0x816B0000 | low, 0x4BFFFFF9, BLR)
    relocs = [(0, 1, 16), (0, low, 18), (4, 1, 17), (4, high, 18), (8, 2, 6)]
    sites = parse_coff_object(split_object(relocs, code), "", "").relocs_by_section[1]
    assert [(s.kind, s.addend) for s in sites[:2]] == [(REFHI, 0x18004), (REFLO, 0x18004)]
    assert split_address(high, low) == 0x18004 and high == 2  # the lower half is negative


@pytest.mark.parametrize("relocs", [SPLIT_RELOCS[:1] + SPLIT_RELOCS[2:], SPLIT_RELOCS[1:], [(0, 1, 0x210)]])
def test_damaged_relocations_are_refused(relocs):
    with pytest.raises(FormatError):
        parse_coff_object(split_object(relocs), "", "")


def test_addresses_in_data_are_big_endian_and_the_build_stamp_is_left_out():
    data = coff(
        [(".text", words(BLR), TEXT, []), (".data", words(0x14, 7), DATA, [(0, 1, 2)]), (".XBLD$W", b"C1", 0x40000040, [])],
        [("f", 0, 1, 0x20, 2), ("table", 0, 2, 0, 2)],
    )
    unit = parse_coff_object(data, "", "")
    assert [site.addend for site in unit.relocs_by_section[2]] == [0x14]
    assert ".XBLD$W" not in {section.name for section in unit.sections}


def test_an_object_of_intermediate_language_is_refused_by_name(tmp_path):
    path = tmp_path / "unit.obj"
    path.write_bytes(LTCG_MAGIC + bytes(20) + struct.pack("<I", 4) + bytes(4))
    from formats import load_object

    with pytest.raises(LtcgObjectError, match="link /LTCG"):
        load_object(path)


def test_ds_forms_keep_the_bits_that_choose_the_instruction():
    adapter = get_adapter("ppc_xenon_be")
    assert adapter.reloc_field(REFLO_DS, 4) != adapter.reloc_field(REFLO, 4)
    start, mask = adapter.reloc_field(REFLO_DS, 4)
    assert not mask[-1] & 3 and start + len(mask) == 8


def test_vmx128_registers_are_read_from_both_places():
    # vmulfp128 v66, v64, v65 and the same with a target of v2
    high = 5 << 26 | 2 << 21 | 1 << 11 | 0x90 | 2 << 2 | 1 << 10 | 2
    assert decode_vector(high) == ("vmulfp128", "v66, v64, v65")
    assert decode_vector(high ^ 8) == ("vmulfp128", "v2, v64, v65")
    assert is_vmx128(high) and is_vector(high) and not is_vector(BLR)
    views = get_adapter("ppc_xenon_be").disasm(words(high, BLR))
    assert [view.mnemonic for view in views] == ["vmulfp128", "blr"]


def test_unwind_records_survive_a_round_trip_and_damage_is_refused():
    entry = PdataEntry(0x82010000, 12, 216, True, True)
    assert decode_info(entry.begin_va, encode_info(entry)) == entry
    table = parse_pdata(words(0x82010000, encode_info(entry), 0, 0))
    assert table.at(0x82010000) == entry and table.covering(0x82010010) == entry
    assert table.covering(entry.end_va) is None
    for damaged in (words(0x82010008, 1, 0x82010000, 1), words(0, 0, 0x82010000, 1), words(0x82010002, 1)):
        with pytest.raises(FormatError):
            parse_pdata(damaged)


def test_stand_ins_define_the_real_save_routines():
    unit = parse_coff_object(stand_in_object(MILLICODE_NAMES, ["value"]), "", "")
    names = {symbol.name for symbol in unit.symbols if symbol.is_function}
    assert names >= MILLICODE_NAMES and len(MILLICODE_NAMES) == MILLICODE_COUNT == 236


def test_halves_are_followed_through_branches_copies_and_the_stack():
    code = (
        0x3D600001,  # 0: lis r11, 1
        0x91610050,  # 1: stw r11, 0x50(r1)
        0x41820008,  # 2: beq 4
        0x3D600002,  # 3: lis r11, 2
        0x7D635B78,  # 4: mr r3, r11
        0x38630010,  # 5: addi r3, r3, 0x10
        0x81410050,  # 6: lwz r10, 0x50(r1)
        0x394A0020,  # 7: addi r10, r10, 0x20
        0x39290030,  # 8: addi r9, r9, 0x30
        BLR,
    )
    found = upper_halves(code, [True] * len(code), (0, 3), {5: 3, 7: 10, 8: 9}, [0], {})
    assert found == {5: {0, 3}, 7: {0}, 8: frozenset()}
    assert 3 in written_registers(0x48000001) and 31 not in written_registers(0x48000001)


def test_a_table_inside_the_code_is_no_code():
    va = LOAD_BASE + 0x10000
    code = words(
        0x28030002, 0x41810030,  # cmplwi cr0, r3, 2; bgt +0x30
        0x3D608201, 0x396B0020,  # lis, addi r11: the table
        0x5460103A, 0x7C0B002E,  # slwi r0, r3, 2; lwzx r0, r11, r0
        0x7C0903A6, 0x4E800420,  # mtctr r0; bctr
        va + 0x2C, va + 0x30, va + 0x34,
        0x38600001, 0x38600002, BLR,
    )  # fmt: skip
    found = map_code(lambda at, size: code[at - va : at - va + size], va, len(code))
    (table,) = found.tables
    assert table.targets == (va + 0x2C, va + 0x30, va + 0x34)
    assert found.offsets(TABLE) == [0x20, 0x24, 0x28] and len(found.offsets(CODE)) == 11


@pytest.fixture(scope="module")
def programs():
    return build_programs()


@pytest.fixture(scope="module")
def plants(programs):
    return run_x360_plants(programs)


def test_every_planted_fault_is_refused_for_the_right_reason(plants):
    assert plants.report.planted == len(FAULTS) == 69
    assert not plants.report.survived, plants.as_json()
    for outcomes in plants.faults.values():
        assert outcomes and all(outcome.refused for outcome in outcomes)


def test_every_correct_program_is_accepted(plants):
    assert plants.controls.keys() == CONTROLS.keys()
    assert set(plants.controls.values()) == {"MATCH_EXACT", "MATCH_LTCG_HARNESS"}, plants.controls


def test_the_old_image_base_is_not_believed(programs):
    dll = programs["C01"].linked.dll
    image = parse_xenon_pe(stale_base(dll))
    assert (image.header_base, image.effective_image_base) == (0x00400000, LOAD_BASE)
    assert len(image.millicode) == 236 and image.pdata.begins == parse_xenon_pe(dll).pdata.begins
    with pytest.raises(FormatError):
        parse_xenon_pe(stale_base(dll), image_base=0x00400000)


@pytest.mark.parametrize("control", ["C01", "C02", "C03"])
def test_no_changed_word_of_the_original_passes(programs, control):
    program = programs[control]
    request, code = program.request, ObjectCode(parse_coff_object(program.candidate, "", ""))
    function, image = code.function(request.name), request.image
    text = image.section_at(request.va)
    others = [section for section in image.sections if section is not text]
    for offset in range(0, len(function.code), 4):
        data = bytearray(text.data)
        data[request.va - text.va - function.entry + offset + offset // 4 % 4] ^= 1 << offset // 4 % 7
        changed = dataclasses.replace(text, data=bytes(data))
        damaged = dataclasses.replace(image, sections=(changed, *others))
        known = KnownNames(damaged, request.known)
        verdict = verify_function(code, request.name, damaged, request.va, request.size, known)
        assert not verdict.accepted, hex(offset)


def test_names_without_proof_are_told(programs):
    program = programs["C01"]
    code = ObjectCode(parse_coff_object(program.candidate, "", ""))
    request = program.request
    verdict = verify_function(code, request.name, request.image, request.va, request.size)
    assert verdict.accepted and {"measure", "?g_total@@3HA"} <= verdict.unproven.keys()
    wrong = verify_function(code, request.name, request.image, request.va, request.size + 4)
    assert wrong.kinds == {"insn_mismatch"}


def test_header_and_compiler_made_functions_are_no_extras(programs):
    program = programs["C02"]
    unit = parse_coff_object(program.candidate, "", "")
    assert not extra_functions(unit, program.request.name, KnownNames(program.request.image))


def test_lint_allows_period_vectors_only_where_the_original_has_them():
    source = "void blend(float* out)\n{\n    __stvx(__vaddfp(__lvx(out, 0), __lvx(out, 16)), out, 0);\n}\n"
    vector = (5 << 26 | 0x10, 0x7C0000CE, BLR)  # vaddfp128, lvx
    assert lint_x360(source, "a.cpp", {}, vector, "?blend@@YAXPAM@Z").passed
    scalar = lint_x360(source, "a.cpp", {}, (BLR,), "?blend@@YAXPAM@Z")
    assert {ban.rule for ban in scalar.bans} == {FORCED}
    assert lint_x360(source, "a.cpp", {}, (BLR,), "?other@@YAXXZ").bans  # no body to excuse it
    both = source + "int other() { return 1; }\n"
    assert lint_x360(both, "a.cpp", {}, (BLR,), "?other@@YAHXZ").passed


def test_lint_knows_types_of_headers_and_placeholders():
    header = {"types.h": "struct Vec3 { float x, y, z; };\ntypedef struct { int a; } Pair;\n"}
    found = lint_x360('#include "types.h"\nclass Vec3 { float x; };\nenum Other { A };\n', "a.cpp", header, (BLR,))
    assert [ban.rule for ban in found.bans] == [DUPLICATE_TYPE]
    names = lint_x360("int sub_82123456();\nint get(Thing* t) { return t->field_0x10; }\n", "a.cpp", {}, (BLR,))
    assert PLACEHOLDER in {ban.rule for ban in names.bans}


def test_vector_literals_are_known_by_their_content():
    assert normal_kind("IMAGE_REL_PPC_REL24") == normal_kind("R_PPC_REL24")
    from matching.reloc_compare import _may_be_literal

    assert _may_be_literal("__vmx@3f8000003f8000003f8000003f800000") and RelocComparer


def test_compilers_and_flags():
    ids = x360_compiler_ids()
    assert len(ids) == 7 and {CATALOGUE[name].family for name in ids} == {"msvc_xenon"}
    found, missing = installed_compilers()
    assert {compiler.compiler_id for compiler in found} | missing.keys() == set(ids)
    check_flags(["/O2", "/Gy", "/fp:fast", "/QVMX128"])
    for flag in ("/Zi", "/ZI", "/Fdout.pdb", "/FoC:x", "@file", "/link"):
        with pytest.raises(ValueError):
            check_flags([flag])
    with pytest.raises(ValueError):
        find_compiler("x360_1400_2110", xdk="1.2.3")


def test_overlays_are_merged_and_a_name_with_two_addresses_is_dropped(tmp_path):
    (tmp_path / "names.json").write_text(json.dumps({"0x82010000": {"size": 8, "public": ["?a@@YAXXZ"]}}))
    (tmp_path / "vtables.json").write_text(json.dumps([{"class": "Crowd", "table": "0x82000400"}]))
    (tmp_path / "plain.json").write_text(json.dumps({"?a@@YAXXZ": "0x82010008", "g": "0x82020000"}))
    found = read_overlays(sorted(tmp_path.glob("*.json")))
    assert found.names == {"??_7Crowd@@6B@": 0x82000400, "g": 0x82020000}
    assert found.functions == {0x82010000: 8}


def test_habits_rule_flags_out():
    game = {"nops": 0.0, "fused_floats": 0.2, "smallest_address_table": 10, "address_tables": 35}
    assert disagreements(game, {"nops": 0.0, "fused_floats": 0.3, "smallest_address_table": 10}) == ()
    other = {"nops": 0.02, "fused_floats": 0.0, "smallest_address_table": 4}
    assert disagreements(game, other) == ("nops", "fused_floats", "smallest_address_table")
    for quick in (True, False):
        sets = flag_sets(quick)
        assert len(sets) == len(set(sets)) and any("/GL" in flags for flags in sets)


@pytest.mark.parametrize(("control", "flags"), [("C01", ("/O2", "/Gy")), ("C04", ("/O2", "/GL"))])
def test_the_matrix_finds_the_flags_of_a_known_function(programs, monkeypatch, control, flags):
    from compilers.x360 import matrix as x360_matrix

    tried = [("/O1", "/fp:fast"), ("/O2", "/Gy"), ("/O2", "/GL")]
    monkeypatch.setattr(x360_matrix, "flag_sets", lambda quick: tried)
    program = programs[control]
    request = program.request
    anchor = Anchor(request.name, request.va, request.size, request.source, request.headers)
    results = run_matrix(request.image, {}, [program.compiler], [anchor], request.known)
    assert {result.flags for result in results if result.matched} == {flags}
    assert results[-1].flags == ("/O1", "/fp:fast") and SCALAR_NAME in results[-1].missed


def test_probe_reads_a_program_and_names_missing_compilers(programs, tmp_path):
    program = programs["C03"]
    path = tmp_path / "image.bin"
    path.write_bytes(stale_base(program.linked.dll))
    image = load_binary(path)
    document = probe_program(path.read_bytes(), image, "image", [(program.request.va, 0)])
    (target,) = document["targets"]
    assert (target["size"], target["tables"], target["undecoded"]) == (program.request.size, 1, 0)
    assert document["unwind"]["save_labels"] == 236
    add_flags(document, [], {"x360_1400_1863": "not installed"})
    assert "Compiler probe: image" in report_text(document)
    batch = tmp_path / "batch.json"
    batch.write_text(json.dumps({"games": {"one": {"targets": [{"address": hex(program.request.va)}]}}}))
    assert read_anchor_file(batch, "one") == ([(program.request.va, 0)], [])
    with pytest.raises(ValueError, match="--game"):
        read_anchor_file(batch)


def test_command_line(programs, tmp_path, capsys):
    program = programs["C01"]
    request = program.request
    (tmp_path / "image.bin").write_bytes(program.linked.dll)
    (tmp_path / "unit.cpp").write_text(request.source)
    (tmp_path / "include").mkdir()
    (tmp_path / "include/crowd.h").write_text(request.headers["crowd.h"])
    (tmp_path / "names.json").write_text(json.dumps(program.names))
    common = ["x360-verify", "--pe", str(tmp_path / "image.bin"), "--va", hex(request.va), "--source",
              str(tmp_path / "unit.cpp"), "--include", str(tmp_path / "include"), "--symbols",
              str(tmp_path / "names.json"), "--json"]  # fmt: skip
    assert dp.main([*common, "--compiler", "x360_1400_2110"]) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "MATCH_EXACT"
    assert dp.main([*common, "--compiler", "x360_1400_2110", "--flags", "/O1"]) == 1
    assert json.loads(capsys.readouterr().out)["verdict"] == "MISMATCH"
    assert dp.main([*common, "--compiler", "x360_1400_1863"]) == 2
    out = tmp_path / "probe"
    assert dp.main(["x360-probe", "--xex-or-pe", str(tmp_path / "image.bin"), "--static", "--out-dir", str(out)]) == 0
    assert {path.name for path in out.iterdir()} == {"COMPILER_PROBE.md", "probe_report.json"}


def test_a_source_that_the_lint_refuses_is_not_compiled(programs):
    program = programs["C01"]
    request = dataclasses.replace(program.request, source=program.request.source + "\nvoid f() { __asm { nop } }\n")
    with staged(program.compiler) as stage:
        verdict = check_source(stage, request)
        assert verdict.verdict == "LINT_REFUSED" and not list(stage.folder.glob("unit.*"))


@pytest.mark.plant
@pytest.mark.parametrize("size", [0, 5, 0xffffffff])
def test_anonymous_coff_bounds(size):
    from compilers.x360.drivers import Compiled
    from formats.base import FormatError

    def made(n):
        return Compiled(LTCG_MAGIC + bytes(20) + struct.pack("<I", n) + bytes(4), "", ())

    valid = made(4)
    assert valid.is_ltcg and made(1).is_ltcg
    assert dataclasses.replace(valid, data=valid.data[:4] + b"\x02\x00" + valid.data[6:]).is_ltcg
    for bad in (made(size), dataclasses.replace(valid, data=valid.data[:31]),
                dataclasses.replace(valid, data=valid.data[:6] + b"xx" + valid.data[8:])):
        assert not bad.is_ltcg
        with pytest.raises(FormatError, match="SizeOfData"):
            bad.unit()
