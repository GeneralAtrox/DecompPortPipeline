"""Real Cygnus SH-COFF in-text objects, exact matching and orphan rejection."""

import pytest

from formats import FlatSpec
from formats.flat_image import parse_flat_image
from formats.sh_coff import parse_sh_coff_object
from matching.sh.fixtures import TEXT_VA, Content, Reloc, words, write_coff
from matching.sh.link import link
from matching.sh.verify import ShFunction, ShTu, UNMAPPED, verify_sh_tu
from tests.sh2_workspace import compiled

SOURCE = """
int first(int i) {
    static const short lut[5] = {3, 5, 7, 9, 11};
    return lut[i];
}
const char *second(void) { return "SAT_TEST"; }
int last(int x) { return x + 1; }
"""
FLAGS = ("-O1", "-m2")


def build(source):
    return compiled("gnu_sh_2.7_96q3", source, FLAGS).data


@pytest.fixture(scope="module")
def obj():
    return build(SOURCE)


def linked_case(unit, names=("first", "second", "last")):
    linked = link(unit, {".text": TEXT_VA}, {})
    assert not linked.errors
    text = linked.sections[".text"]
    functions = tuple(ShFunction(name, TEXT_VA + unit.symbol(name).offset) for name in names)
    tu = ShTu(TEXT_VA, text.end, functions)
    return parse_flat_image(text.data, FlatSpec(TEXT_VA)), tu


def test_real_const_and_stripped_string(obj):
    unit = parse_sh_coff_object(obj)
    assert unit.arch == "sh2_be"
    table, = (s for s in unit.symbols if s.name.startswith("lut."))
    assert not table.is_function
    assert not unit.slice_symbol(table.name).executable
    text = unit.sections[0]
    start = text.data.index(b"SAT_TEST\0")
    first = unit.slice_symbol("first")
    assert first.va + first.size == start
    assert first.relocs[0].target_const_bytes == text.data[table.offset:table.offset + table.size]
    second = unit.slice_symbol("second")
    assert second.relocs[0].target_const_bytes == text.data[start:second.va]
    image, tu = linked_case(unit)
    report = verify_sh_tu(unit, image, tu, {}, flags=FLAGS)
    assert report.is_whole_file, report.issues
    assert report.checked_bytes == text.size
    assert report.kinds["RODATA_IN_TEXT"] * 2 == table.size + second.va - start


def test_plant_sh_coff_in_text_const_corrupted_byte(obj):
    unit = parse_sh_coff_object(obj)
    image, tu = linked_case(unit)
    text = unit.sections[0]
    for (first, stop), owner in zip(unit.text_data[text.index], ("first", "second"), strict=True):
        for offset in range(first, stop):
            raw = bytearray(obj)
            raw[text.file_offset + offset] ^= 1
            report = verify_sh_tu(parse_sh_coff_object(bytes(raw)), image, tu, {})
            assert report.codes == {"ERR_SH_TEXT_MISMATCH"}, (offset, report.issues)
            assert report.issues[0].va == TEXT_VA + offset
            assert report.issues[0].functions == (owner,)


@pytest.mark.parametrize("extra", [bytes(4), b"JUNK", b"\0\x09" * 2])
def test_plant_sh_coff_orphan_in_text_bytes(extra):
    # Reserve four extra bytes with the compiler so all later symbols and fields move together.
    raw = build(SOURCE.replace("SAT_TEST", "SAT_TEST____"))
    start = raw.index(b"SAT_TEST____")
    raw = raw[:start + 8] + b"\0" * 4 + extra + raw[start + 16:]
    unit = parse_sh_coff_object(raw)
    image, tu = linked_case(unit)
    report = verify_sh_tu(unit, image, tu, {})
    assert report.codes == {UNMAPPED}, report.issues
    assert report.issues[0].va == TEXT_VA + unit.symbol("second").offset - 4


def test_file_scope_indexed_table():
    source = SOURCE.replace("int first(int i) {", "").replace("return lut", "int first(int i) { return lut")
    unit = parse_sh_coff_object(build(source))
    assert not unit.symbol("lut").is_function
    image, tu = linked_case(unit)
    assert verify_sh_tu(unit, image, tu, {}).verified


def test_address_taken_function_is_still_code():
    unit = parse_sh_coff_object(build("""
        static int callback(int i) { return i + 2; }
        int (*get(void))(int) { return callback; }
    """))
    assert unit.symbol("callback").is_function
    assert not unit.text_data
    image, tu = linked_case(unit, ("get",))
    assert UNMAPPED in verify_sh_tu(unit, image, tu, {}).codes


def local_object(code, relocs, label):
    raw = bytearray(write_coff(Content(code, {"start": 0, "local": 16}, relocs)))
    at = raw.index(b"_local\0\0")
    raw[at:at + 8] = label.ljust(8, b"\0")
    raw[at + 16] = 3  # C_STAT
    return parse_sh_coff_object(bytes(raw))


@pytest.mark.parametrize(("body", "relocs"), [
    ("B006 0009 000B 0009 0000 0000 0000 0000", ()),
    ("D102 410B 0009 000B 0009 0009 0000 0000", (Reloc(12, ".text", 16),)),
])
def test_direct_and_indirect_calls_override_local_spelling(body, relocs):
    unit = local_object(words(body + " 000B 0009"), relocs, b"_func.4")
    assert unit.symbol("func.4").is_function
    assert not unit.text_data
    image, tu = linked_case(unit, ("start",))
    assert UNMAPPED in verify_sh_tu(unit, image, tu, {}).codes


def test_retained_lc_label_needs_reachable_load():
    for load in ("D002", "0009"):
        code = words(load + " 000B 0009 0009 0009 0009 0000 0000") + b"XYZ\0"
        unit = local_object(code, (Reloc(12, ".text", 16),), b"LC0")
        image, tu = linked_case(unit, ("start",))
        report = verify_sh_tu(unit, image, tu, {})
        if load == "D002":
            assert report.verified, report.issues
            assert unit.slice_symbol("start").size == 16
        else:
            assert report.codes == {UNMAPPED}
