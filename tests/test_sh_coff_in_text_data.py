"""Real Cygnus SH-COFF in-text objects, exact matching and orphan rejection."""

from dataclasses import replace

import pytest

from formats import FlatSpec
from formats.flat_image import parse_flat_image
from formats.sh_coff import parse_sh_coff_object
from matching.fast_verify import verify_slice
from matching.sh.fixtures import DATA_VA, TEXT_VA, Content, Reloc, words, write_coff
from matching.sh.link import link
from matching.sh.verify import OPCODE, UNMAPPED, ShFunction, ShTu, verify_sh_tu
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


def linked_case(unit, names=("first", "second", "last"), symbols=None):
    linked = link(unit, {".text": TEXT_VA}, symbols or {})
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
            if owner == "second" and offset > first + len(b"SAT_TEST"):
                assert report.codes == {UNMAPPED, OPCODE}, (offset, report.issues)
                assert {issue.va for issue in report.issues} == {TEXT_VA + (offset & ~1)}
                continue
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


def local_object(code, relocs, label, offset=16):
    raw = bytearray(write_coff(Content(code, {"start": 0, "local": offset}, relocs)))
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


def test_coff_long_relocation_requires_four_byte_placement():
    content = Content(words("000B 0009 0000 0000"), {"fn": 0}, (Reloc(4, "value", 0x12345678),))
    unit = parse_sh_coff_object(write_coff(content))
    made = unit.slice_symbol("fn")
    assert unit.sections[0].alignment == made.section_alignment == 4
    assert made.relocs[0].kind == "R_SH_IMM32"
    assert verify_slice(replace(made, linked=True, va=TEXT_VA), made).verified
    report = verify_slice(replace(made, linked=True, va=TEXT_VA + 2), made)
    assert not report.verified
    assert any("section alignment 4" in msg for msg in report.reloc_mismatches)


def assert_unmapped_function(source, hidden, public, symbols=None):
    unit = parse_sh_coff_object(build(source))
    symbol = unit.symbol(hidden)
    assert symbol.is_function
    spans = unit.text_data.get(symbol.section_index, ())
    assert all(not first <= symbol.offset < end for first, end in spans)
    image, tu = linked_case(unit, (public,), symbols)
    report = verify_sh_tu(unit, image, tu, symbols or {})
    assert any(issue.code == UNMAPPED and hidden in issue.text for issue in report.issues), report.issues
    return unit


@pytest.mark.parametrize("table", [False, True])
def test_reading_function_bytes_does_not_hide_code(table):
    source = "static int secret_fn(int x) { return x * 5 + 11; }\n"
    if table:
        source += "static int (*const tbl[1])(int) = { secret_fn };\n"
    source += "int reader_fn(int i) { return ((const unsigned char *)secret_fn)[i]; }\n"
    assert_unmapped_function(source, "secret_fn", "reader_fn")


def test_reading_noreturn_function_bytes_does_not_hide_code():
    assert_unmapped_function("""
        extern void fatal(int) __attribute__((noreturn));
        static void fatal_helper(int x) { fatal(x); }
        int reader(int i) { return ((const unsigned char *)fatal_helper)[i]; }
    """, "fatal_helper", "reader", {"fatal": TEXT_VA + 1024})


@pytest.mark.parametrize(("body", "is_code"), [
    ("002B 0009", True),                       # rte
    ("9001 8901 0009 0000 000B 0009", True),   # bt over a zero word literal to rts
    ("4F22 410B 0009 0009", True),             # save PR before jsr
    ("2FE6 410B 0009 0009", True),             # push r14 before jsr
    ("D101 410B 0009 0009 0000 0000", True),   # load the callee from a pool
    ("0009 410B 0009 0009", False),            # a call encoding alone is insufficient
])
def test_byte_read_preserves_supported_function_bodies(body, is_code):
    code = words("D102 6010 000B 0009 0009 0009 0000 0000 " + body)
    unit = local_object(code, (Reloc(12, ".text", 16),), b"_hidden")
    assert unit.symbol("hidden").is_function == is_code


def test_struct_array_callback_overrides_byte_read():
    unit = assert_unmapped_function("""
        static int secret_fn(int x) __asm__("_foo.1");
        static int secret_fn(int x) { return x * 5 + 11; }
        struct Ops { int tag; int (*fn)(int); };
        static const struct Ops ops[2] = {{1, secret_fn}, {2, secret_fn}};
        int reader(int i, int x) {
            return ops[i].fn(x) + ((const unsigned char *)secret_fn)[i];
        }
    """, "foo.1", "reader")
    assert not unit.symbol("ops").is_function
    image, tu = linked_case(unit, ("foo.1", "reader"))
    assert verify_sh_tu(unit, image, tu, {}).is_whole_file


def test_address_taken_static_callbacks_own_their_constants():
    unit = parse_sh_coff_object(build("""
        static const short step_lut[4] = {2, 4, 6, 8};
        static int actor_tick(int i) { return step_lut[i]; }
        static const char *actor_name(void) { return "PLAYER_ACTOR"; }
        int (*get_tick(void))(int) { return actor_tick; }
        const char *(*get_name(void))(void) { return actor_name; }
    """))
    assert not unit.symbol("step_lut").is_function
    assert unit.slice_symbol("actor_name").relocs[0].target_const_bytes.startswith(b"PLAYER_ACTOR\0")
    image, tu = linked_case(unit, ("actor_tick", "actor_name", "get_tick", "get_name"))
    report = verify_sh_tu(unit, image, tu, {})
    assert report.is_whole_file, report.issues


def test_indirect_call_across_conditional_branch():
    assert_unmapped_function("""
        static int unmapped(int y) __asm__("_foo.1");
        static int unmapped(int y) { return y * 5 + 11; }
        int outer(int x) {
            int (*fp)(int) = unmapped;
            if (x > 0) return fp(x);
            return 0;
        }
    """, "foo.1", "outer")


@pytest.mark.parametrize("branch", ["8900", "8B00", "8D00", "8F00", "A000"])
@pytest.mark.parametrize("call", ["420B", "422B", "0203"])
def test_call_on_taken_path_overrides_read(branch, call):
    # Read through r1, then take the branch to the call. A non-delayed fallthrough
    # clobbers r2, while the delayed forms copy r1 into r2 in the slot.
    copy, slot = ("6213", "E200") if branch in ("8900", "8B00") else ("0009", "6213")
    code = words(f"D104 6010 {copy} {branch} {slot} {call} 0009 000B 0009 0009 0000 0000 000B 0009")
    unit = local_object(code, (Reloc(20, ".text", 24),), b"_foo.1", 24)
    assert unit.symbol("foo.1").is_function
    assert not unit.text_data


@pytest.mark.parametrize("read", [
    "6210", "6215", "5211", "8411", "8511", "021D", "6013 024D", "6213",
    "312C 6010", "321C 6020", "3128 6010", "7104 6010",
])
def test_local_table_needs_a_load(read):
    # A copy alone is not a dereference.
    body = words(f"D102 {read} 000B 0009")
    code = body.ljust(12, b"\0") + words("0000 0000 1234 5678 1234 5678")
    unit = local_object(code, (Reloc(12, ".text", 16),), b"_tbl.1")
    assert unit.symbol("tbl.1").is_function == (read == "6213")
    assert bool(unit.text_data) == (read != "6213")


def test_called_table_entry_overrides_local_data_read():
    unit = assert_unmapped_function("""
        static int secret_fn(int x) __asm__("_foo.1");
        static int secret_fn(int x) { return x * 5 + 11; }
        static int (*const tbl[1])(int) = { secret_fn };
        int reader_fn(int i) { return tbl[i](i) + ((const unsigned char *)secret_fn)[i]; }
    """, "foo.1", "reader_fn")
    assert not unit.symbol("tbl").is_function
    image, tu = linked_case(unit, ("foo.1", "reader_fn"))
    assert verify_sh_tu(unit, image, tu, {}).verified


@pytest.mark.parametrize("replacement", [b"SAT_T_\0X", b"SAT_T\0XY", b"SAT_\0XYZ"])
def test_nonzero_bytes_after_string_are_unmapped(replacement):
    raw = build(SOURCE.replace("SAT_TEST", "SAT_T__"))
    assert raw.count(b"SAT_T__\0") == 1
    unit = parse_sh_coff_object(raw.replace(b"SAT_T__\0", replacement))
    image, tu = linked_case(unit)
    report = verify_sh_tu(unit, image, tu, {})
    assert report.codes == {UNMAPPED}, report.issues
    start = unit.sections[0].data.index(replacement)
    assert report.issues[0].va == TEXT_VA + start + ((replacement.index(0) + 1) & ~1)


@pytest.mark.parametrize(("source", "table", "reader", "size"), [
    ("""
        struct Pair { int a, b; };
        static const struct Pair lut[2] = {{1, 2}, {3, 4}};
        int read_b(int i) { return lut[i].b; }
    """, "lut", "read_b", 16),
    ("""
        struct Pair { int a, b; };
        static const struct Pair top_p = {11, 22};
        int read_top_b(int x) { return x + top_p.b; }
    """, "top_p", "read_top_b", 8),
    ("""
        static const short bad_lut[4] = {-16386, 5, 7, 9};
        int read_short(int i) { return bad_lut[i]; }
    """, "bad_lut", "read_short", 8),
    ("""
        static const int lut[4] = {1, 2, 3, 4};
        int read_half(int i) { const int *half = &lut[2]; return half[i]; }
    """, "lut", "read_half", 16),
])
def test_file_scope_constants(source, table, reader, size):
    unit = parse_sh_coff_object(build(source))
    assert not unit.symbol(table).is_function
    assert unit.text_data == {unit.sections[0].index: ((0, size),)}
    image, tu = linked_case(unit, (reader,))
    report = verify_sh_tu(unit, image, tu, {})
    assert report.is_whole_file, report.issues
    assert report.kinds["RODATA_IN_TEXT"] * 2 == size


def test_interior_address_does_not_split_table():
    unit = parse_sh_coff_object(build("""
        static const int lut[4] = {1, 2, 3, 4};
        const int *half = &lut[2];
        int read_lut(int i) { return lut[i]; }
        const int *get_half(void) { return &lut[2]; }
    """))
    assert unit.text_data == {unit.sections[0].index: ((0, 16),)}
    places = {".data": DATA_VA}
    linked = link(unit, {".text": TEXT_VA, **places}, {})
    text, data = linked.sections[".text"], linked.sections[".data"]
    assert data.data == (TEXT_VA + 8).to_bytes(4, "big")
    raw = text.data.ljust(DATA_VA - TEXT_VA, b"\0") + data.data
    image = parse_flat_image(raw, FlatSpec(TEXT_VA))
    functions = tuple(ShFunction(n, TEXT_VA + unit.symbol(n).offset) for n in ("read_lut", "get_half"))
    tu = ShTu(TEXT_VA, text.end, functions, places, data_size=4)
    report = verify_sh_tu(unit, image, tu, {"half": DATA_VA})
    assert report.is_whole_file, report.issues
    assert report.kinds["RODATA_IN_TEXT"] == 8


@pytest.mark.plant
def test_nested_function_trampoline_stays_unmapped():
    # GCC emits an unlabeled stack-trampoline template immediately after the nested function.
    raw = build("""
        int outer(int val) {
            int inner(int step) { return step * 5 + 11; }
            int (*volatile fp)(int) = inner;
            return fp(val);
        }
    """)
    unit = parse_sh_coff_object(raw)
    inner = next(s for s in unit.symbols if s.name.startswith("inner."))
    assert inner.is_function
    assert not any(a <= inner.offset < b for spans in unit.text_data.values() for a, b in spans)
    image, tu = linked_case(unit, ("outer",))
    report = verify_sh_tu(unit, image, tu, {})
    assert not report.verified and UNMAPPED in report.codes
