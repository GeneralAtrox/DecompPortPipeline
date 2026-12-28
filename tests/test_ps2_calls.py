from matching.ps2_calls import direct_retargets, narrow_calls, trim_external_padding


def test_narrow_only_scalar_arguments():
    source = """long long fn2_1000(long long, unsigned long long, long long *);
struct S { long long m0; };
int me_X(long long a) { return 0; }
"""
    variants = list(narrow_calls(source))
    assert len(variants) == 3
    assert variants[0].startswith("long long fn2_1000(int, int, long long *);")
    assert all(v.splitlines()[1:] == source.splitlines()[1:] for v in variants)
    assert "fn2_1000(int, unsigned long long," in variants[1]
    assert "fn2_1000(long long, int," in variants[2]
    assert not list(narrow_calls("void fn_f00(long long *);"))


def test_retarget_rejects_opcode_change_and_ambiguous_calls():
    first, second = 0x0c000100, 0x0c000200
    assert direct_retargets([first, 0, first], [second, 0, second]) == {0x400: 0x800}
    assert direct_retargets([first, first], [second, first]) is None
    assert direct_retargets([first], [second ^ 0x04000000]) is None
    assert direct_retargets([first, 1], [second, 0]) is None
    assert direct_retargets([first], [first, 0]) is None


def test_trim_only_synthetic_tail():
    scalar = "extern struct { short m0; char tail[64]; } D1_1234;"
    pointer = "extern struct { struct Node *m0; char tail[64]; } D2_1000;"
    for line in (scalar, pointer):
        assert trim_external_padding(line) == line.replace(" char tail[64];", "")
    for line in (scalar.replace("64", "16"), scalar.replace("D1_1234", "named"),
                 scalar.replace("short m0;", "short m0; short m2;")):
        assert trim_external_padding(line) == line


def test_wide_result_requires_nearby_return_register_use():
    from matching.ps2_calls import widened_results

    src = "int fn2_1000(void *);\nunsigned int fn_2000(int);\nint me_X(int);"
    call = [("jal", 4096), ("nop",)]
    shift = ("dsll32", 4, 2, 0)
    assert list(widened_results(src, call + [shift])) == ["long long " + src[4:]]
    assert not list(widened_results(src, call + [("dsll32", 4, 5, 0)]))
    assert not list(widened_results(src, call + [("jr", 31), shift]))
    assert not list(widened_results(src, [call[0], shift]))
    both = list(widened_results(src, call + [shift, ("jal", 8192), ("nop",), shift]))
    assert len(both) == 3 and "unsigned long long fn_2000(int)" in both[0]


def test_ordered_fields_preserve_function_result_and_pads():
    from matching.ps2_calls import ordered_accesses

    src = ("struct S_a0 { int m0; float m4; char pad8[8]; unsigned short m10; };\n"
           "int me_X(struct S_a0 *a0) { return a0->m0; }")
    variants = list(ordered_accesses(src))
    assert len(variants) == 4
    assert all("int me_X(" in z and "volatile int me_X" not in z for z in variants)
    assert any("volatile unsigned short m10;" in z for z in variants)
    assert any("volatile struct S_a0 *a0" in z for z in variants)
    assert all("volatile char pad" not in z for z in variants)


def test_unsigned_store_only_changes_selected_field():
    from matching.ps2_calls import unsigned_half_stores

    text = """struct S { short m0; short m2; };
extern struct { char tail[64]; } D_1000;
void me_X(struct S *a0) {
  a0->m0 = 65535;
  read(&D_1000);
}
"""
    code = [("ori", 3, 0, 65535), ("sh", 3, 4, 0)]
    basic, array = unsigned_half_stores(text, code)
    assert "unsigned short m0; short m2;" in basic
    assert "extern char D_1000[];" in array
    assert len(list(unsigned_half_stores(text.replace("&D_1000", "D_1000.tail"), code))) == 1
    assert not list(unsigned_half_stores(text, [code[0], ("sh", 2, 4, 0)]))
    assert not list(unsigned_half_stores(basic, code))
