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
