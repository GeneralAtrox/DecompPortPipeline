import pytest

from arch.mips_r5900 import constants, split_arm_address
from matching.ps2_arguments import discards_first_arg, saved_constant, unused_constants


def arms():
    # Taken arm starts at 6. Fallthrough builds its own address and skips to 8.
    return [0x10800005, 0x3c020012, 0x3c020013, 0x24420010,
            0x10000003, 0, 0x00031840, 0x2442ffff, 0x03e00008, 0]


def test_split_signed_low():
    pairs = [(p.high, p.low, p.value) for p in constants(arms())]
    assert pairs == [(8, 12, 0x130010), (4, 28, 0x11ffff)]


def test_call_delay_consumes_address():
    code = arms()
    code[6] = 0x0c000001
    assert split_arm_address(code, 1).value == 0x11ffff


@pytest.mark.parametrize("index,word", [
    (0, 0x50800005), (0, 0x1080000f), (2, 0x3c030013), (4, 0x10000002),
    (6, 0x00031040), (7, 0x2462ffff), (8, 0x1080fffd), (8, 0x1080fffc),
    (8, 0x00800008), (3, 0x10000004),
])
def test_invalid_path(index, word):
    code = arms()
    code[index] = word
    assert split_arm_address(code, 1) is None


def test_call_arguments_require_consensus():
    source = "void fno_1234(int);\nvoid me_X() { fno_1234(1); }"
    discard = [("lui", 4, 9)]
    read = [("daddu", 2, 4, 0), ("lui", 4, 9)]
    assert not list(unused_constants(source, lambda _: []))
    assert not list(unused_constants(source, lambda _: [discard, read]))
    assert set(unused_constants(source, lambda _: [discard])) == {
        "void fno_1234();\nvoid me_X() { fno_1234(); }"}
    assert not list(unused_constants(source.replace("(1)", "(other())"), lambda _: [discard]))


@pytest.mark.parametrize("op", [("sw", 4, 29, 0), ("lw", 4, 4, 0), ("jal", 100),
                                 ("or", 4, 0, 4), ("bne", 4, 2, 12)])
def test_live_or_unknown_argument(op):
    assert not discards_first_arg([op, ("lui", 4, 8)])


def test_unused_local():
    text = "int me_X(int a0) { int t1; return t1; }"
    code = [("addiu", 29, 29, -32), ("sq", 16, 29, 0), ("addiu", 16, 0, 9),
            ("lq", 16, 29, 0), ("addiu", 29, 29, 32), ("jr", 31), ("nop",)]
    assert "int local = 9;" in next(saved_constant(text, code))
    code[2] = ("addiu", 2, 0, 9)
    assert not list(saved_constant(text, code))
