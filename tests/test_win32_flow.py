"""Synthetic Win32 translator cases with no game inputs."""
import capstone
import pytest

from matching.win32_flow import (
    forwarding_variants, member_chain, pushed_arguments, render_members,
    render_tail, saved_floors, virtual_tail,
)


def decode(code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(code), 0))


def test_receiver_chain():
    dispatch = virtual_tail(decode("8b 49 04 8b 51 00 ff 62 0c"))
    assert dispatch == ((4,), 3)
    src = render_tail(dispatch)
    assert src.count("virtual void pad") == 3
    assert "p + (4)" in src


@pytest.mark.parametrize("code", [
    "8b 01 ff 62 04", "8b 01 ff 60 03", "8b 01 ff 60 fc", "8b 01 ff 24 88",
    "8b 01 ff 50 04", "8b 41 04 ff 20", "8b 01 64 ff 20", "ff 20",
])
def test_refuse_non_virtual(code):
    assert virtual_tail(decode(code)) is None


def test_guard_target():
    code = "80 79 04 00 74 04 8b 01 ff 20 c3"
    assert "unsigned char" in next(forwarding_variants(decode(code)))
    assert not list(forwarding_variants(decode(code.replace("74 04", "74 03"))))


def test_forward_stack():
    assert len(list(forwarding_variants(decode("8b 4c 24 04 8b 01 ff 20")))) == 2


def test_live_slot():
    assert saved_floors(decode("56 ff 10 5e c3")) == {1: 4, 3: 4}
    assert saved_floors(decode("56 74 02 ff 10 5e c3")) == {}
    assert saved_floors(decode("56 ff 10 5f c3")) == {}


def test_arguments():
    seq = decode("56 6a 00 ff 10 ff 11 5e c3")
    assert pushed_arguments(seq, {}) == {3: 4, 5: 0}


def test_implicit_unwind():
    seq = decode("8d 4e 08 e8 00000000 8b ce e8 00000000")
    ch = member_chain(seq)
    assert ch == (True, ((0, 15), (8, 8)))
    src = render_members(ch)
    assert "Owner::~Owner()" in src and "gap1[7]" in src
    assert member_chain(decode("e8 00000000 e8 00000000")) is None
    assert member_chain(decode("ff 10 8b ce e8 00000000")) is None


@pytest.mark.parametrize("hexcode, words", [
    ("59 59 c3", 2), ("8b f0 59 c3", 1), ("83 c4 0c", 3), ("83 c4 03", 0),
    ("74 01 59", 0), ("50 59", 0), ("5e 59", 0), ("e8 00000000 59", 0),
])
def test_cleanup_boundary(hexcode, words):
    from matching.win32_flow import cleanup_words
    assert cleanup_words(decode(hexcode)) == words


def test_large_slot():
    source = render_tail(((), 1023))
    assert source.count("virtual void pad") == 1023
    assert len(source.splitlines()) < 400


def test_scoped_member_call():
    from matching.win32_flow import local_guard
    seq = decode("68 00100000 8d4c2408 e8 00000000 8d4e20 e8 00000000 "
                 "8d4c2404 8bf0 e8 00000000 c3")
    src, targets = local_guard(seq)
    assert "Guard g(&input)" in src and "space[32]" in src
    assert targets["?input@@3DA"] == 4096
    assert "?work@Child@@QAEHXZ" in targets
    assert local_guard(seq[1:]) is None
    assert local_guard(seq[:-1]) is None


def test_stack_reset_at_branch():
    seq = decode("6a 01 74 00 ff 10 c3")
    assert pushed_arguments(seq, {2: [4]}) == {4: 0}


@pytest.mark.parametrize("gap, accepted", [
    ("8d4900", True), ("8da424000000008d642400", True), ("8d4901", False),
    ("8bfe", False), ("8d49", False), ("90" * 16, False), ("eb038d4900", False),
])
def test_unreachable_alignment(gap, accepted):
    from matching.win32_flow import alignment_gap
    assert alignment_gap(bytes.fromhex(gap)) == accepted
