"""Synthetic Win32 stack and loop recovery tests."""
import capstone
import pytest

from matching.win32_stack import (
    deferred_words, fixed_allocation, loop_entry, receiver_argument, stack_bound, stack_field,
)


def decode(code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(code), 0))


def test_subword_storage():
    item = stack_field(-1, 1)
    assert item.base == -4 and item.displacement == 3
    assert item.render("s1") == "*((B*)&s1 + 3)"
    assert stack_field(-1, 4, True).render("s1", True) == "(U)((B*)&s1 + 3)"
    assert stack_field(10, 2).render("a2") == "*(H*)((B*)&a2 + 2)"
    assert stack_field(-8, 4).render("s2") == "s2"
    assert stack_field(4, 1).render("a1") == "*(B*)&a1"


@pytest.mark.parametrize("off,size", [(0, 4), (3, 1), (-1, 2), (6, 4), (4, 8)])
def test_unsupported_or_overlapping_return_address(off, size):
    assert stack_field(off, size) is None


def test_stack_bound_and_allocation():
    seq = decode("8b 44 24 04 81 ec 00 08 00 00 50 50 c3")
    assert fixed_allocation(seq) == 2048
    assert stack_bound(seq) == 2056
    assert fixed_allocation(decode("55 83 ec 20")) == 0
    assert fixed_allocation(decode("2b e0")) == 0
    assert fixed_allocation(decode("83 ec 05")) == 0


def test_receiver_push_consumed():
    seq = decode("51 ff 15 10 20 30 40 c3")
    assert receiver_argument(seq, 0, {0: 0, 1: 4, 7: 0})
    assert not receiver_argument(seq, 0, {0: 0, 1: 4, 7: 4})
    assert not receiver_argument(seq, 0, {0: 0, 1: 4})


def test_loop_registers_exclude_call_clobbers_and_entry_bypass():
    seq = decode("eb 01 90 ff d0 75 fb c3")
    edges = {0: [3], 2: [3], 3: [5], 5: [2, 7], 7: []}
    before = {"eax", "esi", "ebx", "ecx", "xmm1"}
    assert loop_entry(seq, edges, 1, before) == {"esi", "ebx"}
    assert loop_entry(seq, edges | {7: [3]}, 1, before) is None
    assert loop_entry(seq, edges | {5: [7]}, 1, before) is None
    assert loop_entry(seq, edges, 0, before) is None


def test_deferred_pushes_need_balanced_outer_call():
    seq = decode("8b cf 50 ff 10 c3")
    depth = {0: 16, 2: 16, 3: 20, 5: 8}
    assert deferred_words(seq, depth, 2, set()) == 2
    assert deferred_words(seq, depth, 2, {2}) == 0
    assert deferred_words(seq, depth, 1, set()) == 0
    assert deferred_words(seq, depth | {5: 16}, 2, set()) == 0
    assert deferred_words(seq, depth | {2: 12}, 2, set()) == 0
