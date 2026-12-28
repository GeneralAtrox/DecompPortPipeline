"""Synthetic x86 bodies only."""
from types import SimpleNamespace

import capstone
import pytest

from matching.win32_args import caller_discard, entry_reads, register_pair


def reads(code):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    decoder.detail = True
    return entry_reads(decoder.disasm(bytes.fromhex(code), 0))


def test_two_registers_and_one_word():
    live = reads("56 8b f2 8b 01 5e c2 04 00")
    assert live == {"edx": 1, "ecx": 3}
    pair = register_pair(live, [4, 4], complete=True)
    assert pair.arguments(str.upper, ["slot"]) == ["ECX", "EDX", "slot"]
    with pytest.raises(ValueError):
        pair.arguments(str.upper, [])
    assert register_pair(live, [0], complete=True).stack_bytes == 0


@pytest.mark.parametrize("prefix", ["33 d2", "2b d2", "8b 11", "e8 00 00 00 00", "74 02"])
def test_kill_or_block_end(prefix):
    assert "edx" not in reads(prefix + " 8b c2 c3")


@pytest.mark.parametrize("pops", [[], [0, 4], [2], [-4], [132]])
def test_bad_returns(pops):
    assert register_pair(["ecx", "edx"], pops, complete=True) is None


def test_ambiguous_inputs():
    assert register_pair(["ecx", "edx"], [4], complete=False) is None
    assert register_pair(["edx"], [4], complete=True) is None
    assert register_pair(["ecx", "edx", "eax"], [4], complete=True) is None
    assert reads("51 8b c2 c3") == {"edx": 1}


def test_single_discard():
    pop = SimpleNamespace(mnemonic="pop", op_str="ecx")
    assert caller_discard((False, 0), 1, pop)
    for sig in (None, (True, 0), (False, 4)):
        assert not caller_discard(sig, 1, pop)
    assert not caller_discard((False, 0), 2, pop)
    assert not caller_discard((False, 0), 1, None)
    pop.op_str = "esi"
    assert not caller_discard((False, 0), 1, pop)
