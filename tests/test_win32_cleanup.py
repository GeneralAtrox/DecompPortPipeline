"""Synthetic Win32 cleanup inference and source checks."""
import pytest
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_cleanup import Cleanup, DELETE, FINISH, identify


def decode(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(code), 0x1000))


def test_scheduled_receiver_and_tail():
    code = ("56 8bf1 8b4628 57 33ff 3bc7 7409 50 e800000000 83c404 "
            "8d4e18 897e28 897e2c 897e30 e800000000 5f 8bce 5e e900000000")
    seq = decode(code)
    release = seq[8].address + 5
    model, targets, tails = identify(seq, release)
    assert model.actions == (("vec", 40), ("member", 24), ("finish", 0))
    assert targets[DELETE] == release and tails == (FINISH,)
    assert targets[FINISH] == seq[-1].address + 5
    assert targets["?clean@Member@@QAEXXZ"] == seq[14].address + 5
    src = model.source()
    assert src.index("f40.clear();") < src.index("f24.clean();") < src.index("finish();", src.index("Self::run"))
    assert identify(seq, release+4) is None
    assert identify(decode(code.replace("897e30", "897e34")), release) is None


def test_repeated_clear_and_conditional_delete():
    src = Cleanup((("header", 0), ("vec", 48), ("vec", 48)), deleting=True).source()
    assert src.count("Vec f48;") == 1 and src.count("f48.clear();") == 2
    assert "limit=last=first=0;" in src
    assert "if (flags & 1) ::operator delete(this);" in src


@pytest.mark.parametrize("actions", [
    (("vec", 8), ("vec", 16)), (("vec", 6),), (("vec", 8), ("member", 8)),
    (("erase", 0),), (("other", 8),),
])
def test_invalid_layout(actions):
    with pytest.raises(ValueError):
        Cleanup(actions).source()


def test_search_exits_and_count():
    erase = (("erase", 44),)
    src = Cleanup(erase).source()
    assert "p!=stop && p->value!=x" in src and "if (p!=head)" in src
    src = Cleanup(erase, inside_loop=True, report_count=True).source()
    assert "if (p->value==x)" in src
    assert src.index("--count;") < src.index("break;") < src.index("end(0); return count;")
