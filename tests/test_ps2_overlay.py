import struct
from types import SimpleNamespace as Obj

import pytest

from formats.ps2 import Ps2Part, Ps2Program
from matching.ps2.overlay import overlay_calls
from matching.ps2.verify import EXACT, JUMP, Verdict


def example(*, overlapping=False, missing=False, known=True, other_text=True,
            opcode=3, raw=3 << 26, addend=0, mixed=False, target=0x2040):
    main = Ps2Part("main", 0x1000, struct.pack("<II", opcode << 26 | 0x810, 0), 8)
    a = Ps2Part("one", 0x2000, bytes(128), 128, 1, (0x2000, 0x2080))
    b = Ps2Part("two", 0x2000, bytes(128), 128, 2,
                (0x2000, 0x2044 if overlapping else 0x2040) if other_text else None)
    p = Ps2Program(main, (a,) if missing else (a, b), slots=((0x2000, 128),) * 2)
    fn = Obj(offset=4, section_index=1, size=8, is_function=True)
    rel = Obj(offset=4, target_name="dest", kind=JUMP, addend=addend)
    sites = [rel]
    if mixed:
        sites.append(Obj(offset=8, target_name="dest", kind="R_MIPS_LO16", addend=0))
    unit = Obj(symbol=lambda n: fn if n == "entry" else Obj(section_index=None),
               sections=[Obj(index=1, data=struct.pack("<III", 0, raw, 0))],
               relocs_by_section={1: sites})
    result = Verdict(EXACT, "entry", "main", 0x1000, 8, (), {"dest": target})
    return overlay_calls(unit, p, result, {(1, 0x2040)} if known else set())


def test_unique_text_in_complete_program():
    call = example()["dest"]
    assert call.owner == 1 and call.candidates == (1,)
    assert call.address == 0x2040 and call.sites == (0x1000,)


def test_missing_entries_do_not_select_an_owner():
    assert example(overlapping=True)["dest"].candidates == (1, 2)
    for option in (dict(missing=True), dict(known=False), dict(overlapping=True),
                   dict(other_text=False)):
        assert example(**option)["dest"].owner is None


@pytest.mark.parametrize("option", [
    dict(mixed=True), dict(raw=(3 << 26) + 1), dict(addend=4),
    dict(opcode=2), dict(target=0x2044),
])
def test_non_call_and_inconsistent_relocations(option):
    assert not example(**option)
