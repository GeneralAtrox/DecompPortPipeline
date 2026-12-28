import struct
from dataclasses import replace

import pytest

from formats.ps2 import Ps2Part, Ps2Program
from matching.ps2_calls import argument_result
from matching.ps2_entry import assess_call, entry_conflict
from matching.ps2_overlay import OverlayCall


def part(*words, index=1):
    data = struct.pack(f"<{len(words)}I", *words)
    return Ps2Part(f"image{index}", 0x2000, data, len(data), index, (0x2000, 0x2000+len(data)))


@pytest.mark.parametrize("words,reg", [
    ((0x0c000800,), 31), ((0x0320f809,), 31), ((0x8c900010,), 16),
    ((0x03e00008, 0x27bd0010), 29), ((0x27bdfff0, 0x27bd0020), 29),
])
def test_conflict(words, reg):
    assert entry_conflict(part(*words), 0x2000).register == reg


@pytest.mark.parametrize("words", [
    (0xffbf0000, 0x0c000800), (0x7fb00000, 0x8c900010),
    (0x27bdfff0, 0x03e00008, 0x27bd0010), (0x03e00008, 0, 0x0c000800),
    (0x10800002, 0, 0x0c000800), (0x0200802d, 0x8c900010),
])
def test_ordinary_or_unknown_prefix(words):
    assert entry_conflict(part(*words), 0x2000) is None


def test_independent_evidence_and_site_checks():
    main = Ps2Part("main", 0x1000, struct.pack("<II", 0x0c000801, 0), 8)
    a = part(0, 0x03e00008, 0)
    b = part(0, 0x0c000800, 0, index=2)
    p = Ps2Program(main, (a, b), slots=((0x2000, 12),)*2)
    call = OverlayCall(0x2004, (0x1000,), (1, 2), None)
    verified, interiors = {(1, 0x2004)}, {(2, 0x2004)}
    result = assess_call(p, call, verified, interiors)
    assert result.likely == 1 and result.conflicts[2].pc == 0x2004
    assert call.owner is None
    for v, i in [(set(), interiors), (verified, set()), (verified | interiors, interiors)]:
        assert assess_call(p, call, v, i).likely is None
    for changes in (dict(sites=(0x1004,)), dict(sites=()), dict(owner=1),
                    dict(sites=(0x1000, 0x1000)), dict(candidates=(1,))):
        assert assess_call(p, replace(call, **changes), verified, interiors).likely is None
    assert assess_call(replace(p, overlays=(a,)), call, verified, interiors).likely is None


def test_delay_slot_assignment_requires_scalar_argument():
    seq = [("jr", 31), ("daddu", 2, 5, 0)]
    text = "int me_X(int a0, int a1) {\n  return a1 | a0;\n}\n"
    assert "a1 = a1 | a0;\n  return a1;" in argument_result(text, seq)
    assert argument_result(text.replace("int a1", "int *a1"), seq) is None
    assert argument_result(text.replace("a1 | a0", "a1"), seq) is None
    assert argument_result(text, [("jr", 31), ("daddu", 2, 6, 0)]) is None
