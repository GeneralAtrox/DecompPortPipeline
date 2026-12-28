import struct
from dataclasses import replace

import pytest

from formats.ps2 import Ps2Part, Ps2Program
from matching.ps2_entry_evidence import Interval, entry_conflict, infer_entry, overlay_targets
from matching.ps2_overlay import OverlayCall


def scene(first=0, data=0, rival=0x8e020004):
    main = Ps2Part("main", 0x1000, struct.pack("<II", 0x0c000801, 0), 8)
    def part(i, words):
        return Ps2Part(str(i), 0x2000, struct.pack("<5I", *words), 20, i, (0x2000, 0x2010))
    one = part(1, [0, 0x27bdffe0, 0x03e00008, 0x27bd0020, 0])
    two = part(2, [first, rival, 0x03e00008, 0, data])
    program = Ps2Program(main, (one, two), slots=((0x2000, 20),)*2)
    call = OverlayCall(0x2004, (0x1000,), (1, 2), None)
    spans = {1: Interval(0x2004, 0x2010), 2: Interval(0x2000, 0x2010)}
    return program, call, {(1, 0x2004)}, spans, overlay_targets(program)


def test_inference_kept_separate_from_verified_owner():
    args = scene()
    result = infer_entry(*args)
    assert result.candidate == 1 and args[1].owner is None
    assert result.excluded[2].register == 16
    assert result.excluded[2].offset == 0


@pytest.mark.parametrize("kwargs", [
    {"first": 0x0c000801}, {"first": 0x08000801}, {"data": 0x2004},
    {"rival": 0x8c820004}, {"rival": 0x27bdffe0},
])
def test_competing_entry(kwargs):
    assert infer_entry(*scene(**kwargs)) is None


@pytest.mark.parametrize("fields", [
    {"sites": ()}, {"sites": (0x1004,)}, {"sites": (0x1000, 0x1000)},
    {"sites": (0x1001,)}, {"candidates": (1,)}, {"owner": 1},
])
def test_bad_call(fields):
    p, c, v, spans, targets = scene()
    assert infer_entry(p, replace(c, **fields), v, spans, targets) is None


def test_requires_complete_evidence():
    p, c, v, spans, targets = scene()
    assert infer_entry(p, c, set(), spans, targets) is None
    assert infer_entry(p, c, v | {(2, 0x2004)}, spans, targets) is None
    assert infer_entry(p, c, v, {1: spans[1]}, targets) is None
    assert infer_entry(p, c, v, spans, {}) is None
    assert infer_entry(p, c, v, dict.fromkeys(spans, spans[1]), targets) is None
    assert infer_entry(replace(p, slots=()), c, v, spans, targets) is None


@pytest.mark.parametrize("prefix", [
    0x27bdffe0, 0x0c000000, 0x10800003, 0x3c100012, 0x0080802d, 0xffb00000,
])
def test_stop_at_frame_transfer_or_defined_register(prefix):
    assert entry_conflict([prefix, 0x8e020004]) is None


def test_stack_release_and_register_use():
    assert entry_conflict([0x27bd0020]).register == 29
    assert entry_conflict([0x8fa40000, 0x14400001]).register == 2
    assert entry_conflict([0x8fa20000, 0x14400001]) is None
