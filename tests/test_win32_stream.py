"""Synthetic Win32 stream-loop recognition and emission checks."""
import struct

import pytest
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_stream import StreamLoop, stream_loop


def fixture(reader, slot=None, helper=256, branch=None, shift=0):
    code = bytearray()

    def direct(target):
        code.extend(b"\xe8" + struct.pack("<i", target - len(code) - 5))

    def virtual(offset):
        code.extend(bytes([0xff, 0x50, offset]))

    if not reader:
        direct(256)
    virtual(slot if slot is not None else (24 if reader else 20))
    direct(helper)
    direct(512)
    virtual(4 if reader else 8)
    code.extend(bytes.fromhex("83 c7 20" if reader else "8b 42 20"))
    code.extend(bytes([branch or (0xeb if reader else 0x75), (shift-len(code)-2) & 255]))
    if not reader:
        virtual(20)
    code.extend(bytes.fromhex("c2 0c 00"))
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    return list(decoder.disasm(code, 0))


@pytest.mark.parametrize("reader", [True, False])
def test_stream_loop(reader):
    loop = stream_loop(fixture(reader))
    assert loop == StreamLoop(reader, 32, 256, 512)
    source, targets = loop.source()
    assert targets == {"_get": 256, "_make": 512}
    assert "char gap[32]" in source
    if reader:
        assert source.index("io->read") < source.index("more=active") < source.index("if (more)")
        assert "tail=&(*tail)->next" in source and "list->count=count" in source
    else:
        assert source.count("io->write") == 2
        assert source.index("item.node=item.node->next") < source.index("active=0") < source.rindex("io->write")


@pytest.mark.parametrize("reader", [True, False])
def test_reject_bad_calls_and_edges(reader):
    assert stream_loop(fixture(reader, slot=16)) is None
    assert stream_loop(fixture(reader, branch=0x74)) is None
    assert stream_loop(fixture(reader, shift=1)) is None
    seq = fixture(reader)
    assert stream_loop(seq[:-1]) is None
    assert stream_loop(seq[:1] + seq[2:]) is None


def test_writer_helper_must_repeat():
    assert stream_loop(fixture(False, helper=300)) is None


@pytest.mark.parametrize("args", [(-4, 1, 2), (3, 1, 2), (0, 0, 2), (0, 1, 2**32)])
def test_reject_invalid_layout_or_target(args):
    with pytest.raises(ValueError):
        StreamLoop(True, *args).source()
