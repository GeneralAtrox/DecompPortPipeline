"""Synthetic VC71 container recognition, bindings and layout checks."""
import pytest
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_collection import CollectionStream, collection_stream
from matching.win32_vector import VectorOp, element_size, vector_operation


def decode(code):
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    return list(decoder.disasm(bytes.fromhex(code), 0))


def test_stride_recovery():
    assert element_size(decode("c1 f8 04")) == 16
    assert element_size(decode("c1 f8 02 c1 f9 03")) is None
    assert element_size(decode("b8 ab aa aa 2a f7 e9 c1 fa 01")) == 12
    assert element_size(decode("b8 00 00 00 00 f7 e9 c1 fa 01")) is None
    assert element_size(decode("b8 02 00 00 40 f7 e9 c1 fa 01")) is None


def test_embedded_vector_size():
    s = decode("8b4110 85c0 7501 c3 8b4914 2bc8 c1f903 c3")
    op = vector_operation(s)
    assert op == VectorOp("size", 8, (), offset=12)
    assert "pad[16]" in op.source()[0]


@pytest.mark.parametrize("kind,count", [
    ("insert", 1), ("resize", 2), ("member", 1), ("single", 1), ("fill", 2), ("append", 1),
])
def test_vector_bindings(kind, count):
    helpers = tuple(range(32, 32+count))
    op = VectorOp(kind, 4, helpers)
    assert tuple(op.source()[1].values()) == helpers
    with pytest.raises(ValueError):
        VectorOp(kind, 4, ()).source()


def test_field_order():
    z, _ = VectorOp("append", 16, (100,), True, fields="reset").source()
    assert z.index("d->b=0") < z.index("d->b=p->b") < z.index("d->a=p->a")
    with pytest.raises(ValueError):
        VectorOp("append", 8, (100,), True, fields="reset").source()


def test_collection_calls():
    code = "81ec0c040000 6800010000 e800000000 ff5014 e820000000 e81b000000 e830000000 ff5008 83c618 c20c00"
    op = collection_stream(decode(code))
    assert op.kind == "vector" and op.stride == 24 and op.counter is None
    assert "bytes[24]" in op.source()[0]
    assert collection_stream(decode(code.replace("ff5014", "ff5018"))) is None
    assert collection_stream(decode(code.replace("e81b", "e81a"))) is None


def test_read_layout_and_global():
    for kind, calls in [("list", (1, 2, 2, 3, 4, 5)), ("vector", (1, 2, 2, 3, 4))]:
        z, targets, offsets = CollectionStream(kind, 4, 64, calls, 256).source()
        assert targets["_counter"] == 256 and offsets == {"_counter": (0,), "_fmt": (0,)}
        assert z.index("++counter") < z.index("io->read") < z.index("s->read")
        with pytest.raises(ValueError):
            CollectionStream(kind, 4, 64, calls[:-1], 256).source()
