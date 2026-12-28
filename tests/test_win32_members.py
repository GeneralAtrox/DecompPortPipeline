import pytest

from matching.win32_members import child, guarded, indexed, member_graph, unregister


def image():
    buf = bytearray(320)
    buf[80:99] = bytes.fromhex("8b4df0e9000000008b4df083c104e900000000")
    buf[99], buf[104] = 0xb8, 0xe9
    for off, value in {84: -20, 95: 50, 100: 216, 105: 40, 200: -1, 204: 80, 208: 0,
                       212: 88, 216: 0x19930520, 220: 2, 224: 200}.items():
        buf[off:off+4] = (value & 0xffffffff).to_bytes(4, "little")
    return buf


def test_member_cleanup():
    buf = image()
    info, bases, targets, actions = member_graph(400, 99, lambda a, n: buf[a:a+n])
    assert actions == {0: 68, 4: 149}
    assert bases == {"body": 400, ".text$x": 80, ".xdata$x": 200}
    assert info == 216 and targets["___CxxFrameHandler"] == 149


@pytest.mark.parametrize("pos", [80, 82, 83, 90, 91, 92, 94, 99, 104, 200, 204, 208, 212, 216, 220, 224])
def test_bad_unwind_state(pos):
    buf = image()
    buf[pos] ^= 1
    with pytest.raises(ValueError):
        member_graph(400, 99, lambda a, n: buf[a:a+n])


@pytest.mark.parametrize("adjust", [0, 128, 255])
def test_bad_adjustment(adjust):
    buf = image()
    buf[93] = adjust
    with pytest.raises(ValueError):
        member_graph(400, 99, lambda a, n: buf[a:a+n])


def test_initialization_order():
    src = indexed(9)
    assert src.index("copy=list.head") < src.index("fill(9,copy)")
    src = guarded(500, 600, [(32, 4), (36, 4)])
    assert src.index("values[0]=0") < src.index("values[1]=0")
    assert "gap[12]" in guarded(500, 600, [(44, 1)])
    assert "storage[20]" in child(36, 600, final=56)
    assert "Part(a0,a1,a2)" in child(36, 600, 3)
    assert "if (resource) resource->act(); resource=0;" in unregister(500, 600, True)


@pytest.mark.parametrize("fn,args", [
    (indexed, (0,)), (child, (3, 50)), (child, (36, 50, 1, 32)),
    (guarded, (12, 24, [(31, 1)])), (guarded, (12, 24, [(32, 4), (40, 4)])),
])
def test_unknown_layout(fn, args):
    with pytest.raises(ValueError):
        fn(*args)
