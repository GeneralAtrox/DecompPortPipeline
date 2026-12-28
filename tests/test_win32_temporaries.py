import pytest

from matching.win32_temporaries import cleanup_graph, render
from matching.win32_unwind import link_temporaries


def image():
    mem = bytearray(512)
    mem[100:116] = bytes.fromhex("8d4de4e9000000008d4dece900000000")
    mem[116] = 0xb8
    mem[121] = 0xe9
    for pos, value in {104: -40, 112: 40, 117: 216, 122: 60, 200: -1, 204: 100,
                       208: 0, 212: 108, 216: 0x19930520, 220: 2, 224: 200}.items():
        mem[pos:pos+4] = (value & 0xffffffff).to_bytes(4, "little")
    return mem


def test_two_cleanup_states():
    mem = image()
    g = cleanup_graph(10, 116, lambda a, n: mem[a:a+n])
    assert g.destructors == (68, 156)
    assert g.targets["___CxxFrameHandler"] == 186
    assert g.bases == {"body": 10, ".text$x": 100, ".xdata$x": 200}


@pytest.mark.parametrize("pos", [100, 111, 116, 121, 200, 204, 208, 212, 216, 220, 224])
def test_corrupt_state(pos):
    mem = image()
    mem[pos] ^= 1
    with pytest.raises(ValueError):
        cleanup_graph(10, 116, lambda a, n: mem[a:a+n])


@pytest.mark.parametrize("count", [0, 3])
def test_bad_count(count):
    with pytest.raises(ValueError):
        link_temporaries(b"", {}, {}, 0, 0, count)


@pytest.mark.parametrize("offset", [-4, 0, 3, 65540])
def test_bad_member(offset):
    with pytest.raises(ValueError):
        render("nested", offset)


def test_composition():
    assert "m.set(p->get());" in render("prepare", 4)
    assert "m.set" not in render("send")
    assert "use(&Part(p))" in render("direct")
    assert "Wrap(&Part(p))" in render("nested", 12)
    assert "return act(&t)" in render("pair")
    assert "Wrap(&Part())" in render("empty", 12)
