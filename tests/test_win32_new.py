import pytest

from matching.win32_new import Allocation, delete_graph


def image():
    buf = bytearray(320)
    buf[89:111] = bytes.fromhex("8b45f050e80000000059c3b800000000e90000000000")
    for off, word in {94: -60, 101: 208, 106: 40, 200: -1, 204: 89, 208: 0x19930520,
                      212: 1, 216: 200}.items():
        buf[off:off+4] = (word & 0xffffffff).to_bytes(4, "little")
    return buf


def test_delete_action():
    buf = image()
    bases, targets, info = delete_graph(800, 100, lambda a, n: buf[a:a+n])
    assert bases == {"body": 800, ".text$x": 89, ".xdata$x": 200}
    assert targets["??3@YAXPAX@Z"] == 38
    assert targets["___CxxFrameHandler"] == 150
    assert info == 208


@pytest.mark.parametrize("pos", [89, 90, 92, 93, 98, 99, 100, 105, 200, 204, 208, 212, 216])
def test_reject_corrupt_graph(pos):
    buf = image()
    buf[pos] ^= 1
    with pytest.raises(ValueError):
        delete_graph(800, 100, lambda a, n: buf[a:a+n])


@pytest.mark.parametrize("kind,size", [("derived", 4), ("replace", 21), ("factory", 0),
                                       ("unknown", 16), ("one", 0x80000000)])
def test_bad_layout(kind, size):
    with pytest.raises(ValueError):
        Allocation(kind, size, {}, {}, 0, 0).source()


@pytest.mark.parametrize("kind,expression", [
    ("forward", "void Self::run(int a) { new Part(this,a);"),
    ("parent_arg", "return new Part(this,a);"),
    ("parent", "return new Part(this);"),
    ("cdecl", "static Part * run(int a);"),
    ("two", "return new Part(a,b);"),
    ("one", "return new Part(a);"),
    ("ensure", "if (!item) item=new Part(a); return true;"),
    ("publish", "item=new Part; return item;"),
    ("lazy", "if (!item) item=new Part;"),
    ("member", "Self::Self() { item=new Part;"),
    ("derived", "char data[20]; Base();"),
    ("factory", "return new Part;"),
    ("replace", "delete old;"),
])
def test_new_source(kind, expression):
    src = Allocation(kind, 24, {}, {}, 0, 0).source()
    assert expression in src
    if kind == "replace":
        assert "char data[20]" in src
        assert src.index("p->copy(old)") < src.index("old->close()") < src.index("delete old")
        assert src.count("virtual ") == 18


def test_custom_operators_are_paired():
    from matching.win32_unwind import link_new_cleanup

    src = Allocation("custom", 64, {}, {}, 0, 0).source()
    assert "operator new(unsigned)" in src and "operator delete(void*)" in src
    with pytest.raises(ValueError, match="inconsistent allocation"):
        link_new_cleanup(b"", {}, {"??2Part@@SAPAXI@Z": 128, "??3@YAXPAX@Z": 144}, 0, 0)
