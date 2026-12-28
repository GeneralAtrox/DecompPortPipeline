from types import SimpleNamespace

import pytest

from matching.win32_items import identify, link


@pytest.mark.parametrize("clone", [False, True])
def test_two_state_allocation(clone):
    ins = [SimpleNamespace(address=1000 + i*10) for i in range(59 if clone else 46)]
    words = {9: 219, 220: 416, 420: 2, 424: 400, 404: 200, 412: 211,
             215: 81, 302: 888, 205: 91, 225: 70,
             ins[37 if clone else 35].address + 2: 777}

    def data(addr, size):
        if not addr:
            return bytes.fromhex("64a100000000")
        return words.get(addr, 0).to_bytes(size, "little")

    imports = {777: ("kernel32.dll", "DebugBreak")}
    m = identify(0, ins, data, imports)
    assert m.kind == ("clone" if clone else "lazy")
    assert m.bases == {"body": 0, ".text$x": 200, ".xdata$x": 400, "destructor": 300}
    assert m.targets["_base"] == 888
    assert m.targets["??3@YAXPAX@Z"] == 300
    assert ("p->copy(ptr)" in m.source) == clone
    del m.targets["??2@YAPAXI@Z"]
    with pytest.raises(ValueError, match="allocation pair"):
        link(b"", m)
    with pytest.raises(ValueError, match="import"):
        identify(0, ins, data, {})
    words[412] += 1
    with pytest.raises(ValueError, match="cleanup"):
        identify(0, ins, data, imports)
