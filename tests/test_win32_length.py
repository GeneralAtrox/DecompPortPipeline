from types import SimpleNamespace

import pytest

from matching.win32_length import identify


def fixture(checked):
    block = "push push lea mov mov mov call lea push lea mov call push lea push mov call"
    if checked:
        ops = "mov mov push push push mov mov sub push mov sub cmp pop jae " + block
        ops += " add mov mov mov add ret"
    else:
        ops = "push push mov push mov sub " + block
    def op(n):
        return SimpleNamespace(type=2, imm=n)
    s = [SimpleNamespace(mnemonic=k, operands=[op(100), op(200)]) for k in ops.split()]
    a = s[14:] if checked else s[6:]
    a[0].operands[0].imm = 3
    a[1].operands[0].imm = 500
    mem = {500: b"abc\0", 100: b"\xb8", 105: b"\xe9", 92: b"\x8d\x4d\xb0\xe9"}
    for address, value in {101: 308, 308: 0x19930520, 312: 1, 316: 300, 300: -1,
                           304: 92, 96: -20, 106: 30}.items():
        mem[address] = (value & 0xffffffff).to_bytes(4, "little")
    return s, mem


@pytest.mark.parametrize("checked", [True, False])
def test_length_error(checked):
    s, mem = fixture(checked)
    model = identify(800, s, lambda a, n: mem[a][:n])
    assert model.targets["??1Part@@QAE@XZ"] == 80
    assert model.targets["___CxxFrameHandler"] == 140
    assert model.bases == {"body": 800, ".text$x": 92, ".xdata$x": 300}
    assert "Part p(message,3)" in model.source()
    assert ("size+=n" in model.source()) == checked
    assert ("0xc8u-size<n" in model.source()) == checked


@pytest.mark.parametrize("address", [500, 100, 105, 92, 308, 312, 316, 300, 304])
def test_invalid_exception_graph(address):
    s, mem = fixture(True)
    mem[address] = bytes(len(mem[address]))
    with pytest.raises(ValueError):
        identify(800, s, lambda a, n: mem[a][:n])


def test_indirect_throw_rejected():
    s, mem = fixture(False)
    s[-1].operands[0].type = 1
    with pytest.raises(ValueError):
        identify(800, s, lambda a, n: mem[a][:n])
