"""Synthetic catchable types, throw-site bounds and graph checks."""
from struct import pack_into
from types import SimpleNamespace

import pytest

from matching.win32_throw import catch_types, matches_throw_body, source
from matching.win32_unwind import _throw_sections


def records(derived):
    image = bytearray(900)
    pack_into("<4I", image, 16, 0, 900, 0, 32)
    pack_into("<4I", image, 32, 3, 64, 96, 128)
    for j, name in enumerate((derived + "@std@@", "logic_error@std@@", "exception@@")):
        a = 256 + 64*j
        pack_into("<7I", image, 64+32*j, 0, a, 0, 0xffffffff, 0, 12 if j == 2 else 40, 800+j)
        pack_into("<2I", image, a, 700, 0)
        tag = b".?AV" + name.encode() + b"\0"
        image[a+8:a+8+len(tag)] = tag
    return image


@pytest.mark.parametrize("name", ["length_error", "out_of_range"])
def test_throw_hierarchy(name):
    image = records(name)
    kind, bases, targets = catch_types(16, lambda a, n: image[a:a+n])
    assert kind == name and len(bases) == 8 and len(targets) == 5
    assert bases["__TI3?AV" + name + "@std@@"] == 16
    assert "throw std::" + name + "(p);" in source(kind, 17)


@pytest.mark.parametrize("offset", [16, 32, 64+20, 96+12, 128+20, 256+8, 320])
def test_refuse_damaged_throw_records(offset):
    image = records("length_error")
    image[offset] ^= 1
    with pytest.raises(ValueError):
        catch_types(16, lambda a, n: image[a:a+n])


def test_trap_must_be_present_in_both_images_and_unclaimed():
    code = bytes.fromhex("90 e8 05000000 cc")
    def read(a, n):
        return code[a-16:a-16+n]

    assert matches_throw_body(code, 16, 22, 23, read)
    assert not matches_throw_body(code, 16, 22, 22, read)
    assert not matches_throw_body(code[:-1], 16, 22, 23, read)
    assert not matches_throw_body(code, 16, 22, 23, lambda a, n: code[:-1]+b"\x90")
    assert not matches_throw_body(code, 16, 23, 24, read)


def test_refuse_unreachable_types():
    with pytest.raises(ValueError, match="incomplete catchable type graph"):
        _throw_sections(SimpleNamespace(relocs_by_section={}), {}, 1)
