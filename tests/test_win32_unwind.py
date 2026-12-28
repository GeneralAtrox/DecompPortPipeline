"""Synthetic EH layout and linkage tests, without a compiler or game image."""
import struct
from types import SimpleNamespace as Obj

import pytest

from matching import win32_unwind as eh


def test_destructor_layout():
    src = eh.member_destructor([28, 4], 100, 200)
    assert src.index("Part0 child0") < src.index("gap1[23]") < src.index("Part1 child1")
    assert "head=0x64u" in src and "head=0xc8u" in src


@pytest.mark.parametrize("offsets", [[], [4, 4], [8, 16], [3], [65537]])
def test_reject_bad_offsets(offsets):
    with pytest.raises(ValueError):
        eh.member_destructor(offsets, 0, 1)


@pytest.fixture
def layout(monkeypatch):
    def symbol(name, index, offset=0):
        return Obj(name=name, section_index=index, offset=offset)

    syms = {x.name: x for x in (
        symbol("?run@Self@@QAEIXZ", 1), symbol("??1Temp@@QAE@XZ", 2),
        symbol("__ehhandler$test", 3, 4), symbol("handler", None),
    )}
    sections = [Obj(index=i, name=name, data=bytes(n)) for i, (name, n) in enumerate(
        [(".text", 4), (".text", 7), (".text$x", 14), (".xdata$x", 36)], 1)]
    rel = {
        1: [Obj(offset=0, kind="IMAGE_REL_I386_DIR32", target_name="__ehhandler$test", addend=0)],
        3: [Obj(offset=0, kind="IMAGE_REL_I386_REL32", target_name="??1Temp@@QAE@XZ", addend=0),
            Obj(offset=10, kind="IMAGE_REL_I386_REL32", target_name="handler", addend=0)],
    }
    unit = Obj(sections=sections, symbols=syms.values(), symbol=syms.__getitem__,
               relocs_by_section=rel)
    monkeypatch.setattr(eh, "parse_coff_object", lambda raw: unit)
    bases = {"body": 256, "destructor": 512, ".text$x": 768, ".xdata$x": 1024}
    return rel, (b"", bases, {"handler": 2048}, 772, 1032)


def test_link_section_bases(layout):
    _, args = layout
    linked = eh.link_guarded_object(*args)
    assert linked["body"] == struct.pack("<I", 772)
    assert struct.unpack_from("<i", linked[".text$x"])[0] == 512 - 772
    assert struct.unpack_from("<i", linked[".text$x"], 10)[0] == 2048 - 782


@pytest.mark.parametrize("fault", ["handler", "extent", "duplicate", "addend", "kind", "offset"])
def test_reject_inconsistent_metadata(layout, fault):
    sites, args = layout
    if fault == "handler":
        args = (*args[:3], 776, args[4])
    elif fault == "extent":
        args = (*args[:4], 1040)
    elif fault == "duplicate":
        sites[1].append(sites[1][0])
    else:
        setattr(sites[1][0], fault, 1)
    with pytest.raises(ValueError):
        eh.link_guarded_object(*args)
