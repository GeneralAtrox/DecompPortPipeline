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
        symbol("info", 4, 8),
    )}
    sections = [Obj(index=i, name=name, data=bytes(n)) for i, (name, n) in enumerate(
        [(".text", 4), (".text", 7), (".text$x", 14), (".xdata$x", 36)], 1)]
    rel = {
        1: [Obj(offset=0, kind="IMAGE_REL_I386_DIR32", target_name="__ehhandler$test", addend=0)],
        3: [Obj(offset=0, kind="IMAGE_REL_I386_REL32", target_name="??1Temp@@QAE@XZ", addend=0),
            Obj(offset=5, kind="IMAGE_REL_I386_DIR32", target_name="info", addend=0),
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


def test_owner_call_order():
    src = eh.owner_method(False, 12, 15, True)
    assert "char gap[8];" in src and "Self::Self(unsigned a) { act(a); }" in src
    nested = eh.owner_method(True, 0, 22, nested=True)
    assert "Inner::~Inner() { act(); }" in nested
    assert "Self::~Self() { head=0x16u; }" in nested


@pytest.mark.parametrize("args", [(False, 2), (True, 65537), (False, 0, 9),
                                  (True, 4, None, True), (True, 4, None, False, True)])
def test_invalid_owner(args):
    with pytest.raises(ValueError):
        eh.owner_method(*args)


def test_wrapped_cleanup():
    src = eh.wrapped_member(True, 1, 2, 3, 4, 4)
    assert "~Wrap() { third=0x3u; }" in src and "~Temp() { head=0x4u; }" in src
    assert "Wrap(): third(0x3u)" in eh.wrapped_member(False, 1, 2, 3, 2, 4)
    with pytest.raises(ValueError):
        eh.wrapped_member(True, 1, 2, 3, 4, 5)


def test_external_cleanup_selects_referenced_graph(layout):
    rel, args = layout
    unit = eh.parse_coff_object(b"")
    symbols = unit.symbol.__self__
    name = "??1Part@@QAE@XZ"
    symbols[name] = Obj(name=name, section_index=None, offset=0)
    unit.sections.extend([Obj(index=5, name=".text$x", data=bytes(14)),
                          Obj(index=6, name=".xdata$x", data=bytes(36))])
    rel[3][0].target_name = name
    bases = args[1].copy()
    targets = args[2] | {name: bases.pop("destructor")}
    linked = eh.link_external_cleanup(b"", bases, targets, *args[3:])
    assert struct.unpack_from("<I", linked[".text$x"], 5)[0] == 1032
    for idx in (3, 1):
        symbols["other"] = Obj(name="other", section_index=6 if idx == 3 else 5, offset=0)
        rel[idx].append(Obj(offset=0, target_name="other"))
        with pytest.raises(ValueError, match="ambiguous"):
            eh.link_external_cleanup(b"", bases, targets, *args[3:])
        rel[idx].pop()
    rel[3][0].target_name = "handler"
    with pytest.raises(ValueError, match="missing cleanup"):
        eh.link_external_cleanup(b"", bases, args[2], *args[3:])
