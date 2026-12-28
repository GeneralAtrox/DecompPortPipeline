"""Synthetic allocation patterns and VC71 COFF linkage checks."""
import struct
from types import SimpleNamespace as Obj

import pytest

from matching import win32_factory as wf


def test_guard_and_zero():
    src, targets = wf.guarded_zero(10, 96, 20, 30, 40)
    assert src.index("guard=1") < src.index("allocate(96)") < src.index("memset(p,0,96)")
    assert targets["_guard"] == 10 and targets["_release"] == 40
    with pytest.raises(ValueError):
        wf.guarded_zero(10, -1, 20, 30, 40)


def test_fresh_and_placement_paths():
    src, targets = wf.factory(44, [10, 20, 30, 40, 50, 20, 30, 40], 256, clears=[32, 40])
    assert "struct Obj: Base" in src and "char gap36[4]" in src
    assert "new(p) Obj(Arg())" in src and "return new Obj(Arg())" in src
    assert targets["??2Obj@@SAPAXIPAX@Z"] == 10
    assert targets["??2Obj@@SAPAXI@Z"] == 50
    assert targets["??0Base@@QAE@ABUArg@@@Z"] == 30


def test_member_and_opaque_constructor():
    calls = [20, 30, 40, 50, 20, 30, 40]
    src, targets = wf.factory(64, calls, 100, member=8)
    assert "char data[56]" in src and targets["??0Part@@QAE@XZ"] == 30
    src, targets = wf.factory(64, calls)
    assert "Obj(const Arg&);" in src and targets["??0Obj@@QAE@ABUArg@@@Z"] == 30
    assert targets["??2@YAPAXI@Z"] == 50


def test_sparse_float_layout():
    src, _ = wf.factory(32, [1, 2, 3, 1, 2], 100, clears=[8, 24], floats=[24])
    assert "char gap12[12]" in src and "float m24;" in src and "char tail[4]" in src


@pytest.mark.parametrize("kwargs", [
    {"member": 64}, {"clears": [4, 4]}, {"clears": [0]}, {"clears": [5]},
    {"clears": [64]}, {"floats": [8]}, {"member": 8, "clears": [16]},
])
def test_invalid_layout(kwargs):
    with pytest.raises(ValueError):
        wf.factory(64, [1, 2, 3, 4, 1, 2, 3], 5, **kwargs)


def test_paths_must_agree():
    with pytest.raises(ValueError, match="different construction"):
        wf.factory(64, [1, 2, 3, 4, 1, 7, 3], 5)


@pytest.fixture
def image(monkeypatch):
    symbols = {n: Obj(name=n, offset=0, section_index=i) for n, i in
               [("_run", 1), ("_guard", None), ("_allocate", None)]}
    sites = [Obj(offset=2, target_name="_guard", addend=0, kind="IMAGE_REL_I386_DIR32"),
             Obj(offset=7, target_name="_allocate", addend=0, kind="IMAGE_REL_I386_REL32")]
    body = Obj(index=1, name=".text", data=bytes.fromhex("803d00000000e800000000c3"))
    unit = Obj(symbols=list(symbols.values()), symbol=symbols.__getitem__,
               sections=[body], relocs_by_section={1: sites})
    monkeypatch.setattr(wf, "parse_coff_object", lambda raw: unit)
    return body, sites, {"_guard": 32, "_allocate": 128}


def test_negative_displacement(image):
    _, _, targets = image
    linked = wf.link_body(b"", 256, targets)
    assert struct.unpack_from("<I", linked, 2)[0] == 32
    assert struct.unpack_from("<i", linked, 7)[0] == 128 - 267


@pytest.mark.parametrize("fault", ["addend", "span", "overlap", "unknown", "unused",
                                   "opcode", "data", "wrong_kind", "section"])
def test_link_refuses_bad_object(image, fault):
    body, sites, targets = image
    if fault == "addend":
        sites[1].addend = 1
    elif fault == "span":
        sites[1].offset = 11
    elif fault == "overlap":
        sites.append(sites[0])
    elif fault == "unknown":
        del targets["_guard"]
    elif fault == "unused":
        targets["extra"] = 8
    elif fault == "opcode":
        body.data = body.data.replace(b"\xe8", b"\xe9")
    elif fault == "data":
        body.data = body.data[:2] + b"\x01" + body.data[3:]
    elif fault == "wrong_kind":
        sites[1].kind = sites[0].kind
    else:
        body.name = ".data"
    with pytest.raises(ValueError):
        wf.link_body(b"", 256, targets)


def test_explicit_table_displacement(image):
    body, sites, targets = image
    body.data = body.data[:2] + struct.pack("<I", 12) + body.data[6:]
    sites[0].addend = 12
    linked = wf.link_body(b"", 256, targets, data_offsets={"_guard": (0, 12)})
    assert struct.unpack_from("<I", linked, 2)[0] == 44
    with pytest.raises(ValueError):
        wf.link_body(b"", 256, targets)
    with pytest.raises(ValueError):
        wf.link_body(b"", 256, dict(targets, _guard=0xfffffffc), data_offsets={"_guard": (12,)})


def test_tail_requires_explicit_symbol(image):
    body, _, targets = image
    with pytest.raises(ValueError):
        wf.link_body(b"", 256, targets, tails=("_allocate",))
    body.data = body.data.replace(b"\xe8", b"\xe9")
    linked = wf.link_body(b"", 256, targets, tails=("_allocate",))
    assert struct.unpack_from("<i", linked, 7)[0] == 128 - 267


def test_recursive_call_must_resolve_to_entry(image):
    body, sites, _ = image
    sites[1].target_name = "_run"
    targets = {"_guard": 32, "_run": 256}
    linked = wf.link_body(b"", 256, targets)
    assert struct.unpack_from("<i", linked, 7)[0] == -11
    with pytest.raises(ValueError):
        wf.link_body(b"", 256, dict(targets, _run=260))
    body.data = body.data.replace(b"\xe8", b"\xe9")
    with pytest.raises(ValueError):
        wf.link_body(b"", 256, targets, tails=("_run",))
    sites[0].target_name = "_run"
    with pytest.raises(ValueError):
        wf.link_body(b"", 256, {"_run": 256}, data_offsets={"_run": (0,)})


def test_same_target_called_then_tail_jumped(image):
    body, sites, targets = image
    body.data = body.data[:-1] + bytes.fromhex("e900000000")
    sites.append(Obj(offset=12, target_name="_allocate", addend=0, kind="IMAGE_REL_I386_REL32"))
    linked = wf.link_body(b"", 256, targets, tails=(("_allocate", 11),))
    assert struct.unpack_from("<i", linked, 7)[0] == 128 - 267
    assert struct.unpack_from("<i", linked, 12)[0] == 128 - 272
    for tails in [(), ("_allocate",), (("_allocate", 6),), (("_allocate", 11), ("_allocate", 16))]:
        with pytest.raises(ValueError):
            wf.link_body(b"", 256, targets, tails=tails)


def test_local_helper_needs_full_independent_evidence(image):
    _, _, targets = image
    unit = wf.parse_coff_object(b"")
    sym = unit.symbol("_allocate")
    sym.section_index, sym.size, sym.is_function, sym.is_comdat = 2, 2, True, True
    unit.sections.append(Obj(index=2, executable=True, data=b"\x90\xc3"))
    with pytest.raises(ValueError, match="recursive"):
        wf.link_body(b"", 256, targets)
    evidence = {"_allocate": (128, b"\x90\xc3")}
    linked = wf.link_body(b"", 256, targets, helpers=evidence)
    assert struct.unpack_from("<i", linked, 7)[0] == 128 - 267
    for pair in [(128, b"\x90"), (129, b"\x90\xc3"), (128, b"\x90\x90")]:
        with pytest.raises(ValueError, match="invalid local helper"):
            wf.link_body(b"", 256, targets, helpers={"_allocate": pair})
    unit.relocs_by_section[2] = [object()]
    with pytest.raises(ValueError, match="invalid local helper"):
        wf.link_body(b"", 256, targets, helpers=evidence)
