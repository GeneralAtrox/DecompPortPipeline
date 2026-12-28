"""Synthetic COFF and x86 near-transfer tests."""
from types import SimpleNamespace as Obj

import pytest
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_templates import TemplateBody, template_bodies, template_probes


def decode(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return list(md.disasm(code, 0x1000))


def bind(body, code):
    return body.bind(0x1000, code, {0x1000, 0x2000, 0x3000}, decode(code))


def test_repeated_call_and_recursive_tail():
    body = TemplateBody("f", bytes.fromhex("e800000000 e800000000 e900000000"),
                        ((1, "g"), (6, "g"), (11, "f")))
    code = bytes.fromhex("e8fb0f0000 e8f60f0000 e9f1ffffff")
    targets = {"f": 0x1000, "g": 0x2000}
    assert body.link(0x1000, targets) == code
    assert bind(body, code) == targets
    with pytest.raises(ValueError, match="inconsistent"):
        bind(body, code[:7] + b"\x1f" + code[8:])
    with pytest.raises(ValueError, match="destination"):
        bind(body, code[:1] + b"\x00" + code[2:])
    with pytest.raises(ValueError, match="destination"):
        bind(body, code[:-4] + bytes.fromhex("f10f0000"))
    with pytest.raises(ValueError, match="range"):
        body.link(0x1000, targets | {"g": 0x100002000})
    with pytest.raises(ValueError, match="binding set"):
        body.link(0x1000, targets | {"unused": 1})


@pytest.mark.parametrize("raw", ["e801000000", "b800000000", "e80000"])
def test_reject_addend_wrong_opcode_or_partial_site(raw):
    with pytest.raises(ValueError, match="relocation"):
        TemplateBody("f", bytes.fromhex(raw), ((1, "g"),)).link(0x1000, {"g": 0x2000})


def test_branch_boundaries_and_instruction_bytes():
    code = bytes.fromhex("7501 90 c3")
    body = TemplateBody("f", code, ())
    assert bind(body, code) == {}
    with pytest.raises(ValueError, match="internal branch"):
        bind(body, bytes.fromhex("75ff 90 c3"))
    with pytest.raises(ValueError, match="unbound"):
        bind(TemplateBody("f", b"\xe8"+bytes(4), ()), b"\xe8"+bytes(4))
    with pytest.raises(ValueError, match="linked mismatch"):
        bind(body, bytes.fromhex("7501 91 c3"))
    with pytest.raises(ValueError, match="incomplete"):
        body.bind(0x1000, code, {0x1000}, decode(code)[:-1])
    with pytest.raises(ValueError, match="instruction extent"):
        body.bind(0x1000, code, {0x1000}, decode(bytes.fromhex("7501 91 c3")))


def test_symbol_scope():
    sym = Obj(section_index=1, is_function=True, offset=0, size=25, is_comdat=True,
              storage_class="external", name="?f@std@@YAXXZ")
    rel = Obj(kind="IMAGE_REL_I386_REL32", target_name="_g", offset=1, is_local=False,
              target_kind="extern", addend=0)
    sec = Obj(name=".text", index=1, data=b"\xe8"+bytes(24))
    unit = Obj(arch="x86_32", format_name="coff", sections=[sec], symbols=[sym],
               relocs_by_section={1: [rel]})
    assert list(template_bodies(unit)) == [TemplateBody(sym.name, sec.data, ((1, "_g"),))]
    for obj, key, value in [(sym, "size", 24), (sym, "offset", 1), (sym, "name", "?other"),
                            (rel, "addend", 1), (rel, "is_local", True),
                            (rel, "kind", "IMAGE_REL_I386_DIR32")]:
        prev = getattr(obj, key)
        setattr(obj, key, value)
        assert not list(template_bodies(unit))
        setattr(obj, key, prev)


def test_probes_select_header_and_convention():
    items = list(template_probes())
    assert len(items) == len(set(items))
    assert {x.options for x in items} == {(), ("/Gr",)}
    assert any("std::vector<Record*>" in x.source and "_THROW" in x.source for x in items)
    assert any("std::sort" in x.source for x in items)


def test_record_candidates_from_immediate_multiplication():
    from matching.win32_templates import record_strides, record_probes

    scales = list(record_strides(decode(bytes.fromhex("6bc034 69c104020000 0fafc1 6bc001"))))
    assert scales == [52, 516]
    probes = list(record_probes([52, 7, 52]))
    assert len(probes) == len(set(probes)) == 16
    assert any("int data[13]" in p.source and "~Record()" in p.source for p in probes)
    assert any("char data[7]" in p.source and "std::sort" in p.source for p in probes)
    for width in (0, 1, -1, 4097, 2.5):
        with pytest.raises(ValueError):
            list(record_probes([width]))


def test_loop_stride_requires_internal_branch_and_excludes_stack():
    from matching.win32_templates import loop_strides

    # Skip the initial advance and stack adjustment, include both pointer steps.
    code = bytes.fromhex("83c008 83c134 83ec18 83ea20 75f5 83c004")
    assert list(loop_strides(decode(code))) == [52, 32]
    assert not list(loop_strides(decode(code.replace(b"\xf5", b"\xf6"))))
    assert not list(loop_strides(decode(code.replace(b"\xf5", b"\x00"))))
    assert not list(loop_strides([]))
