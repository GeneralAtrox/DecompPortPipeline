"""A label number alone never identifies an MSVC initializer."""
from dataclasses import replace

import pytest

from formats import load_object
from formats.coff_object import parse_coff_object
from matching.address_plants import initializer_slice, repeated_initializer
from matching.fast_verify import verify_slice
from matching.plants import _initializer
from matching.reloc_compare import stated_address
from projects.bw1.layout import BW1_ROOT
from tests.binary_fixtures import COFF_TEXT, Sec, Sym, coff_object


@pytest.mark.plant
@pytest.mark.parametrize("family", ["_$E", "$L"])
@pytest.mark.parametrize("offset,valid", [(-1, False), (0, True), (1, False)])
def test_initializer_same_addend_on_both_sides(family, offset, valid):
    pair = [initializer_slice(family + i, b"\xc3", "_after", offset) for i in ("1", "2")]
    assert verify_slice(*pair).verified == valid


@pytest.mark.plant
@pytest.mark.parametrize("family", ["_$E", "$L"])
@pytest.mark.parametrize("branch", ["eb00", "7500", "e800000000", "e900000000", "0f8500000000"])
def test_initializer_resolves_assembler_branch(family, branch):
    body = bytes.fromhex(branch)

    def read(number, target):
        text = Sec(".text", b"\x68\0\0\0\0\xc3" + body + b"\xc3", COFF_TEXT, ((1, 1, 6),))
        names = [Sym("_f", 1, 0, True), Sym(family + number, 1, 6, True, True),
                 Sym(target, 1, 6 + len(body), True)]
        return parse_coff_object(coff_object([text], names)).slice_symbol("_f")

    good = read("1", "_good")
    assert good.relocs[0].target_relocs[0].target_name == "_good"
    assert verify_slice(good, read("2", "_good")).verified
    assert not verify_slice(good, read("2", "_wrong")).verified


@pytest.mark.plant
def test_initializer_branch_beyond_section_cannot_be_proven():
    pair = [initializer_slice("_$E" + n, b"\xeb\x10", "_after") for n in ("1", "2")]
    assert not verify_slice(*pair).verified


@pytest.mark.plant
def test_missing_nested_branch_evidence_on_both_sides():
    pair = [initializer_slice("$L" + n, b"\xeb\x00", "_after") for n in ("1", "2")]
    stale = [replace(r, relocs=(replace(r.relocs[0], target_relocs=()),)) for r in pair]
    assert not verify_slice(*stale).verified
    internal = [initializer_slice("$L" + n, b"\xeb\x00\xc3", "_after", 2) for n in ("1", "2")]
    assert verify_slice(*internal).verified


@pytest.mark.plant
@pytest.mark.parametrize("name,other", [("_$E50", "_$E52"), ("_$S_00A4784C", "_$S52"), ("$L3", "$L6")])
def test_initializer_needs_section_content_and_nested_target(name, other):
    target, compiled = _initializer(name), _initializer(other)
    assert verify_slice(target, compiled).verified
    site, = compiled.relocs
    for change in (dict(target_section=".other"), dict(addend=1), dict(is_local=False),
                   dict(target_relocs=(replace(site.target_relocs[0], target_name="_wrong"),))):
        bad = replace(compiled, relocs=(replace(site, **change),))
        assert not verify_slice(target, bad).verified
    assert stated_address("_$S_00A4784C") == 0xA4784C


@pytest.mark.plant
@pytest.mark.parametrize("build,original,made", [("BW1W120", "_$E51", "_$E53"), ("BW1W130", "_$E22", "_$E51")])
def test_spellwater_thunk(build, original, made):
    paths = [BW1_ROOT / "build" / build / kind / "Black/SpellWater.o" for kind in ("obj", "src")]
    if not all(p.is_file() for p in paths):
        pytest.skip("SpellWater objects unavailable")
    target, compiled = [load_object(path, build).slice_symbol(name) for path, name in zip(paths, (original, made))]
    assert verify_slice(target, compiled).verified
    site = compiled.relocs[-1]
    bad = replace(site, target_relocs=site.target_relocs[:-1])
    assert not verify_slice(target, replace(compiled, relocs=(*compiled.relocs[:-1], bad))).verified


@pytest.mark.plant
@pytest.mark.parametrize("family", ["$L", "_$E"])
def test_repeated_initializer_bounds(family):
    results = []
    for k in (-1, 0, 1, 2):
        a, b = (repeated_initializer(family + n, k) for n in ("1", "2"))
        results.append((k, verify_slice(a, b).verified, verify_slice(a, a).verified))
    assert results == [(k, k == 0, k == 0) for k in (-1, 0, 1, 2)]


@pytest.mark.plant
@pytest.mark.parametrize("family", ["$L", "_$E"])
def test_repeated_initializer_proves_each_nested_destination(family):
    a, b = (repeated_initializer(family + n, 1, b"\xeb\x00") for n in ("1", "2"))
    assert verify_slice(a, b).verified
    parent, = b.relocs
    first, second = parent.target_relocs
    assert first.target_relocs == second.target_relocs and second.target_relocs
    wrong = replace(second.target_relocs[0], target_name="_other")
    for bad in (replace(second, target_relocs=(wrong,)),
                replace(second, target_kind="unexpanded", target_const_bytes_b64=None, target_relocs=())):
        changed = replace(parent, target_relocs=(first, bad))
        assert not verify_slice(a, replace(b, relocs=(changed,))).verified


@pytest.mark.plant
def test_initializer_cycle_terminates_without_proving_a_missing_extent():
    caller = Sec(".text", b"\x68\0\0\0\0\xc3", COFF_TEXT, ((1, 1, 6),))
    loop = Sec(".text", caller.data, COFF_TEXT, ((1, 1, 6),))
    symbols = [Sym("_f", 1, 0, True), Sym("$L1", 2, 0, True, True)]
    record = parse_coff_object(coff_object([caller, loop], symbols)).slice_symbol("_f")
    assert record.relocs[0].target_relocs[0].target_kind == "unexpanded"
    assert not verify_slice(record, record).verified


@pytest.mark.plant
def test_linked_target_accepts_address_proven_startup_thunk():
    target, compiled = _initializer("_$E50"), _initializer("_$E52")
    t_site, c_site = target.relocs[0], compiled.relocs[0]
    linked = replace(
        target, linked=True,
        relocs=(replace(t_site, target_name="0x00401050", is_local=False, target_section=None),),
    )
    stated = replace(compiled, relocs=(replace(c_site, target_name="_$E_00401050"),))
    assert verify_slice(linked, stated).verified
    wrong_va = replace(compiled, relocs=(replace(c_site, target_name="_$E_00401060"),))
    unproven = replace(compiled, relocs=(replace(c_site, target_name="_$E3"),))
    bad_body = replace(compiled, relocs=(replace(c_site, target_name="_$E_00401050", target_relocs=()),))
    for bad in (wrong_va, unproven, bad_body):
        assert not verify_slice(linked, bad).verified
