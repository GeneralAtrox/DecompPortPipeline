"""A label number alone never identifies an MSVC initializer."""
from dataclasses import replace

import pytest

from formats import load_object
from matching.fast_verify import verify_slice
from matching.plants import _initializer
from matching.reloc_compare import stated_address
from projects.bw1_layout import BW1_ROOT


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
