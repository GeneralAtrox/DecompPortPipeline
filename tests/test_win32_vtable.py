"""A candidate's last slot cannot supply its own linked boundary."""
import struct
from dataclasses import replace

import pytest

from formats.base import SymbolDef
from matching.linked_target import LinkedTarget
from matching.verify_inputs import parse_symbols
from matching.win32_plants import (
    FIRST, SECOND, SECONDARY, SLOT_FAULTS, TABLE, table_object, table_result, table_target,
)
from symbols.debug_fixtures import CODE_VA, DATA_VA
from symbols.rtti import extract_rtti

VA = DATA_VA + 0x80
SLOTS = {FIRST: CODE_VA, SECOND: CODE_VA + 4}


@pytest.mark.plant
@pytest.mark.parametrize("mode", ["symbols", "debug", "RTTI", "RTTI alias"])
@pytest.mark.parametrize("fault", SLOT_FAULTS)
def test_complete_extent_and_every_slot(mode, fault):
    name = "_alias" if mode == "RTTI alias" else TABLE
    target = table_target(sizes=(), rtti=mode.startswith("RTTI"), name=name)
    if mode == "symbols":
        symbol = SymbolDef(name, ".rdata", 2, 0x80, VA, 8, "external")
        target = LinkedTarget(replace(target.image, symbols=(symbol,)), SLOTS)
    if mode == "debug":
        target = table_target()
    bad = table_result(target, table_object(SLOT_FAULTS[fault], name))
    assert bad.exact_bytes and not bad.exact_relocs and bad.match_ratio < 1
    assert table_result(target, table_object(name=name)).verified
    assert not table_result(target, table_object(SLOT_FAULTS[fault], name)).verified


@pytest.mark.plant
@pytest.mark.parametrize("name", [TABLE, "??_7Foo@@6BOther@@@", "??_7Other@@6BBase@@@", SECONDARY])
def test_secondary_table_requires_its_subobject_even_when_the_map_agrees(name):
    target = table_target(rtti=True, name=name, secondary=True)
    table, = extract_rtti(target.image).vtables
    assert (table.offset, table.symbol) == (8, SECONDARY)
    assert table_result(target, table_object(name=name)).verified == (name == SECONDARY)


def test_distance_to_unrelated_symbol_never_proves_an_extent():
    data = b""" Preferred load address is 00400000
 0002:00000000 000000A0H .rdata DATA
 0002:00000080       ??_7Foo@@6B@               00402080     a.obj
 0002:00000098       _unrelated                 00402098     b.obj
"""
    symbols = parse_symbols(data, "layout.map")
    assert symbols.addresses[TABLE] == {VA}
    assert not any(va == VA for va, _, _ in symbols.sizes)
    target = LinkedTarget(table_target().image, symbols.addresses | SLOTS, sizes=symbols.sizes)
    assert table_result(target, table_object()).verified


@pytest.mark.parametrize("sizes", [(), (0,), (4, 12)])
def test_no_unambiguous_size_keeps_existing_slot_comparison(sizes):
    target = table_target(sizes=sizes)
    assert table_result(target, table_object()).verified
    assert not table_result(target, table_object((SECOND, FIRST))).verified


@pytest.mark.plant
@pytest.mark.parametrize("sizes", [(4,), (4, 12), (4, 8)])
def test_short_symbol_size_cannot_hide_a_second_rtti_slot(sizes):
    target = table_target(sizes=sizes, rtti=True)
    report = table_result(target, table_object((FIRST,)))
    assert report.exact_bytes and not report.exact_relocs and report.match_ratio < 1
    # A single explicit size must agree too. Multiple sizes leave RTTI to settle the boundary.
    assert table_result(target, table_object()).verified == (len(sizes) > 1)


@pytest.mark.plant
@pytest.mark.parametrize("slots", [(FIRST, SECOND, FIRST), (SECOND, FIRST, FIRST)])
@pytest.mark.parametrize("sizes", [(), (4, 12)])
def test_unreadable_table_never_falls_back_to_the_name(slots, sizes):
    target = table_target(sizes=sizes)
    assert table_result(target, table_object()).verified
    report = table_result(target, table_object(slots))
    assert report.exact_bytes and not report.exact_relocs and report.match_ratio < 1
    assert "unreadable vtable" in report.reloc_mismatches[0]


@pytest.mark.plant
def test_unrelated_pointer_array_and_damaged_locator_do_not_prove_a_boundary():
    target = table_target(rtti=True)
    text, rdata = target.image.sections
    for change, names in ((0x50, {}), (0x88, {"_other": VA + 8})):
        data = bytearray(rdata.data)
        struct.pack_into("<I", data, change, CODE_VA)
        altered = replace(target.image, sections=(text, replace(rdata, data=bytes(data))))
        linked = LinkedTarget(altered, SLOTS | {TABLE: VA} | names)
        assert table_result(linked, table_object()).verified


@pytest.mark.plant
def test_debug_size_also_identifies_the_owner_without_a_name_map():
    linked = LinkedTarget(table_target().image, SLOTS, sizes=[(VA, SECONDARY, 8)])
    assert table_result(linked, table_object(name=SECONDARY)).verified
    assert not table_result(linked, table_object(name=TABLE)).verified
