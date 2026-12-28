"""A link-order blocker cannot excuse a different Win32 exception frame."""
import struct
from dataclasses import replace

import pytest

from core.schema import SliceRecord
from formats.coff_object import parse_coff_object
from matching.fast_verify import verify_object_against_target, verify_slice
from matching.linked_target import LinkedTarget
from matching.win32.win32_plants import EH_FAULTS, EH_SIZES, HANDLER, eh_linked, eh_object, eh_results, mode_b
from symbols.readers.debug_fixtures import CODE_VA
from tests.binary_fixtures import COFF_COMDAT, COFF_RDATA, COFF_TEXT, Sec, Sym, coff_object


def linked(unit):
    return verify_object_against_target(eh_linked(), unit, "_f", va=CODE_VA, size=6)


@pytest.mark.plant
@pytest.mark.parametrize("fault", EH_FAULTS)
def test_frame_mismatch_beyond_identical_outer_code(fault):
    unit, bad = eh_object(), eh_object(fault)
    verdict = mode_b(unit, bad)
    assert not verdict.accepted and len(verdict.reasons) == 1
    for report in (verdict.reports["plant", "_f"], linked(bad),
                   verify_object_against_target(unit, bad, "_f")):
        assert report.exact_bytes and not report.exact_relocs and not report.verified
        assert report.match_ratio < 1 and report.reloc_mismatches
    assert verdict.reports["plant", "_f"].reloc_mismatches[0] in verdict.reasons[0]


@pytest.mark.parametrize("shared", [False, True])
def test_owned_and_shared_frames(shared):
    assert eh_results(shared=shared) == (True, True, True)
    record = eh_object(shared=shared).slice_symbol("_f")
    assert SliceRecord.from_json(record.to_json()) == record
    stub, = record.relocs
    info, runtime = stub.target_relocs
    states, = info.target_relocs
    cleanup, = states.target_relocs
    assert stub.target_name == HANDLER and stub.target_kind == cleanup.target_kind == "code"
    assert len(info.target_const_bytes) == 28 and len(states.target_const_bytes) == 16
    assert cleanup.target_relocs[0].target_name == "_destroy"
    assert runtime.target_kind == "extern" and runtime.target_const_bytes is None


@pytest.mark.plant
def test_named_stub_in_ordinary_code_and_local_call_boundary():
    def compiled(opcode, callee):
        main = Sec(".text", b"\x68\0\0\0\0\xc3", COFF_TEXT, ((1, 1, 6),))
        stub = Sec(".text", opcode + b"\xe9\0\0\0\0", COFF_TEXT, ((1, 2, 20),))
        body = Sec(".text", callee + b"\xc3", COFF_TEXT)
        names = [Sym("_f", 1, 0, True), Sym(HANDLER, 2, 0, True, True), Sym("_g", 3, 0, True)]
        return parse_coff_object(coff_object([main, stub, body], names), build_id="plant")

    original = compiled(b"\x50", b"\x90")
    assert mode_b(original, compiled(b"\x50", b"\x40")).accepted
    assert not mode_b(original, compiled(b"\x51", b"\x90")).accepted
    assert original.slice_symbol("_f").relocs[0].target_relocs[0].target_kind == "function"


@pytest.mark.plant
def test_associative_chain_uses_the_caller_and_preserves_folded_code():
    unit = eh_object(handler="_other_stub")
    assert linked(unit).verified
    assert not linked(eh_object("handler", handler="_other_stub")).verified
    caller, code, data, other = unit.sections
    chain = replace(unit, sections=(caller, code, replace(data, associated_with=2), other))
    assert linked(chain).verified
    for parent in (None, 3, 4, 77):
        wrong = replace(chain, sections=(caller, replace(code, associated_with=parent),
                                         chain.sections[2], other))
        assert not linked(wrong).verified
        assert not mode_b(unit, wrong).accepted


@pytest.mark.plant
def test_missing_handler_evidence_is_not_proof_by_name():
    record = eh_object().slice_symbol("_f")
    stub, = record.relocs
    stale = replace(stub, target_kind="function", target_const_bytes_b64=None,
                    target_relocs=(), target_section=None)
    missing = replace(record, relocs=(stale,))
    assert not verify_slice(missing, missing).verified
    assert not verify_slice(record, missing).verified


def with_selection(sections, names, selection):
    raw = bytearray(coff_object(sections, names))
    # Append the section definition's auxiliary record before the COFF string table.
    table, count = struct.unpack_from("<II", raw, 8)
    end = table + 18 * count
    struct.pack_into("<I", raw, 12, count + 1)
    raw[end - 1] = 1
    raw[end:end] = struct.pack("<12xHB3x", 1, selection)
    return parse_coff_object(bytes(raw), build_id="plant")


@pytest.mark.plant
@pytest.mark.parametrize("section", [".text$x", ".text"])
@pytest.mark.parametrize("selection", [1, 2, 3, 5, 6])
def test_only_associative_coff_selection_supplies_an_owner(section, selection):
    main = Sec(".text", b"\x68\0\0\0\0\xc3", COFF_TEXT | COFF_COMDAT, ((1, 1, 6),))
    stub = Sec(section, b"\xc3", COFF_TEXT | COFF_COMDAT)
    names = [Sym("_f", 1, 0, True), Sym(HANDLER, 2, 0, True, True), Sym(section, 2, local=True)]
    unit = with_selection([main, stub], names, selection)
    assert mode_b(unit, unit).accepted == (selection == 5)


@pytest.mark.plant
@pytest.mark.parametrize("selection", [1, 2, 3, 4, 5, 6])
def test_rdata_states_require_associative_ownership(selection):
    main = Sec(".text", b"\x68\0\0\0\0\xc3", COFF_TEXT | COFF_COMDAT, ((1, 1, 6),))
    stub = Sec(".text", b"\xb8\0\0\0\0\xc3", COFF_TEXT, ((1, 2, 6),))
    info = Sec(".rdata", bytes(28), COFF_RDATA, ((8, 3, 6),))
    states = Sec(".rdata", bytes(16), COFF_RDATA | COFF_COMDAT)
    names = [Sym("_f", 1, 0, True), Sym(HANDLER, 2, 0, True, True), Sym("_info", 3, local=True),
             Sym("_states", 4, local=True), Sym(".rdata", 4, local=True)]
    unit = with_selection([main, stub, info, states], names, selection)
    assert mode_b(unit, unit).accepted == (selection == 5)


@pytest.mark.plant
@pytest.mark.parametrize("fault", ["replaceable states", "short states"])
def test_rdata_states_require_owner_and_full_extent_on_every_path(fault):
    assert eh_results(rdata=True) == (True, True, True)
    assert eh_results(fault, rdata=True) == (False, False, False)
    report = verify_object_against_target(eh_linked(EH_SIZES), eh_object(fault, rdata=True),
                                          "_f", va=CODE_VA, size=6)
    reason = "wrong EH association for _states" if fault == "replaceable states" else "target sizes [16]"
    assert report.exact_bytes and not report.exact_relocs and report.match_ratio < 1
    assert reason in report.reloc_mismatches[0]


def test_eh_sizes_stop_at_ordinary_callees():
    known = (*EH_SIZES, (CODE_VA + 0x40, "_destroy", 1), (CODE_VA + 0x50, "_runtime", 1))
    report = verify_object_against_target(eh_linked(known), eh_object(rdata=True), "_f", va=CODE_VA, size=6)
    assert report.verified


@pytest.mark.plant
@pytest.mark.parametrize("name", [HANDLER, "_ordinary"])
def test_undefined_handler_needs_a_body_even_at_a_known_address(name):
    main = Sec(".text", b"\x68\0\0\0\0\xc3", COFF_TEXT, ((1, 1, 6),))
    unit = parse_coff_object(coff_object([main], [Sym("_f", 1, 0, True), Sym(name, 0)]))
    assert unit.slice_symbol("_f").relocs[0].target_kind == "extern"
    target = LinkedTarget(eh_linked().image, {name: CODE_VA + 0x25})
    report = verify_object_against_target(target, unit, "_f", va=CODE_VA, size=6)
    assert report.exact_bytes and report.verified == (name != HANDLER)
    assert verify_object_against_target(unit, unit, "_f").verified == (name != HANDLER)


@pytest.mark.plant
@pytest.mark.parametrize("fault", ["short handler", "short states"])
@pytest.mark.parametrize("handler", [HANDLER, "_folded_stub"])
def test_linked_eh_requires_the_complete_known_extent(fault, handler):
    target = eh_linked(EH_SIZES)
    full = eh_object(handler=handler)
    assert verify_object_against_target(target, full, "_f", va=CODE_VA, size=6).verified
    short = eh_object(fault, handler=handler)
    report = verify_object_against_target(target, short, "_f", va=CODE_VA, size=6)
    assert report.exact_bytes and not report.exact_relocs and report.match_ratio < 1
    assert "target sizes" in report.reloc_mismatches[0]


@pytest.mark.plant
def test_repeated_cleanup_checks_each_reference_and_stops_cycles():
    unit = eh_object()
    cleanup, states = unit.relocs_by_section[3]

    def with_cleanup(name):
        sites = (replace(cleanup, offset=4, target_name=name), cleanup, states)
        return replace(unit, relocs_by_section={**unit.relocs_by_section, 3: sites})

    repeated = with_cleanup("_cleanup")
    assert mode_b(repeated, repeated).accepted
    assert not mode_b(repeated, with_cleanup(HANDLER)).accepted
    assert not mode_b(repeated, with_cleanup("_bad")).accepted
