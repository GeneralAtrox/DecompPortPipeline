"""Two synthetic PE links. No target code or linker is executed."""
from dataclasses import replace
import hashlib
from pathlib import Path
from struct import pack, pack_into

import pytest

from core.schema import RelocSite
from core.stamp import hash_file, short_temp_dir
from core.tu.icf_diag import diagnose_icf_link_drift
from core.tu.model import ProvenTu, TuFunction, TuSectionSpan
from formats.pe_coff import parse_pe
from modes.mode_a.linked import judge_mode_a
from modes.mode_a.plants_mode_a import _Project
from tests.binary_fixtures import COFF_RDATA, COFF_TEXT, Sec, pe_file

BASE, CODE, DATA = 0x400000, 0x401000, 0x402000
A, B = CODE + 16, CODE + 19
BODY = b"\x31\xc0\xc3"
TUS = (ProvenTu("unit", "linker_map", "test.map", "x86_32",
                (TuSectionSpan(".text", CODE, B + 3, executable=True),),
                (TuFunction("caller", CODE, 16), TuFunction("a", A, 3), TuFunction("b", B, 3)),
                image_base=BASE),)


def _link(dead=False, *, a=BODY, b=BODY, constant=0, pointer=None, opcode=0xe8):
    # Model a single unstable partition on equal (reloc_count, size) keys.
    # The dead input participates in the exchange but occupies no output slot.
    group = [A, B] + ([None] if dead else [])
    pivot = (len(group) - 1) // 2
    group[0], group[pivot] = group[pivot], group[0]
    survivor = next(va for va in group if va is not None)
    caller = pack("<BiBiBI", opcode, survivor - CODE - 5, 0xe9, survivor - CODE - 10, 0xb8, constant)
    table = pack("<II", survivor if pointer is None else pointer, constant)
    reloc = pack("<IIHH", DATA - BASE, 12, 0x3000, 0)
    raw = bytearray(pe_file([Sec(".text", caller + b"\xc3" + a + b, COFF_TEXT, va=CODE),
                             Sec(".rdata", table, COFF_RDATA, va=DATA),
                             Sec(".reloc", reloc, COFF_RDATA, va=DATA + 4096)]))
    pack_into("<II", raw, 0x40 + 24 + 96 + 5 * 8, DATA + 4096 - BASE, len(reloc))
    return bytes(raw)


def _judge(target, built, **kwargs):
    with short_temp_dir("icf verdict") as folder:
        project = _Project(Path(folder) / "p")
        wave = project.wave
        step, other = wave.steps
        digest = hashlib.sha1(target, usedforsecurity=False).hexdigest()
        step.hash_list.write_text(f"{digest}  build/{step.version}/game.exe\n", encoding="utf-8")
        step = replace(step, hash_list_sha256=hash_file(step.hash_list))
        project.built[step.version] = built
        after = {v: wave.functions[v] | wave.matched_before[v] for v in wave.versions}
        return judge_mode_a(replace(wave, steps=(step, other)), lambda: after, run=project.link, **kwargs)


@pytest.mark.plant
@pytest.mark.parametrize("peer", ["a", "b"])
def test_pf51_mutated_peer(peer):
    target, built = _link(), _link(True, **{peer: b"\x31\xc1\xc3"})
    image = parse_pe(target)
    report = diagnose_icf_link_drift(image, parse_pe(built), TUS)
    assert not report.pure_icf_survivor_drift and report.non_icf_byte_diffs > 0
    verdict = _judge(target, built, target_image=image, tus=TUS)
    assert not verdict.passed and len(verdict.failures) == 1
    assert "not the original file" in verdict.failures[0]


@pytest.mark.plant
def test_pf52_survivor_flip_never_waives_hash():
    target, built = _link(), _link(True)
    image = parse_pe(target)
    report = diagnose_icf_link_drift(image, parse_pe(built), TUS)
    assert report.pure_icf_survivor_drift and report.flipped_buckets == 1
    assert report.non_icf_byte_diffs == 0
    verdict = _judge(target, built, target_image=image, tus=TUS)
    assert verdict.linked and not verdict.passed and not verdict.accepted
    original, diagnostic = verdict.failures
    assert "not the original file" in original
    assert all(word in diagnostic for word in ("/OPT:ICF", "qsort", "link_order", "/OPT:REF"))


def test_optional_evidence_and_exact_control():
    target = _link()
    assert _judge(target, target, target_image=parse_pe(target), tus=TUS).accepted
    assert len(_judge(target, _link(True)).reasons) == 1


@pytest.mark.parametrize("change", [dict(constant=1), dict(pointer=A + 1), dict(opcode=0xe9)])
def test_extra_unexplained_byte(change):
    report = diagnose_icf_link_drift(parse_pe(_link()), parse_pe(_link(True, **change)), TUS)
    assert not report.pure_icf_survivor_drift and report.non_icf_byte_diffs > 0


def test_immediate_looks_like_branch():
    def image(dest):
        original = parse_pe(_link())
        text, *rest = original.sections
        # MOV EAX, imm32 containing E8 followed by a plausible displacement.
        data = b"\xb8\xe8" + pack("<i", dest - CODE - 6) + text.data[6:]
        return replace(original, sections=(replace(text, data=data), *rest))
    report = diagnose_icf_link_drift(image(A), image(B), TUS)
    assert not report.pure_icf_survivor_drift and report.non_icf_byte_diffs == 1


@pytest.mark.parametrize("kind", ["ADDR32NB", "DIR32NB", "SECREL", None])
def test_rva_requires_recorded_relocation(kind):
    def image(dest):
        fixups = ((DATA, RelocSite(0, kind, "function", "peer")),) if kind else ()
        return replace(parse_pe(_link(pointer=dest - BASE)), fixups=fixups)
    report = diagnose_icf_link_drift(image(A), image(B), TUS)
    assert report.pure_icf_survivor_drift == (kind in ("ADDR32NB", "DIR32NB"))


@pytest.mark.plant
def test_whole_body_exchange_is_not_icf():
    other = b"\x31\xd2\xc3"
    report = diagnose_icf_link_drift(parse_pe(_link(a=other)), parse_pe(_link(True, b=other)), TUS)
    assert not report.pure_icf_survivor_drift and report.non_icf_byte_diffs > 0


def _compare_text(before, after, functions):
    def image(data):
        return parse_pe(pe_file([Sec(".text", data, COFF_TEXT, va=CODE)]))

    span = TuSectionSpan(".text", CODE, CODE + len(before), executable=True)
    tu = replace(TUS[0], sections=(span,), functions=functions)
    return diagnose_icf_link_drift(image(before), image(after), (tu,))


def _call(pc, dest):
    return b"\xe8" + pack("<i", dest - pc - 5) + b"\xc3"


@pytest.mark.plant
def test_plant_exchange_changes_unchanged_callers_result():
    a, b = CODE + 12, CODE + 15
    zero, one = bytes.fromhex("b000c3"), bytes.fromhex("b001c3")
    caller2 = _call(CODE + 6, b)
    report = _compare_text(
        _call(CODE, a) + caller2 + zero + one, _call(CODE, b) + caller2 + one + zero,
        (TuFunction("caller1", CODE, 6), TuFunction("caller2", CODE + 6, 6),
         TuFunction("a", a, 3), TuFunction("b", b, 3)),
    )
    assert not report.pure_icf_survivor_drift and report.non_icf_byte_diffs > 0


@pytest.mark.plant
@pytest.mark.parametrize("code", [
    "e810000000c3", "e910000000c3", "0f8410000000c3", "7410c3", "eb10c3",
    "e010c3", "e110c3", "e210c3", "e310c3", "0f",
])
def test_plant_equal_peer_bytes_do_not_prove_equal_callees(code):
    body = bytes.fromhex(code)
    a, b = CODE + 6, CODE + 6 + len(body)
    # E8 +16 at 401006 and 40100c reaches 40101b and 401021 respectively.
    tail = (body * 2).ljust(21, b"\x90") + bytes.fromhex("b000c3 909090 b001c3")
    report = _compare_text(
        _call(CODE, a) + tail, _call(CODE, b) + tail,
        (TuFunction("caller", CODE, 6), TuFunction("f1", a, len(body)), TuFunction("f2", b, len(body))),
    )
    assert not report.pure_icf_survivor_drift and report.non_icf_byte_diffs > 0


def test_internal_branch_in_identical_peers():
    peers = dict(a=b"\x74\x00\xc3", b=b"\x74\x00\xc3")
    report = diagnose_icf_link_drift(parse_pe(_link(**peers)), parse_pe(_link(True, **peers)), TUS)
    assert report.pure_icf_survivor_drift


@pytest.mark.parametrize("kind", ["REL32", "DIR32", "SECREL"])
def test_decoded_call_must_agree_with_retained_relocation(kind):
    def image(dead):
        pe = parse_pe(_link(dead))
        site = RelocSite(0, kind, "function", "peer")
        return replace(pe, fixups=((CODE + 1, site), *pe.fixups))
    report = diagnose_icf_link_drift(image(False), image(True), TUS)
    assert report.pure_icf_survivor_drift == (kind == "REL32")


def test_no_flip_is_not_drift():
    image = parse_pe(_link())
    report = diagnose_icf_link_drift(image, image, TUS)
    assert not report.pure_icf_survivor_drift and report.flipped_buckets == 0
