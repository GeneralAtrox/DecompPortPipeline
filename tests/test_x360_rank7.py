"""Full Xenon function extents, embedded compiler records and inferred probe targets."""
from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import replace

import pytest

import dp
from compilers.x360 import drivers as x360_drivers, matrix as x360_matrix
from compilers.fingerprint import fingerprint_image
from compilers.msvc.modern import xenon_clues
from compilers.plants import run_compiler_plants
from compilers.msvc.rich import compilers_in, rich_header
from compilers.x360.probe import function_size, probe_program, read_anchor_file
from formats.base import FormatError
from formats.coff_object import parse_coff_object
from formats.coff_ppc import REL24
from formats.xbox_xbe_xex import parse_xex
from formats.xenon_pe import HIGH_ADJUSTED, LOW, WORD, parse_xenon_pe
from matching.x360 import source as x360_source, unit as x360_unit
from matching.x360.binding import INSTRUCTION, KnownNames
from matching.x360.code import Field, Target
from matching.x360.forged import (
    BODY, BODY_VA, REFHI, body_candidate, body_verdict, forged_object, forged_pe, judge_forged, words, wrap_xex,
)
from matching.x360.programs import OLD, RECIPES, Recipe, build
from matching.x360.unit import LinkedCode, ObjectCode
from matching.x360.verify import EXACT, HARNESS, MISMATCH, verify_function


@pytest.mark.plant
@pytest.mark.parametrize("linked", [False, True])
@pytest.mark.parametrize("tail", [b"", bytes(4), BODY[4:5], BODY[4:6], BODY[4:7]])
def test_declared_body_must_be_complete(linked, tail):
    damaged = BODY[:4] + tail
    for size in {len(BODY), len(damaged)}:
        verdict = body_verdict(damaged, linked, size)
        assert verdict.verdict == MISMATCH and INSTRUCTION in verdict.kinds


@pytest.mark.parametrize("linked", [False, True])
def test_zero_alignment_after_the_declared_body_is_allowed(linked):
    assert body_verdict(BODY + bytes(8), linked).verdict == (HARNESS if linked else EXACT)


@pytest.mark.plant
@pytest.mark.parametrize("linked", [False, True])
def test_virtual_zero_fill_cannot_supply_a_missing_byte(linked):
    body = words(0x38600007, 0x48000000)  # a branch to itself ends with a zero byte
    image = parse_xenon_pe(forged_pe(body))
    code = body_candidate(body, linked)

    def cut(owner):
        text, pdata = owner.sections
        return replace(owner, sections=(replace(text, data=text.data[:-1]), pdata))

    if isinstance(code, LinkedCode):
        code.image = cut(code.image)
    else:
        code = ObjectCode(cut(code.unit))
    assert verify_function(code, "f", image, BODY_VA, len(body)).verdict == MISMATCH


@pytest.mark.plant
@pytest.mark.parametrize("rows", [[(1, 0, 10)], [(0, 1, REFHI), (0, 0, REFHI)]])
def test_coff_instruction_relocations_must_be_aligned_and_unique(rows):
    symbols = [("f", 0, 1, True), ("other", 0, 0, True)]
    own = original = BODY
    if len(rows) == 2:
        own = words(0x3D600000, 0x4E800020)
        original = words(0x3D608201, 0x4E800020)
        valid = forged_object(own, b"", rows[1:], symbols)
        assert judge_forged(valid, (original, b""), {}).verdict == EXACT
    obj = forged_object(own, b"", rows, symbols)
    verdict = judge_forged(obj, (original, b""), {})
    assert verdict.verdict == MISMATCH and INSTRUCTION in verdict.kinds


@pytest.mark.plant
@pytest.mark.parametrize("offset", [-4, 8])
def test_instruction_field_outside_compiled_code(offset, monkeypatch):
    # Index -1 would read the final branch and add four to -4, apparently reaching f.
    body = words(0x38600007, 0x48000004)
    code = body_candidate(body, False)
    fn = code.function("f")
    field = Field(offset, REL24, Target("self", "f", 0))
    monkeypatch.setattr(code, "function", lambda name: replace(fn, fields=(field,)))
    verdict = verify_function(code, "f", parse_xenon_pe(forged_pe(body)), BODY_VA, len(body))
    assert verdict.verdict == MISMATCH and INSTRUCTION in verdict.kinds


def _linked_with_relocs(body, rows, mocked, monkeypatch):
    pe = bytearray(forged_pe(body))
    if mocked:
        monkeypatch.setattr(x360_unit, "base_relocations", lambda image: iter(rows))
    else:
        # Add a third section with a page of real PE base relocation records.
        entries = []
        for va, kind, low in rows:
            number = {LOW: 2, WORD: 3, HIGH_ADJUSTED: 4}[kind]
            entries.append(number << 12 | (va & 0xFFF))
            if kind == HIGH_ADJUSTED:
                entries.append(low)
        if len(entries) % 2:
            entries.append(0)
        size = 8 + 2 * len(entries)
        struct.pack_into("<H", pe, 0x106, 3)
        struct.pack_into("<8s6I2HI", pe, 0x188, b".reloc", size, len(pe), size, len(pe), 0, 0, 0, 0, 0x42000040)
        pe += struct.pack(f"<II{len(entries)}H", 0, size, *entries)
    plain = body_candidate(body, False).unit
    return LinkedCode(bytes(pe), f" 0001:00000000 f {BODY_VA:08x} f unit.obj", plain)


_SELF_ADDRESS = words(0x3D608200, 0x396B0200)  # lis/addi form the address of f
_HALVES = [(BODY_VA, HIGH_ADJUSTED, 0x200), (BODY_VA + 4, LOW, 0)]


@pytest.mark.plant
@pytest.mark.parametrize("mocked", [False, True])
@pytest.mark.parametrize("body,rows", [
    (BODY, [(BODY_VA + 1, WORD, 0)]),
    (BODY, [(BODY_VA + 7, LOW, 0)]),
    (BODY, [(BODY_VA + 2, WORD, 0)]),
    (_SELF_ADDRESS, [(BODY_VA, WORD, 0), *_HALVES]),
    (_SELF_ADDRESS, [*_HALVES, (BODY_VA + 2, HIGH_ADJUSTED, 0x200)]),
])
def test_ltcg_malformed_base_relocations(body, rows, mocked, monkeypatch):
    image = parse_xenon_pe(forged_pe(body))
    with pytest.raises(FormatError, match="relocation"):
        code = _linked_with_relocs(body, rows, mocked, monkeypatch)
        verify_function(code, "f", image, BODY_VA, len(body))


@pytest.mark.parametrize("shift", [0, 2])
def test_ltcg_split_relocations_at_word_or_halfword(shift, monkeypatch):
    rows = [(va + shift, kind, low) for va, kind, low in _HALVES]
    code = _linked_with_relocs(_SELF_ADDRESS, rows, False, monkeypatch)
    image = parse_xenon_pe(forged_pe(_SELF_ADDRESS))
    assert verify_function(code, "f", image, BODY_VA, len(_SELF_ADDRESS)).verdict == HARNESS


def test_ltcg_aligned_word_relocation_after_return(monkeypatch):
    body = words(0x4E800020, BODY_VA)
    code = _linked_with_relocs(body, [(BODY_VA + 4, WORD, 0)], False, monkeypatch)
    image = parse_xenon_pe(forged_pe(body))
    assert verify_function(code, "f", image, BODY_VA, len(body)).verdict == HARNESS


def _basic_with_gap(pe, at):
    # Omit one zero, leaving stored bytes on each side.
    assert pe[at] == 0
    head = bytearray(wrap_xex(pe, False)[:0x180])
    struct.pack_into(">IHH4I", head, 0x20, 24, 0, 1, at, 1, len(pe) - at - 1, 0)
    return parse_xex(bytes(head) + pe[:at] + pe[at + 1:])


@pytest.mark.plant
@pytest.mark.parametrize("linked", [False, True])
@pytest.mark.parametrize("parse", [
    parse_xenon_pe, lambda pe: parse_xenon_pe(pe, image_base=0x82000000),
    lambda pe: parse_xex(wrap_xex(pe, False)), lambda pe: parse_xex(wrap_xex(pe, True)),
    lambda pe: _basic_with_gap(pe, 0x207),
], ids=["pe", "memory", "plain", "basic", "basic_gap"])
def test_original_code_requires_raw_bytes(linked, parse):
    body = words(0x38600007, 0x48000000)
    pe = bytearray(forged_pe(body))
    struct.pack_into("<I", pe, 0x138 + 16, 7)  # VirtualSize remains eight
    image = parse(bytes(pe))
    assert image.read_va(BODY_VA, len(body)) == body
    verdict = verify_function(body_candidate(body, linked), "f", image, BODY_VA, len(body))
    assert verdict.verdict == MISMATCH and INSTRUCTION in verdict.kinds


@pytest.mark.plant
@pytest.mark.parametrize("linked", [False, True])
@pytest.mark.parametrize("gap", [0x202, 0x207, 0x208])
def test_basic_xex_fill_is_refused_only_inside_code(linked, gap):
    body = words(0x38600007, 0x48000000)
    image = _basic_with_gap(forged_pe(body), gap)
    assert image.read_va(BODY_VA, len(body)) == body
    verdict = verify_function(body_candidate(body, linked), "f", image, BODY_VA, len(body))
    assert verdict.verdict == (MISMATCH if gap < 0x208 else HARNESS if linked else EXACT)


@pytest.mark.parametrize("linked", [False, True])
def test_handler_prefix_and_funclet_are_compared_beyond_main_body(linked):
    compiler, reason = x360_drivers.find_compiler(OLD)
    assert compiler, reason
    recipe = Recipe(OLD, x360_matrix._HANDLED, "?guarded@@YAHH@Z", ("/O2", "/Gy", "/EHsc"), ltcg=linked)
    with x360_drivers.staged(compiler) as stage:
        program = build(stage, recipe)
    request, harness = program.request, program.harness
    code = (LinkedCode(harness.dll, harness.map_text, harness.unit()) if harness
            else ObjectCode(parse_coff_object(program.candidate, "", "")))
    function = code.function(request.name)
    assert function.entry == 8 and len(function.unwind) == 2
    assert function.unwind[1].begin_va >= function.entry + request.size

    def judge(image):
        return verify_function(code, request.name, image, request.va, request.size, KnownNames(image, request.known))

    image = request.image
    assert judge(image).verdict == (HARNESS if linked else EXACT)
    section = image.section_at(request.va)
    damaged = bytearray(section.data)
    damaged[request.va - section.va - function.entry + function.unwind[1].end_va - 1] ^= 1
    sections = tuple(replace(s, data=bytes(damaged)) if s is section else s for s in image.sections)
    assert not judge(replace(image, sections=sections)).accepted


@pytest.mark.plant
@pytest.mark.parametrize("product,build", [(171, "ordinary"), (175, "ltcg")])
def test_probe_uses_the_same_pe_in_both_xex_layouts(product, build, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(x360_drivers, "installed_compilers", lambda: ([], {}))
    anchors = tmp_path / "anchors.json"
    anchors.write_text(json.dumps({"anchors": [{"va": hex(BODY_VA)}]}))
    pe = forged_pe(product=product)
    reports, fingerprints = [], []
    for data in (pe, wrap_xex(pe, False), wrap_xex(pe, True)):
        path = tmp_path / "one.bin"
        path.write_bytes(data)
        args = ["x360-probe", "--xex-or-pe", str(path), "--anchors", str(anchors), "--static", "--json"]
        assert dp.main(args) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["sha256"] == hashlib.sha256(data).hexdigest()
        assert report["targets"][0]["build"] == build
        assert report["gaps"][0]["reason"] == "x360_1600_11886"
        reports.append((report["compilers"], report["targets"], report["gaps"]))
        image = parse_xenon_pe(pe) if data == pe else parse_xex(data)
        fingerprints.append(fingerprint_image(data, image))
    assert reports[0] == reports[1] == reports[2]
    assert fingerprints[0].confidence == 0.99
    assert fingerprints[0] == fingerprints[1] == fingerprints[2]


@pytest.mark.plant
@pytest.mark.parametrize("offset,bit", [(0x20, 1), (0x84, 1), (0x90, 1), (0x94, 2), (0x94, 1)])
def test_damaged_rich_record_has_no_authority(offset, bit):
    data = bytearray(forged_pe())
    data[offset] ^= bit
    pe = bytes(data)
    assert not xenon_clues(pe)
    assert not rich_header(pe) and not compilers_in(pe)
    assert fingerprint_image(pe, parse_xenon_pe(pe)).confidence == 0
    report = probe_program(pe, parse_xenon_pe(pe), "one", [(BODY_VA, 0)])
    assert not report["compilers"] and not report["gaps"]
    assert report["targets"][0]["build"] == "unknown"


def test_checksum_valid_zero_count_is_no_evidence():
    pe = forged_pe(count=0)
    assert not xenon_clues(pe) and not compilers_in(pe)


@pytest.mark.plant
def test_compiler_plants_include_valid_rich_controls():
    report = run_compiler_plants()
    assert report.passed, report


@pytest.mark.parametrize("linked", [False, True])
@pytest.mark.parametrize("leaf", [False, True])
def test_inferred_and_explicit_anchors_make_the_same_request(leaf, linked, tmp_path, monkeypatch):
    compiler, reason = x360_drivers.find_compiler(OLD)
    assert compiler, reason
    recipe = (Recipe(OLD, 'extern "C" int f(int n) { return n + 7; }', "f", ("/O2", "/Gy"), ltcg=linked)
              if leaf else RECIPES["C04" if linked else "C01"])
    calls = []
    check = x360_source.check_source

    def record(stage, request):
        calls.append(request)
        return check(stage, request)

    monkeypatch.setattr(x360_source, "check_source", record)
    monkeypatch.setattr(x360_matrix, "compiled_traits", lambda *_: {})
    with x360_drivers.staged(compiler) as stage:
        program = build(stage, recipe)
        request = program.request
        assert bool(request.image.pdata.at(request.va)) != leaf
        assert function_size(request.image, request.va) == request.size
        assert rich_header(program.linked.dll)
        (tmp_path / "unit.cpp").write_bytes(recipe.source.encode())
        for name, text in recipe.headers.items():
            (tmp_path / name).write_bytes(text.encode())
        row = {"va": hex(request.va), "name": recipe.name, "source": "unit.cpp",
               "headers": {name: name for name in recipe.headers}}
        path = tmp_path / "anchors.json"
        flags = (*recipe.flags, "/GL") if linked else recipe.flags
        results = []
        for entry in ({**row, "size": request.size}, row):
            path.write_text(json.dumps({"anchors": [entry]}))
            targets, anchors = read_anchor_file(path)
            report = probe_program(program.linked.dll, request.image, "one", targets)
            resolved, ready = read_anchor_file(path, image=request.image)
            assert resolved == [(request.va, request.size)] and ready[0].size == report["targets"][0]["size"]
            result = x360_matrix._judge(stage, flags, request.image, report["habits"], anchors, request.known)
            results.append(replace(result, seconds=0))
        assert calls[0] == calls[1] and calls[0].ltcg == linked
        assert results[0] == results[1] and results[0].matched == (recipe.name,)


@pytest.mark.parametrize("offset", [1, 4, 8])
def test_inference_refuses_invalid_boundaries(offset):
    with pytest.raises(ValueError):
        function_size(parse_xenon_pe(forged_pe()), BODY_VA + offset)
