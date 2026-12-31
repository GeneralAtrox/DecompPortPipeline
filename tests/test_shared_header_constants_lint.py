"""Planted faults and positive controls for shared-header TU-local constants and include hygiene."""
from __future__ import annotations

import struct

import pytest

from core.tu.data_synth import synthesize_tu_data
from core.tu.model import ProvenTu, TuDataItem, TuFunction, TuSectionSpan
from core.tu.shared_constants import detect_recurring_tu_constants, recurring_item_names
from core.wave.lint_gate import apply_lint_gate, check_source_lint
from core.worker.local import SYSTEM_PROMPT
from core.worker.sandbox import CheckResult
from core.worker.sealed_text import SealedText
from formats.base import BinaryImage, SectionView
from games.bw1.lint_plants import _Checkout, _BODY, _HALL
from matching.linked_target import LinkedTarget
from modes.mode_a.lint import LintPolicy, UnitManifest, lint_change, lint_source
from modes.mode_a.lint_shared_consts import (
    extract_file_constants,
    index_header_constants,
    lint_shared_constants,
    mid_file_includes,
)

_MATH_HDR = """\
#pragma once
#include <math.h>
static const float NumDaysInYear = 365.25f;
static const float SecondsInDay = 86400.0f;
static const float OneOverLogHalf = 1.0f / (float)log(0.5);
static const float EighthScale = 0.125f;
static const float PI_OVER_2 = 1.57079633f;
static const int ZeroCount = 0;
"""

_POINT_HDR = """\
#pragma once
struct LHPoint { int x, y, z; LHPoint(int a, int b, int c); };
struct LH3DColor { unsigned char r, g, b, a; LH3DColor(unsigned char r, unsigned char g, unsigned char b, unsigned char a); };
static const LHPoint ZeroPoint(0, 0, 0);
static const LH3DColor White(255, 255, 255, 255);
"""


def _index():
    return index_header_constants(
        [("src/Common/MathConstants.h", _MATH_HDR), ("src/Common/LHPoint.h", _POINT_HDR)],
        known_headers=("src/Common/MathConstants.h", "src/Common/LHPoint.h", "src/Common/TrackedHelper.h"),
    )


def test_worker_system_prompt_carries_shared_header_constants_rules():
    assert "shared-header constants" in SYSTEM_PROMPT
    assert ".CRT$XCU" in SYSTEM_PROMPT
    assert "mid-file" in SYSTEM_PROMPT
    assert "*Inline.h" in SYSTEM_PROMPT or "Inline.h" in SYSTEM_PROMPT


@pytest.mark.plant
@pytest.mark.parametrize("cpp_decl", [
    "static const float NumDaysInYear = 365.25f;",
    "static const float DaysPerYear = 365.25f;",
    "const float SecsPerDay = 60.0f * 60.0f * 24.0f;",
    "static const float ReciprocalLogHalf = 1.0f / (float)log(0.5);",
    "static const float OneOnLogHalf = -1.44269504f;",
    "static const float ScaleEighth = 1.0f / 8.0f;",
    "static const float HalfPi = 3.14159265f / 2.0f;",
    "static const LHPoint DefaultZeroPoint(0, 0, 0);",
    "static const LHPoint OriginPt = { 0, 0, 0 };",
    "static const LHPoint OriginPt2 = LHPoint(0.0f, 0.0f, 0.0f);",
    "static const LH3DColor ColorWhite(255, 255, 255, 255);",
    "static const int ZeroCount = 0;",
])
def test_plant_shared_header_constant_copy_or_rename_rejected(cpp_decl):
    src = f'#include "Unit.h"\n{cpp_decl}\nint Tick() {{ return 3; }}\n'
    findings = lint_shared_constants(src, "src/Unit.cpp", _index())
    assert any(f.rule == "shared-header-constant" for f in findings), findings
    report = lint_source(src, "src/Unit.cpp", LintPolicy(header_constants=_index()))
    assert not report.passed and any(f.rule == "shared-header-constant" for f in report.bans)


def test_controls_ordinary_scalars_and_class_static_members_allowed():
    src = """\
#include "MathConstants.h"
static const int LocalZero = 0;
static const float LocalOne = 1.0f;
static const float UniqueConstant = 42.125f;
const float Foo::NumDaysInYear = 365.25f;
extern const float SecondsInDay;
int Tick() { return LocalZero + 3; }
"""
    findings = lint_shared_constants(src, "src/Unit.cpp", _index())
    assert findings == [], findings


@pytest.mark.plant
def test_plant_removed_shared_constants_include_replaced_by_local_static():
    before = '#include "MathConstants.h"\nint Tick() { return 3; }\n'
    after = "static const float LocalScale = 99.5f;\nint Tick() { return 3; }\n"
    manifest = UnitManifest(frozenset({"unit.cpp"}), frozenset({"src/unit.cpp", "src/common/mathconstants.h"}))
    policy = LintPolicy(header_constants=_index())
    reports = lint_change({"src/Unit.cpp": after}, manifest, policy, before={"src/Unit.cpp": before})
    assert not reports["src/Unit.cpp"].passed
    assert any(f.rule == "removed-shared-include" for f in reports["src/Unit.cpp"].bans)


@pytest.mark.plant
def test_plant_mid_file_include_rejected_and_table_inc_allowed():
    bad_after_fn = '#include "Unit.h"\nint Foo() { return 2; }\n#include "MathConstants.h"\n'
    bad_after_var = '#include "Unit.h"\nint GlobalCount = 5;\n#include "MathConstants.h"\n'
    for bad in (bad_after_fn, bad_after_var):
        hits = mid_file_includes(bad, "src/Unit.cpp")
        assert len(hits) == 1 and hits[0].rule == "mid-file-include"
        assert check_source_lint(bad)

    good_top = (
        "#define WIN32_LEAN_AND_MEAN\n"
        "struct ForwardOnly;\n"
        'extern "C" {\n#include "Unit.h"\n}\n'
        '#include "MathConstants.h"\n'
        "int Foo() { return 2; }\n"
        '#include "GeneratedTable.inc"\n'
        "#if 0\n#include \"Disabled.h\"\n#endif\n"
    )
    assert mid_file_includes(good_top, "src/Unit.cpp") == []


@pytest.mark.plant
def test_plant_invented_helper_and_inline_headers_rejected():
    for bad_inc in ("FooInline.h", "dir/FooHelpers.h", "BarHelper.hpp", "BazInlines.h"):
        src = f'#include "{bad_inc}"\nint Foo() {{ return 2; }}\n'
        hits = lint_shared_constants(src, "src/Unit.cpp", _index())
        assert any(f.rule == "invented-helper-header" for f in hits), (bad_inc, hits)
        assert check_source_lint(src)

    # Pre-existing tracked helper header is allowed when listed in known_headers.
    tracked = '#include "TrackedHelper.h"\nint Foo() { return 2; }\n'
    assert lint_shared_constants(tracked, "src/Unit.cpp", _index()) == []

    # UnitManifest refuses newly invented *Inline.h/*Helpers.h without exact __FILE__ evidence.
    manifest = UnitManifest(
        frozenset({"unit.cpp"}),
        frozenset({"src/unit.cpp"}),
        evidence={
            "src/FooInline.h": ("RTTI", "class FooInline"),
            "src/RealInline.h": ("__FILE__", r"C:\Game\RealInline.h"),
        },
    )
    assert manifest.refusal("src/FooInline.h") is not None
    assert manifest.refusal("src/RealInline.h") is None


@pytest.mark.plant
def test_plant_lint_gate_rejects_sealed_header_constant_copy():
    sealed = (SealedText.of("MathConstants.h", _MATH_HDR),)
    dirty = b'#include "MathConstants.h"\nstatic const float OneOnLogHalf = 1.0f / (float)log(0.5);\nint Foo() { return 2; }\n'
    clean = b'#include "MathConstants.h"\nint Foo() { return 2; }\n'
    passed = CheckResult(1.0, verified=True, cfg_matches=True)
    gated_dirty = apply_lint_gate(passed, dirty, sealed_files=sealed)
    assert not gated_dirty.verified and gated_dirty.lint_rejected
    assert "OneOverLogHalf" in gated_dirty.detail
    gated_clean = apply_lint_gate(passed, clean, sealed_files=sealed)
    assert gated_clean.verified and not gated_clean.lint_rejected


@pytest.mark.plant
def test_plant_cross_tu_recurring_constants_and_crt_xcu_refused_by_data_synth():
    # Two TUs share identical non-trivial 365.25f in .rdata + recurring .CRT$XCU initializer + .bss slot,
    # while TU1 also owns one unique 4-byte non-recurring constant (9999).
    f365 = struct.pack("<f", 365.25)
    uniq = struct.pack("<i", 9999)
    triv = struct.pack("<i", 1)
    text = SectionView(1, ".text", 0x405000, 12, 0, b"\xc3" * 12, executable=True)
    rdata = SectionView(2, ".rdata", 0x401000, 16, 0, f365 + uniq + f365 + triv, readonly=True)
    xcu = SectionView(3, ".CRT$XCU", 0x402000, 8, 0, struct.pack("<II", 0x403000, 0x403100), readonly=True)
    bss = SectionView(4, ".bss", 0x404000, 8, 0, b"", bss=True)
    image = BinaryImage("pe", "x86_32", "little", (text, rdata, xcu, bss), binary_id="test.exe")

    tu1 = ProvenTu(
        unit_id="tu_a.cpp", arch="x86_32", provenance="pdb_dbi", source_artifact="test.pdb",
        sections=(
            TuSectionSpan(".text", 0x405000, 0x405004),
            TuSectionSpan(".rdata", 0x401000, 0x401008),
            TuSectionSpan(".CRT$XCU", 0x402000, 0x402004),
            TuSectionSpan(".bss", 0x404000, 0x404004),
        ),
        functions=(TuFunction("_FnA", 0x405000, 4, ".text"),),
        data_items=(
            TuDataItem("_NumDaysInYear", 0x401000, 4, ".rdata", is_static=True, readonly=True),
            TuDataItem("_UniqueMagic", 0x401004, 4, ".rdata", is_static=True, readonly=True),
            TuDataItem("??__EOneOverLogHalf@@YAXXZ", 0x402000, 4, ".CRT$XCU", is_static=True, readonly=True),
            TuDataItem("_OneOverLogHalf", 0x404000, 4, ".bss", is_static=True, bss=True),
        ),
    )
    tu2 = ProvenTu(
        unit_id="tu_b.cpp", arch="x86_32", provenance="pdb_dbi", source_artifact="test.pdb",
        sections=(
            TuSectionSpan(".text", 0x405004, 0x405008),
            TuSectionSpan(".rdata", 0x401008, 0x401010),
            TuSectionSpan(".CRT$XCU", 0x402004, 0x402008),
            TuSectionSpan(".bss", 0x404004, 0x404008),
        ),
        functions=(TuFunction("_FnB", 0x405004, 4, ".text"),),
        data_items=(
            TuDataItem("_DaysInYear", 0x401008, 4, ".rdata", is_static=True, readonly=True),
            TuDataItem("_TrivialOne", 0x40100C, 4, ".rdata", is_static=True, readonly=True),
            TuDataItem("??__EOneOverLogHalf@@YAXXZ", 0x402004, 4, ".CRT$XCU", is_static=True, readonly=True),
            TuDataItem("_OneOverLogHalf", 0x404004, 4, ".bss", is_static=True, bss=True),
        ),
    )

    recurring = detect_recurring_tu_constants((tu1, tu2), image)
    names = recurring_item_names(recurring)
    assert "_NumDaysInYear" in names and "_DaysInYear" in names
    assert "??__EOneOverLogHalf@@YAXXZ" in names and "_OneOverLogHalf" in names
    assert "_UniqueMagic" not in names and "_TrivialOne" not in names

    # data_synth refuses recurring shared-header constants/initializers while still permitting unique items.
    tu1_only_uniq = ProvenTu(
        unit_id="tu_c.cpp", arch="x86_32", provenance="pdb_dbi", source_artifact="test.pdb",
        sections=(
            TuSectionSpan(".text", 0x405008, 0x40500C),
            TuSectionSpan(".rdata", 0x401004, 0x401008),
            TuSectionSpan(".bss", 0x404000, 0x404004),
        ),
        functions=(TuFunction("_FnC", 0x405008, 4, ".text"),),
        data_items=(
            TuDataItem("_UniqueMagic", 0x401004, 4, ".rdata", is_static=True, readonly=True),
            TuDataItem("_OneOverLogHalf", 0x404000, 4, ".bss", is_static=True, bss=True),
        ),
    )
    synth = synthesize_tu_data(tu1_only_uniq, LinkedTarget(image), shared_constants=names)
    assert synth.synthesized == ("_UniqueMagic",)
    assert synth.refused == ("_OneOverLogHalf",)


@pytest.mark.plant
def test_plant_bw1_lint_catches_copied_header_constant_and_mid_file_include(tmp_path):
    repo = _Checkout(tmp_path)
    shared = {"src/Black/MathConstants.h": _MATH_HDR}
    code_bad_const, out_const = repo.judge(
        shared | {_HALL: '// BW1W120 0x00c4f1a0\nstatic const float ReciprocalLogHalf = 1.0f / (float)log(0.5);\n' + _BODY},
        _HALL,
    )
    assert code_bad_const == 1 and "shared-header-constant" in out_const

    code_mid, out_mid = repo.judge(
        shared | {_HALL: _BODY + '#include "MathConstants.h"\n'},
        _HALL,
    )
    assert code_mid == 1 and "mid-file-include" in out_mid
