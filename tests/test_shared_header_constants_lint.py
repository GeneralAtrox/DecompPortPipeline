"""Planted faults and positive controls for shared-header TU-local constants and include hygiene."""
from __future__ import annotations

import struct
from dataclasses import replace
from types import SimpleNamespace

import pytest

from core.tu.data_synth import synthesize_tu_data
from core.tu.model import ProvenTu, TuDataItem, TuFunction, TuSectionSpan
from core.tu.shared_constants import detect_recurring_tu_constants, recurring_item_names
from core.wave import check
from core.wave.lint_gate import apply_lint_gate, check_source_lint
from core.worker.local import SYSTEM_PROMPT
from core.worker.policy import SourcePolicy
from core.worker.sandbox import CheckResult
from core.worker.sealed_text import SealedText
from formats.base import BinaryImage, SectionView
from games.bw1.lint_plants import _Checkout, _BODY, _HALL, _ROOM, _write
from games.bw1.split_plants import _git
from matching.linked_target import LinkedTarget
from modes.mode_a.lint import LintPolicy, UnitManifest, lint_change, lint_source
from modes.mode_a.lint_integration import (
    audit_integration,
    cross_tu_duplicate_constants,
    cross_tu_duplicate_helpers,
)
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
    "int f() { static const float Days = 365.25f; return (int)Days; }",
    "int f() { static constexpr float Days = 365.25f; return (int)Days; }",
    "static const float z = 0.0f, Days = 365.25f;",
    "constexpr float Days = 365.25f;",
    "namespace { float Days = 365.25f; }",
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
namespace { extern float Days; }
float External = 365.25f;
float Read() { const float Days = 365.25f; return Days; }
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
    for bad in (bad_after_fn, bad_after_var, 'extern "C" { int Foo() { return 2; } }\n#include "Math.h"',
                'int Global;\n#include "H.h"'):
        hits = mid_file_includes(bad, "src/Unit.cpp")
        assert len(hits) == 1 and hits[0].rule == "mid-file-include"
        assert check_source_lint(bad)

    good_top = (
        "#define WIN32_LEAN_AND_MEAN\n"
        "struct ForwardOnly;\n"
        "struct __declspec(novtable) Base { virtual void f() = 0; };\n"
        "extern int Global; int Foo(int); int Bar(int n = 1); typedef int I; using J = I;\n"
        "void Call(int (*callback)(int));\n"
        'extern "C" {\n#include "Unit.h"\n}\n'
        '#include "MathConstants.h"\n'
        "int Foo() { return 2; }\n"
        '#include "GeneratedTable.inc"\n'
        "#if 0\n#include \"Disabled.h\"\n#endif\n"
    )
    assert mid_file_includes(good_top, "src/Unit.cpp") == []


@pytest.mark.plant
def test_plant_invented_helper_and_inline_headers_rejected():
    sealed = (SealedText.of("MathConstants.h", _MATH_HDR),)
    for bad_inc in ("FooInline.h", "dir/FooHelpers.h", "BarHelper.hpp", "BazInlines.h", "FooUtils.h", "MathUtil.h"):
        src = f'#include "{bad_inc}"\nint Foo() {{ return 2; }}\n'
        hits = lint_shared_constants(src, "src/Unit.cpp", _index())
        assert any(f.rule == "invented-helper-header" for f in hits), (bad_inc, hits)
        assert check_source_lint(src)
    for bad_const_inc in ("ExtraConstants.h", "LocalConsts.hpp"):
        src = f'#include "{bad_const_inc}"\nint Foo() {{ return 2; }}\n'
        hits = lint_shared_constants(src, "src/Unit.cpp", _index())
        assert any(f.rule == "invented-helper-header" for f in hits), (bad_const_inc, hits)
        assert check_source_lint(src, sealed_files=sealed)

    # Pre-existing tracked helper/constants header is allowed when listed in known_headers.
    for tracked_inc in ("TrackedHelper.h", "MathConstants.h"):
        tracked = f'#include "{tracked_inc}"\nint Foo() {{ return 2; }}\n'
        assert lint_shared_constants(tracked, "src/Unit.cpp", _index()) == []

    # UnitManifest refuses newly invented *Inline/*Helpers/*Utils/*Constants without exact __FILE__ evidence.
    manifest = UnitManifest(
        frozenset({"unit.cpp"}),
        frozenset({"src/unit.cpp"}),
        evidence={
            "src/FooInline.h": ("RTTI", "class FooInline"),
            "src/FooUtils.h": ("RTTI", "class FooUtils"),
            "src/DupConstants.h": ("PEF", "DupConstants"),
            "src/RealInline.h": ("__FILE__", r"C:\Game\RealInline.h"),
        },
    )
    assert manifest.refusal("src/FooInline.h") is not None
    assert manifest.refusal("src/FooUtils.h") is not None
    assert manifest.refusal("src/DupConstants.h") is not None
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

    def unit(i, days, other):
        fn, data, init, slot = 0x405000 + i * 4, 0x401000 + i * 8, 0x402000 + i * 4, 0x404000 + i * 4
        return ProvenTu(
            f"tu_{i}.cpp", "pdb_dbi", "test.pdb", "x86_32",
            (TuSectionSpan(".text", fn, fn + 4), TuSectionSpan(".rdata", data, data + 8),
             TuSectionSpan(".CRT$XCU", init, init + 4), TuSectionSpan(".bss", slot, slot + 4)),
            (TuFunction(f"_Fn{i}", fn, 4, ".text"),),
            (TuDataItem(days, data, 4, ".rdata", is_static=True, readonly=True),
             TuDataItem(other, data + 4, 4, ".rdata", is_static=True, readonly=True),
             TuDataItem("??__EOneOverLogHalf@@YAXXZ", init, 4, ".CRT$XCU", is_static=True, readonly=True),
             TuDataItem("_OneOverLogHalf", slot, 4, ".bss", is_static=True, bss=True)),
        )

    tu1 = unit(0, "_NumDaysInYear", "_UniqueMagic")
    tu2 = unit(1, "_DaysInYear", "_TrivialOne")
    recurring = detect_recurring_tu_constants((tu1, tu2), image)
    names = recurring_item_names(recurring)
    assert "_NumDaysInYear" in names and "_DaysInYear" in names
    assert "??__EOneOverLogHalf@@YAXXZ" in names and "_OneOverLogHalf" in names
    assert "_UniqueMagic" not in names and "_TrivialOne" not in names

    # data_synth refuses recurring shared-header constants/initializers while still permitting unique items.
    tu1_only_uniq = replace(
        tu1, data_items=(tu1.data_items[1], tu1.data_items[3]),
        sections=(tu1.sections[0], TuSectionSpan(".rdata", 0x401004, 0x401008), tu1.sections[3]),
    )
    synth = synthesize_tu_data(tu1_only_uniq, LinkedTarget(image), shared_constants=names)
    assert synth.synthesized == ("_UniqueMagic",)
    assert synth.refused == ("_OneOverLogHalf",)


@pytest.mark.plant
def test_plant_bw1_lint_catches_copied_header_constant_mid_file_and_unbacked_header(tmp_path):
    repo = _Checkout(tmp_path)
    # Existing header Hall.h holds shared constants (pre-existing in repo base commit).
    shared = {"src/Black/Hall.h": "class Hall { public: int Get(); };\n" + _MATH_HDR}
    code_bad_const, out_const = repo.judge(
        shared | {_HALL: '// BW1W120 0x00c4f1a0\nstatic const float ReciprocalLogHalf = 1.0f / (float)log(0.5);\n' + _BODY},
        _HALL,
    )
    assert code_bad_const == 1 and "shared-header-constant" in out_const

    code_mid, out_mid = repo.judge(
        shared | {_HALL: _BODY + '#include "Hall.h"\n'},
        _HALL,
    )
    assert code_mid == 1 and "mid-file-include" in out_mid

    # Brand-new invented *Utils.h added in PR must be refused (never whitelisted by working tree scan).
    code_new_hdr, out_new_hdr = repo.judge(
        {"src/Black/HallUtils.h": "static inline int AddOne(int v) { return v + 1; }\n",
         _HALL: '#include "HallUtils.h"\n' + _BODY},
    )
    assert code_new_hdr == 1 and "invented-file" in out_new_hdr and "invented-helper-header" in out_new_hdr


@pytest.mark.plant
def test_plant_integration_stage_new_headers_and_cross_tu_factorization():
    helper_a = (
        "static float ClampRatio(float val, float hi) {\n"
        "    float scaled = val * 0.125f;\n"
        "    if (scaled > hi) { scaled = hi; }\n"
        "    return scaled + 1.0f;\n"
        "}\n"
        "static const float RepeatedScale = 365.25f;\n"
    )
    helper_b = (
        "static inline float ClampRenamed(float x, float limit) {\n"
        "    float temp = x * 0.125f;\n"
        "    if (temp > limit) { temp = limit; }\n"
        "    return temp + 1.0f;\n"
        "}\n"
        "static const float YearDays = 365.25f;\n"
    )
    # 1. Duplicate helpers (even alpha-renamed) + duplicate constants + unbacked new headers all rejected.
    report = audit_integration(
        {
            "src/UnitA.cpp": helper_a,
            "src/UnitB.cpp": helper_b,
            "src/NewBrandHeader.h": "struct NewBrandHeader { int x; };\n",
            "src/UnitUtils.h": "inline int util(int a) { return a + 1; }\n",
        },
        present_files=("src/UnitA.cpp", "src/UnitB.cpp", "src/Existing.h"),
    )
    assert not report.passed
    rules = {(path, f.rule) for path, f in report.bans}
    assert ("src/NewBrandHeader.h", "unbacked-new-header") in rules
    assert ("src/UnitUtils.h", "unbacked-new-header") in rules
    assert ("src/UnitA.cpp", "duplicate-cross-tu-helper") in rules
    assert ("src/UnitB.cpp", "duplicate-cross-tu-helper") in rules
    assert ("src/UnitA.cpp", "duplicate-cross-tu-constant") in rules
    assert ("src/UnitB.cpp", "duplicate-cross-tu-constant") in rules

    # 2. lint_change bans new duplicates (incl. body-edited stubs) while keeping pre-existing duplicates as review.
    manifest = UnitManifest(frozenset({"unita.cpp", "unitb.cpp"}), frozenset({"src/unita.cpp", "src/unitb.cpp"}))
    changed = lint_change({"src/UnitA.cpp": helper_a, "src/UnitB.cpp": helper_b}, manifest)
    assert any(f.rule == "duplicate-cross-tu-helper" for f in changed["src/UnitA.cpp"].bans)
    assert any(f.rule == "duplicate-cross-tu-constant" for f in changed["src/UnitB.cpp"].bans)
    old_stub = "static float ClampRatio(float val, float hi) {\n    return val;\n}\n"
    edited = lint_change({"src/UnitA.cpp": helper_a}, manifest, LintPolicy(neighbor_sources={"src/UnitB.cpp": helper_b}), before={"src/UnitA.cpp": old_stub})
    assert not edited["src/UnitA.cpp"].passed and any(f.rule == "duplicate-cross-tu-helper" for f in edited["src/UnitA.cpp"].bans)

    # 3. Positive controls: __FILE__-backed or approved headers, and distinct / 1-line helpers pass.
    clean = audit_integration(
        {"src/RealClass.h": "struct RealClass { int x; };\n", "src/Approved.h": "struct Approved { int y; };\n",
         "src/UnitA.cpp": "static int Small(int a) { return a + 1; }\nint RunA(int v) { return Small(v); }\n",
         "src/UnitB.cpp": "static int Small(int a) { return a + 1; }\nint RunB(int v) { return Small(v) * 2; }\n"},
        present_files=("src/UnitA.cpp", "src/UnitB.cpp"),
        header_evidence={"src/RealClass.h": ("RTTI", "class RealClass")}, approved_new_headers=("src/Approved.h",),
    )
    assert clean.passed, clean.bans
    assert cross_tu_duplicate_helpers({"src/UnitA.cpp": "static int F(int a) { return a + 1; }\n"}) == {}
    assert cross_tu_duplicate_constants({"src/UnitA.cpp": "static const float A = 12.5f;\n"}) == {}


@pytest.mark.plant
def test_declarator_nesting_and_location():
    text = "static const float a = Value<X,Y>(1,2), b = {3,4},\n Days = 365.25f;"
    items = extract_file_constants(text, "Test.cpp")
    assert [(c.name, c.line, c.type_key) for c in items] == [("a", 1, "float"), ("b", 1, "float"), ("Days", 2, "float")]
    assert items[-1].num_value == 365.25
    pair = extract_file_constants("static const T x{1,2}, y{3,4};", "Test.cpp")
    assert [c.name for c in pair] == ["x", "y"]
    for values, repeated in [("1, 2", False), ("1, 365", True)]:
        data = f"static int Table[] = {{ {values} }};"
        assert bool(cross_tu_duplicate_constants({"a.cpp": data, "b.cpp": data})) == repeated


_HELPER = "int F(int n) { int k = n * 3; if (k > 42) k = 42; return k + 2; }"
_COPY = "static const float Days = 365.25f;\nstatic " + _HELPER


@pytest.mark.plant
@pytest.mark.parametrize("scope", ["namespace Named { static ", "namespace { "])
def test_neighbor_and_unchanged_duplicate_lines(scope):
    policy = LintPolicy(neighbor_sources={"old.cpp": scope + _HELPER + " }\nconstexpr float Year = 365.25f;"})
    files = {"new.cpp": "int Global;\n" + _COPY}
    manifest = UnitManifest(frozenset(files))
    rules = {"duplicate-cross-tu-helper", "duplicate-cross-tu-constant"}
    assert {f.rule for f in lint_change(files, manifest, policy)["new.cpp"].bans} == rules
    report = lint_change(files, manifest, policy, {"new.cpp": _COPY})["new.cpp"]
    assert report.passed and {f.rule for f in report.findings if f.severity == "review"} == rules
    members = {"a.cpp": "struct A { static " + _HELPER + " };", "b.cpp": "inline " + _HELPER.replace("F(", "A::F(")}
    assert not cross_tu_duplicate_helpers(members, files)


@pytest.mark.plant
@pytest.mark.parametrize("committed", [True, False])
def test_single_tu_checkout_neighbors(work, committed):
    repo = _Checkout(work)
    _write(work, {_ROOM: _COPY, "src/zlib/inflate.c": _COPY})
    _git(work, "commit", "-qam", "merged source")
    repo.base = _git(work, "rev-parse", "HEAD")
    code, out = repo.judge({_HALL: _COPY}, is_committed=committed)
    assert code == 1 and "duplicate-cross-tu-helper" in out and "duplicate-cross-tu-constant" in out
    assert _ROOM in out and "zlib" not in out


@pytest.mark.plant
def test_dynamic_pair_and_unrelated_external_globals():
    raw = struct.pack("<II", 4, 4)
    image = BinaryImage("pe", "x86_32", "little", (SectionView(1, ".rdata", 100, 8, 0, raw, readonly=True),))
    obj = "?ZeroPoint@@3ULHPoint@@B"
    tus = []
    for i, name in zip((0, 4), ("_kMaxTeams", "_kNumWheels")):
        items = (TuDataItem(name, 100 + i, 4, ".rdata", readonly=True),
                 TuDataItem("??__EZeroPoint@@YAXXZ", 200 + i, 4, ".CRT$XCU", is_static=True),
                 TuDataItem(obj, 300 + i, 4, ".bss", bss=True, is_static=True))
        spans = tuple(TuSectionSpan(d.section, d.va, d.va + 4) for d in items)
        tus.append(ProvenTu(name, "pdb_dbi", "test.pdb", "x86_32", (*spans, TuSectionSpan(".text", 400, 404)),
                            (TuFunction("_Fn", 400, 4, ".text"),), items))
    assert recurring_item_names(detect_recurring_tu_constants(tus, image)) == {obj, "??__EZeroPoint@@YAXXZ"}


@pytest.mark.plant
@pytest.mark.parametrize("folder", [True, False])
def test_wave_disk_headers(work, monkeypatch, folder):
    header = work / "MathConstants.h"
    header.write_text(_MATH_HDR)
    job = SimpleNamespace(build_id="test", sealed_files=())
    build = SimpleNamespace(job=job, policy=SourcePolicy(review_lint=True), symbol="Foo", headers=(work if folder else header,))
    report = SimpleNamespace(verified=True, compiled_size=4, target_size=4)
    monkeypatch.setattr(check, "_one", lambda *_: ("key", report, "", False))
    dirty = b'#include "ExtraConstants.h"\nstatic const float Days = 365.25f;\n'
    result = check.check_builds([build], dirty)
    assert result.lint_rejected and "NumDaysInYear" in result.detail and "ExtraConstants.h" in result.detail
    assert check.check_builds([build], b'#include "MathConstants.h"\n').verified
