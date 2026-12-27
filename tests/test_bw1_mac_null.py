"""Unit and planted-fault tests for the BW1 Mac `null`-vs-`inlined` enforcement gate."""
from __future__ import annotations

import struct

import pytest

from modes.mode_a_lint import UnitManifest, lint_change, lint_source
from projects.base import get_adapter
from projects.bw1.gates import wave_hooks
from projects.bw1.layout import BW1_ROOT
from projects.bw1.mac_null import (
    check_wave_mac_annotations,
    is_windows_only_path,
    lint_bw1_mac_null,
)
from projects.bw1.mac_null_plants import run_bw1_mac_null_plants
from projects.bw1.mac_pe import Image, WindowsImages, Xrefs
from tests.bw1_mac_fixtures import PROGRAM, windows_program


@pytest.mark.plant
def test_bw1_mac_null_plant_suite():
    report = run_bw1_mac_null_plants()
    assert report.planted >= 10
    assert report.survived == (), f"faults survived: {report.survived}"
    assert report.refused_controls == (), f"controls refused: {report.refused_controls}"
    assert report.passed


def test_mac_crosscheck_hook_is_required():
    hooks = {hook.name: hook for hook in wave_hooks("deadbeef", ("src/Black/Abode.cpp",))}
    assert "mac-crosscheck" in hooks
    assert hooks["mac-crosscheck"].required is True


@pytest.mark.parametrize("suffix", ["h", "cpp"])
def test_windows_only_path_classification(suffix):
    from projects.bw1.mac_source import Source

    path = "src/Lionhead/LHLib/ver5.0/LHWin." + suffix
    unit = {"lionhead/lhlib/ver5.0/lhwin"}
    header = Source(path, "extern char LHKeyToAsciiTable[256];\n")
    assert not is_windows_only_path(path, unit, set(), {"lhkeytoasciitable"}, [header])
    assert not is_windows_only_path(path, unit, unit, set(), [header])
    assert not is_windows_only_path(path, set(), set(), set(), [header])
    assert is_windows_only_path("src/Only.h", {"only"}, set(), set(), [header])


def test_bw1_adapter_lint_source_enforces_mac_null_rules():
    policy = get_adapter("bw1_adapter").lint_policy()
    doubt = "// BW1W120 00401000 BW1M119 null\ninline float X() { return x; }\n"
    report = lint_source(doubt, "src/Black/Point.h", policy)
    assert report.passed and [f.rule for f in report.findings] == ["inline_marked_null"]
    # A function with a Mac address calls it: that is no doubt any more.
    bad = doubt + "// BW1W120 00402000 BW1M119 01031900\nfloat Twice() { return 2.0f * X(); }\n"
    report = lint_source(bad, "src/Black/Point.cpp", policy)
    assert not report.passed
    assert any(b.rule == "inline_marked_null" and "Twice()" in b.text for b in report.bans)

    good = "#ifdef VERSION_BW1W130\n// BW1W120 null BW1M119 null\nstatic int GloveCue;\n#endif\n"
    assert lint_source(good, "src/Black/Point.h", policy).passed


def test_bw1_adapter_lint_change_enforces_rule2_and_diff_scoping():
    policy = get_adapter("bw1_adapter").lint_policy()
    manifest = UnitManifest(frozenset({"black/point.h", "black/point.cpp"}))
    hdr_dead = (
        "class Point {\npublic:\n    float x;\n"
        "    // BW1W120 inlined BW1M119 inlined\n    float X() { return x; }\n};\n"
    )
    cpp_unused = "float Zero() { return 0.0f; }\n"
    cpp_used = "float Read(Point* p) { return p->X(); }\n"

    bad_reports = lint_change({"src/Black/Point.h": hdr_dead, "src/Black/Point.cpp": cpp_unused}, manifest, policy)
    found = [f for f in bad_reports["src/Black/Point.h"].findings if f.rule == "inlined_without_use"]
    assert [f.severity for f in found] == ["review"]  # a file outside the wave may call it
    local = cpp_unused + "// BW1W120 inlined BW1M119 inlined\nstatic float Unused() { return 0.0f; }\n"
    local_reports = lint_change({"src/Black/Point.h": hdr_dead, "src/Black/Point.cpp": local}, manifest, policy)
    assert any(b.rule == "inlined_without_use" for b in local_reports["src/Black/Point.cpp"].bans)

    ok_reports = lint_change({"src/Black/Point.h": hdr_dead, "src/Black/Point.cpp": cpp_used}, manifest, policy)
    assert ok_reports["src/Black/Point.h"].passed and ok_reports["src/Black/Point.cpp"].passed

    # Pre-existing untouched dead inlined annotation in `before` is not charged to a new edit elsewhere.
    hdr_edited = hdr_dead + "// BW1W120 00402000 BW1M119 01031900\nvoid Other();\n"
    diff_reports = lint_change(
        {"src/Black/Point.h": hdr_edited}, manifest, policy, before={"src/Black/Point.h": hdr_dead}
    )
    assert diff_reports["src/Black/Point.h"].passed


def test_preprocessor_guard_semantics():
    # #if 0 must NOT bypass (fail-closed)
    assert [f.rule for f in lint_bw1_mac_null("#if 0\n// BW1W120 00401000 BW1M119 null\nvoid F();\n#endif\n", "src/Black/A.h")] == ["unjustified_null"]
    # VERSION_BW1WCI justifies BW1M119 null (base Mac 1.19), NOT BW1MCI119 null (Creature Isle Mac)
    ci_base = "#ifdef VERSION_BW1WCI\n// BW1WCI 00401000 BW1M119 null\nvoid CiOnly();\n#endif\n"
    ci_mac = "#ifdef VERSION_BW1WCI\n// BW1WCI 00401000 BW1MCI119 null\nvoid CiBoth();\n#endif\n"
    assert lint_bw1_mac_null(ci_base, "src/Black/A.h") == ()
    assert [f.rule for f in lint_bw1_mac_null(ci_mac, "src/Black/A.h")] == ["unjustified_null"]
    # String literal containing comment-like text must be ignored
    lit = 'const char* s = "// BW1W120 inlined BW1M119 null";\n'
    assert lint_bw1_mac_null(lit, "src/Black/A.cpp") == ()


def test_rule2_handles_out_of_line_definition_and_function_pointer_reference():
    hdr = "class A {\npublic:\n    // BW1W120 00401000 BW1M119 inlined\n    static int Cmp(int a, int b);\n};\n"
    cpp_dead = "int A::Cmp(int a, int b) { return a - b; }\n"
    cpp_ref = cpp_dead + "void Run() { Register(A::Cmp); }\n"
    dead = check_wave_mac_annotations({"src/Black/A.h": hdr, "src/Black/A.cpp": cpp_dead})
    assert [f.rule for f in dead["src/Black/A.h"]] == ["inlined_without_use"]
    used = check_wave_mac_annotations({"src/Black/A.h": hdr, "src/Black/A.cpp": cpp_ref})
    assert used["src/Black/A.h"] == () and used["src/Black/A.cpp"] == ()


@pytest.mark.parametrize("rel", [
    "src/Black/Living.h",
    "src/Black/BaseInfo.h",
    "src/Black/InterfaceImmersion.cpp",
    "src/Lionhead/LH3DLib/development/LH3DAnimation.cpp",
    "src/Lionhead/LHDLL/ver1.0/LHDLL.h",
    "src/Lionhead/LHLib/ver5.0/LHWin.h",
])
def test_real_bw1_legitimate_files_pass_mac_null_gate(rel):
    path = BW1_ROOT / rel
    if not path.is_file():
        pytest.skip(f"{path} is not on this machine")
    text = path.read_text(encoding="utf-8", errors="replace")
    assert lint_bw1_mac_null(text, rel) == ()


def test_real_bw1_version_130_guards_pass():
    path = BW1_ROOT / "src/Black/ControlHand.h"
    if not path.is_file():
        pytest.skip(f"{path} is not on this machine")
    findings = lint_bw1_mac_null(path.read_text(encoding="utf-8", errors="replace"), "src/Black/ControlHand.h")
    # Line 91 is inside #ifdef VERSION_BW1W130 and must NOT be flagged.
    assert all(f.line != 91 for f in findings)


def read_program(work, data):
    """The Windows image of a checkout whose program holds these bytes."""
    (work / PROGRAM).parent.mkdir(parents=True, exist_ok=True)
    (work / PROGRAM).write_bytes(data)
    return WindowsImages(work).image("BW1W120", None)


@pytest.mark.plant
@pytest.mark.parametrize("size", [0x400, 0x700, 0x1400, -1])
def test_plant_a_truncated_program_is_no_evidence(work, size):
    """Cut before .text, inside it ahead of the only call, before .rdata, and by its last byte."""
    whole = windows_program({0x738410: 0x738300})
    assert Xrefs(read_program(work, whole), 0x738300).used
    with pytest.raises(ValueError, match="truncated PE section"):
        Image(whole[:size])
    assert not Xrefs(read_program(work, whole[:size]), 0x738300).present


@pytest.mark.parametrize("raw", [0, 0xFFFFFFFF])  # where an empty section begins says nothing
def test_an_empty_code_section_is_read(work, raw):
    data = bytearray(windows_program({0x738410: 0x738300}))
    struct.pack_into("<8s4I12xI", data, data.index(b".rdata"), b".empty", 0, 0x500000 - 0x400000, 0, raw, 0x60000020)
    image = read_program(work, bytes(data))
    assert image is not None and image.code == [(0x738000, 0x739000)] and not image.in_code(0x500000)
    assert image.calls == {0x738300: [0x738410]}
