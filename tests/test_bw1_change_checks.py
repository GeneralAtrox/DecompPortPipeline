"""The checks of a bw1-decomp change: overrides, the revision that is read, and dtk's split. The faults are in the
suites that `dp.py audit --plant` runs too; the last tests only read the real checkout."""
from __future__ import annotations

import json
import subprocess

import pytest

import dp
from projects.bw1_data_lint import is_folded, is_number, is_variable, lint_bw1_data, placed_in_headers
from projects.bw1_gate_plants import run_bw1_gate_plants
from projects.bw1_gates import MINMAX_CHECK, SPLIT_CHECK, run_tool, static_checks, wave_hooks
from projects.bw1_layout import BW1_ROOT
from projects.bw1_mac_missing import MissingChecks
from projects.bw1_mac_null import is_inline_decl
from projects.bw1_mac_source import Source
from projects.bw1_ref_plants import crosscheck, run_bw1_ref_plants
from projects.bw1_split_check import DTK, check_build
from projects.bw1_split_input_plants import run_bw1_split_input_plants
from projects.bw1_split_plants import BUILD, run_bw1_split_plants, split_repository

STALE_SPLIT = "b490c551c"  # PR #2314 with CreateSaveGameFiles at 0x2B
DIE = "af0622b9be4eb2c2e76ea3f0cd9670ac122469ba"  # PR #2281


@pytest.mark.plant
@pytest.mark.parametrize("suite, least, controls", [
    (run_bw1_ref_plants, 45, 13), (run_bw1_split_plants, 95, 13), (run_bw1_split_input_plants, 13, 8), (run_bw1_gate_plants, 169, 125),
])
def test_plant_suites(suite, least, controls):
    report = suite()
    assert (report.survived, report.refused_controls) == ((), ()) and report.planted >= least and report.controls >= controls


@pytest.mark.parametrize("declarator", [
    "(*Hook)(int a, int b) = 0", "(__cdecl* Hook)(int)", "(*Hook)[4] = 0", "(&Hook)[4] = Rows", "(Hook)", "(Hook) = 3.0f",
])
def test_parenthesized_declarator_after_type_macro(declarator):
    text = f"EXPORT(float) {declarator};\n"
    assert [f.text.partition(":")[0] for f in lint_bw1_data(text)] == ["Hook"]
    placed = "// BW1W120 00500000 BW1M119 null\n" + text
    (d,) = Source("Room.cpp", placed).decls
    assert (d.kind, d.qualified(), d.params, d.comments) == ("data", "Hook", None, [1])
    assert not lint_bw1_data(placed)


@pytest.mark.parametrize("prefix, declarators", [
    ("static", "A, B = 1.0f"), ("extern", "A, B"), ("extern const", "A, B"),
    ("static volatile", "(*A)(int), (*B)[4]"), ("extern", "(*A)(int), (*B)(int)"),
    ("mutable", "A, B"), ("register", "A, B"),
])
def test_type_macro_keeps_shared_specifiers_and_offsets(prefix, declarators):
    source = Source("Room.cpp", f"{prefix} EXPORT(float) {declarators};")
    assert [(d.kind, d.qualified(), d.params) for d in source.decls] == [("data", "A", None), ("data", "B", None)]
    for d in source.decls:
        assert d.head.startswith(prefix + " float ") and is_variable(d)
        assert d.offset + d.head.index(d.name) == source.text.index(d.name)
    expected = [] if "extern" in prefix else ["A", "B"]
    assert [f.text.partition(":")[0] for f in lint_bw1_data(source.whole)] == expected


def test_type_macro_preserves_folding_and_function_specifiers():
    source = Source("Room.h", """static const EXPORT(float) Scale = 2.0f;
static const EXPORT(int) Count = 2;
class Room {
    virtual EXPORT(float) VirtFn();
    inline virtual EXPORT(float) F();
    explicit EXPORT(float) ExplicitFn();
    static EXPORT(int) StatMember;
};
inline EXPORT(float) InlFn() { return 0.0f; }
__forceinline EXPORT(float) Forced() { return 0.0f; }
""")
    scale, count, virt, short, explicit, member, inline, forced = source.decls
    assert scale.head.startswith("static const float ") and is_number(scale) and not is_folded(scale)
    assert count.head.startswith("static const int ") and is_folded(count)
    assert (virt.kind, virt.qualified(), virt.params, virt.virtual) == ("function", "Room::VirtFn", [], True)
    assert (short.kind, short.qualified(), short.params, short.virtual) == ("function", "Room::F", [], True)
    assert explicit.qualified() == "Room::ExplicitFn" and explicit.head.startswith("explicit ")
    assert (member.kind, member.qualified(), member.params) == ("data", "Room::StatMember", None)
    for d, name in ((inline, "InlFn"), (forced, "Forced")):
        assert (d.kind, d.qualified(), d.params) == ("function", name, [])
        assert is_inline_decl(d) and "inline" in d.head and d.body


def test_type_macro_placed_by_extern_in_header(work):
    header = "// BW1W120 00500000 BW1M119 null\nextern EXPORT(int) PlacedExt;\n"
    cpp = "EXPORT(int) PlacedExt = 5;\n"
    (work / "src").mkdir()
    (work / "src/Room.h").write_text(header, encoding="utf-8")
    (decl,) = Source("Room.h", header).decls
    (definition,) = Source("Room.cpp", cpp).decls
    assert decl.head.startswith("extern ") and decl.qualified() == definition.qualified() == "PlacedExt"
    assert MissingChecks.is_placed(definition, [decl])
    (finding,) = lint_bw1_data(cpp)
    assert placed_in_headers(work)(finding)


def test_chained_calls_and_real_function_pointer_are_not_type_macros():
    text = """class Room {
    MACRO(x)(y);
    MACRO(x)(y)(z);
    WRITE_SAFE(a)(b);
    LH_ASSERT(x);
    NEW(116) CameraModeNew3(this);
    DECLARE_LH_LINKED_LIST(Room)
    STDMETHOD(QueryInterface)(REFIID iid, void** object);
    STDMETHOD(Init)(IDirectMusicGraph* graph);
    STDMETHOD_(ULONG, AddRef)();
    friend EXPORT(int) Befriended(int k);
    LH_RETURN(__cdecl* ParseFileProc)(LHTransport* library_end, const char* filename);
};"""
    (d,) = Source("Room.h", text).decls
    assert (d.kind, d.qualified(), d.params) == ("data", "Room::ParseFileProc", None)


def test_the_split_check_is_a_gate(work, capsys):
    commits = split_repository(work)
    subprocess.run(["git", "update-ref", "refs/remotes/origin/main", commits["stale"]], cwd=work, check=True, timeout=60, shell=False)
    assert run_tool(work, SPLIT_CHECK, ["--base", "origin/main"]).passed is True, "no config changed"
    assert {check.name: check.passed for check in static_checks(work)}["dtk split"] is True
    (hook,) = (one for one in wave_hooks("origin/main", []) if one.name == "dtk-split")
    assert hook.required and hook.bundled.name == SPLIT_CHECK
    found = run_tool(work, SPLIT_CHECK, ["--base", commits["settles"]])
    assert found.passed is None and "dtk.exe is not here" in found.detail, "a config changed, and there is no dtk"
    assert dp.main(["bw1-split", "--repo", str(work), "--build", BUILD, "--json"]) == 4
    assert json.loads(capsys.readouterr().out)["passed"] is None
    assert dp.main(["bw1-split", "--repo", str(work), "--build", "BW1W999"]) == 2
    assert dp.main(["bw1-split", "--repo", str(work), "--ref", "nothing"]) == 2


def needs(commit: str) -> None:
    if not BW1_ROOT.exists():
        pytest.skip(f"{BW1_ROOT} is not on this machine")
    if subprocess.run(["git", "cat-file", "-e", f"{commit}^{{commit}}"], cwd=BW1_ROOT, capture_output=True, timeout=60, shell=False).returncode:
        pytest.skip(f"{BW1_ROOT} does not have {commit}")


def test_a_real_source_with_hand_written_max():
    needs("HEAD")
    probes = BW1_ROOT / "build/probe-minmax"
    before = {path: path.stat().st_mtime_ns for path in probes.rglob("*")}
    found = run_tool(BW1_ROOT, MINMAX_CHECK, ["src/Black/Abode.cpp"])
    assert found.passed is False and "max(" in found.detail, found.detail
    assert run_tool(BW1_ROOT, MINMAX_CHECK, ["src/Black/Abode.h"]).passed is True
    assert {path: path.stat().st_mtime_ns for path in probes.rglob("*")} == before, "it compiles nothing"


def test_the_real_change_of_mac_symbols():
    needs(DIE)
    _, found = crosscheck(BW1_ROOT, "--range", f"{DIE}^..{DIE}")
    assert "is no symbol" not in found.get("ERROR", ""), found


@pytest.mark.plant
def test_plant_the_real_split_that_never_settles():
    needs(STALE_SPLIT)
    if not (BW1_ROOT / DTK).is_file():
        pytest.skip(f"{BW1_ROOT / DTK} is not on this machine")
    check = check_build(BW1_ROOT, BUILD, STALE_SPLIT)
    assert check.passed is False and "2 functions discovered in runblack" in check.detail, check.detail
    assert "pass 3: 3 functions discovered" in check.detail and "it settles" not in check.detail
