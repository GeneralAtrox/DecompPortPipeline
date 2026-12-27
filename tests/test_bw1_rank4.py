"""Rank 4 regression cases. All binary fixtures are read as data."""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import replace
from types import SimpleNamespace

import pytest

from formats import load_object
from formats.coff_object import parse_coff_object
from modes.mode_a_lint import LintPolicy, lint_source
from modes.mode_a_linked import item_problems
from projects.bw1.coff_data import coff_findings
from projects.bw1.data_lint import is_folded, lint_bw1_data, placed_in
from projects.bw1.gate_plants import _SCAN_TOOL
from projects.bw1.gates import header_items, static_checks, wave_hooks
from projects.bw1.layout import BW1_ROOT
from projects.bw1.lint import lint_check
from projects.bw1.lint_plants import _Checkout, _HALL
from projects.bw1.mac_absent import AbsentChecks
from projects.bw1.mac_callees import CalleeChecks
from projects.bw1.mac_change_plants import M119, ROOM_CPP, ROOM_H, _commit, _git, _run, _write
from projects.bw1.mac_missing import MissingChecks
from projects.bw1.mac_null import lint_bw1_mac_null
from projects.bw1.mac_source import Source
from projects.bw1.mac_types import MacName, Mangled, cpp_type
from projects.bw1.mac_usage import folded_number
from projects.bw1.minmax_check import _extra, problems, scanner
from projects.bw1.rank4_plants import ADDRESS, STEERS, object_bytes, rank4_tables
from projects.waves import WaveClaim, open_wave
from tests.bw1_mac_fixtures import PROGRAM, windows_program


@pytest.mark.plant
def test_rank4_plants():
    faults, controls = rank4_tables()
    assert not [k for k, v in faults.items() if v]
    assert not [k for k, v in controls.items() if not v]


@pytest.mark.plant
@pytest.mark.parametrize("text", STEERS.values(), ids=STEERS)
def test_steers_reach_mode_a(text):
    assert "score-steer" in {f.rule for f in lint_source(text).bans}
    assert "score-steer" not in {f.rule for f in lint_source("int F() { volatile int n = 1; return n; }").bans}


@pytest.mark.parametrize("literal", ["3273.0f", "0x10", "100u", "'a'", '"s"', "-.5f"])
def test_literal_is_an_initializer(literal):
    with pytest.raises(Mangled):
        cpp_type(literal)
    (d,) = Source("a.cpp", f"static LHPoint StartPos({literal}, 0.0f, 1945.0f);").decls
    assert (d.kind, d.name) == ("data", "StartPos")
    assert cpp_type("int n = 100u") == "int"


@pytest.mark.parametrize("value", ["fn()", "FN()", "1 + fn()", "kCall()", "var"])
def test_nonconstant_is_not_folded(value):
    text = f"static const int k = {value};"
    assert not is_folded(Source("a.cpp", text).decls[0])
    assert lint_bw1_data(text) and lint_bw1_data("void F() { { " + text + " } }")
    assert not lint_bw1_data("void F() { static const int k = 1 << 4; }")


@pytest.mark.parametrize("word", ["null", "inlined"])
def test_orphan_annotation_and_function_head(word):
    text = "#if 1\n" + ADDRESS.replace("null", word) + "#endif\nvoid F(int n) { n++; }\n"
    assert any(f.rule == "unparsed_annotation" and f.severity == "ban" for f in lint_bw1_mac_null(text))
    source = Source("a.cpp", text)
    assert source.enclosing(text.index("int n")) is None
    assert source.enclosing(text.index("n++")).name == "F"


@pytest.mark.plant
@pytest.mark.parametrize("section", [".data", ".bss", ".data$a", ".bss$b"])
def test_coff_is_authoritative_even_when_static_lint_folds(section):
    obj = parse_coff_object(object_bytes("_k", section))
    text = "static const int k = 5;"
    assert not lint_bw1_data(text)
    for prefix in ("", "// BW1W120 null\n", "// BW1W120 bogus\n"):
        assert coff_findings(obj, Source("a.cpp", prefix + text), placed_in([]))
    assert not coff_findings(obj, Source("a.cpp", ADDRESS + text), placed_in([]))
    assert not coff_findings(parse_coff_object(object_bytes("??_R0?AVRoom@@@8")), Source("a.cpp", ""), placed_in([]))


@pytest.mark.plant
def test_compiled_local_cannot_borrow_an_address(work):
    _Checkout(work)
    path = work / "build/BW1W120/src/Black/Hall.obj"
    path.parent.mkdir(parents=True)
    path.write_bytes(object_bytes("?k@?1??F@@YAXXZ@4HA", ".bss"))
    text = ADDRESS + "int k;\nvoid F() {\nstatic const int k = 3;\n}\n"
    _write(work, {_HALL: text})
    bad = lint_check(work)
    assert bad.passed is False and "unplaced-coff-data" in bad.detail
    _write(work, {_HALL: text.replace("static", ADDRESS + "static")})
    assert lint_check(work).passed is True


@pytest.mark.parametrize("committed", [False, True])
def test_class_static_in_a_separate_header(work, committed):
    repo = _Checkout(work)
    text = "float PhysOb::MaximumVelocity = 0;\n"
    header = "class PhysOb {\n" + ADDRESS + "static float MaximumVelocity;\n};\n"
    files = {_HALL: text, "src/Black/PhysOb.h": header}
    assert repo.judge(files, _HALL, is_committed=committed)[0] == 0
    assert repo.judge({_HALL: text}, _HALL, is_committed=committed)[0] == 1
    obj = parse_coff_object(object_bytes("?MaximumVelocity@PhysOb@@2MA", private=False))
    assert not coff_findings(obj, Source(_HALL, text), placed_in([("a.h", header)]))


@pytest.mark.parametrize("scope", ["slim", ""])
def test_internal_linkage(scope):
    head, tail = (f"namespace {scope} {{\n", "}") if scope else ("", "")
    header = Source("a.h", head + ADDRESS + "extern int Cache[4];\n" + tail)
    text = "namespace slim { static int Cache[4]; }" if scope else "namespace { int Cache[4]; }"
    src = Source("a.cpp", text)
    assert not src.decls[0].c_linkage
    assert not MissingChecks.is_same(src, src.decls[0], header, header.decls[0])
    assert not placed_in([(header.path, header.whole)])(lint_bw1_data(text)[0])


@pytest.mark.parametrize("raw,called", [("stricmp", "_stricmp"), ("_stricmp", "stricmp"), ("strdup", "_strdup"), ("_strdup", "strdup")])
def test_crt_aliases(raw, called):
    check = CalleeChecks()
    check.bodies, check.virtuals = [], set()
    mac = SimpleNamespace(callees=lambda _: ({raw: 1}, 0, 0), by_method={called: [SimpleNamespace(name=MacName(called))]})
    check.compare_calls(Source("a.cpp", "void F() { " + called + "(x); }").decls[0], mac, None)
    assert check.bodies[0][3:6] == ([], [], {})


@pytest.mark.plant
def test_ret_stub_and_release_guard(work):
    _git(work, "init", "-q")
    _commit(work, "start", {M119: ".Other__Fv = .code0:0x01000000; // type:function size:0x4\n",
                            "config/BW1W100/symbols.txt": "_Other = .text:0x00401000; // type:function size:0x4\n",
                            "config/BW1W120/symbols.txt": "?fn_00738300@Forest@@QAEXXZ = .text:0x00738300; // type:function size:0x1\n"})
    binary = work / PROGRAM
    binary.parent.mkdir(parents=True)
    pe = bytearray(windows_program({}))
    pe[0x700] = 0xc3
    binary.write_bytes(pe)
    text = "struct Forest {\n" + ADDRESS.replace("00512340", "00738300") + "void DebugShowText();\n};\n"
    _commit(work, "change", {ROOM_H: text})
    code, said = _run(work, "--strict", "--range", "start..change")
    assert code == 1 and "invented-name" in said and "missing-version-guard" in said, said
    _commit(work, "right", {ROOM_H: "#ifndef VERSION_BW1W100\n" + text.replace("DebugShowText", "fn_00738300") + "#endif\n"})
    assert _run(work, "--strict", "--range", "start..right")[0] == 0
    named = "config/BW1W120/symbols.txt"
    _commit(work, "named", {ROOM_H: text, named: (work / named).read_text().replace("fn_00738300", "DebugShowText")})
    code, said = _run(work, "--strict", "--range", "start..named")
    assert code == 1 and "missing-version-guard" in said and "invented-name" not in said
    pe[0x700] = 0x90
    binary.write_bytes(pe)
    assert "invented-name" not in _run(work, "--strict", "--range", "start..change")[1]


@pytest.mark.plant
@pytest.mark.parametrize("extra", ["", "Sq = 3;", "Sq += 1;", "use(&Sq);", "change(Sq);", "++Sq;"])
def test_literal_pool_needs_read_only_storage(extra):
    text = "static const float Speed = MAX_SPEED;\nstatic float Sq = Speed * Speed;\nfloat F() {" + extra + " return Sq; }"
    source = Source("a.cpp", text)
    assert folded_number(source, source.decls[1]) == (not extra)
    for decl in ("static const float lbl_00123456 = 2.0f;", "float Sq = 2.0f;", "static float Sq = Get();"):
        src = Source("a.cpp", decl)
        assert not folded_number(src, src.decls[0])


def test_qualified_conversion_and_const_reference():
    a, b = Source("a.cpp", "struct Wrap { operator NewCollide::Obj*(); }; Wrap::operator NewCollide::Obj*() { return 0; }").decls
    assert a.scope == b.scope == ("Wrap",) and a.name == b.name == "__op"
    check = AbsentChecks()
    assert check.converts(b, MacName("__opPQ210NewCollide3Obj__4WrapFv"))
    assert not check.converts(b, MacName("__opPQ210NewCollide5Other__4WrapFv"))
    for x, y in [("LHPoint&", "LHPoint const&"), ("LHPoint const&", "LHPoint&")]:
        assert not check.type_fits(a, x, y)
        assert check.type_fits(a, x, x)


@pytest.mark.plant
def test_clamps_are_owned_by_functions_and_versions(work):
    _git(work, "init", "-q")
    clamp = "if (x < lo) x = lo;"
    before = "void Old() { x = first(); " + clamp + " }\n"
    _commit(work, "start", {ROOM_CPP: before, "tools/minmax-scan.py": _SCAN_TOOL, "configure.py": ""})
    scan = scanner(work)

    def check(text):
        _write(work, {ROOM_CPP: text})
        return problems(work, [ROOM_CPP], scan, "HEAD")

    assert not check(before.replace("first", "second"))
    assert check(before.replace("Old", "New"))
    assert check("void F() { if (value > (uint32_t)it->second.Target) value = it->second.Target; }")
    assert any("CLAMPED(x, lo, hi)" in s for s in check("void F() { " + clamp + " else if (x > hi) x = hi; }"))
    assert not check("void F() {\n#ifdef VERSION_BW1WCI\n" + clamp + "\n#else\nx = max(x, lo);\n#endif\n}")
    assert check("void F() {\n#ifdef OTHER\n" + clamp + "\n#endif\n}")
    assert check("void F() { if (x > hi) x = hi; }")


def test_configure_only_promotion_rechecks_whole_unit(work):
    _git(work, "init", "-q")
    cfg = 'libs = [{"lib": "Black", "objects": [Object(NonMatching, "Black/Room.cpp")]}]\n'
    _commit(work, "start", {ROOM_CPP: "void F() { if (x < lo) x = lo; }", "tools/minmax-scan.py": _SCAN_TOOL, "configure.py": cfg})
    _write(work, {"configure.py": cfg.replace("NonMatching", "Matching")})
    assert problems(work, ["configure.py"], scanner(work), "HEAD")
    assert any(h.name == "minmax-scan" for h in wave_hooks("HEAD", ["configure.py"]))
    assert any(g.name == "minmax-scan" and g.passed is False for g in static_checks(work, ["configure.py"], "HEAD"))


def test_header_consumer_does_not_lose_text(work):
    repo = _Checkout(work)
    header = "src/Black/Shared.h"
    _write(work, {ROOM_CPP: '#include "Other.h"\n', "src/Black/Other.h": '#include "Shared.h"\n', header: "struct A {};"})
    items = {".text F of Black/Room", ".data ??_R0?AVA@@@8 of Black/Room", ".data ?Value@@ of Black/Room",
             ".text H of Black/Hall", ".data ??_R0?AVA@@@8 of Black/Hall", ".data ??_R0?AVA@@@8 of Black/helpdude"}
    claim = WaveClaim(repo.base, {header: "struct A {};"}, {}, {}, (), {}, {"v": frozenset(items)})
    wave = open_wave(work, claim, ("v",), LintPolicy())
    expected = header_items(wave).items_before
    assert expected["v"] == {item for item in items if "??_R" not in item or "Hall" in item}
    assert item_problems(expected, {"v": expected["v"] - {".text F of Black/Room"}})
    assert header_items(replace(wave, files={ROOM_CPP: ""})).items_before == wave.items_before


@pytest.mark.plant
@pytest.mark.parametrize("raw,owner,name", [
    ("?k@?AB@??F@@YAXXZ@4HA", "F", "k"),
    ("?k@?L@??F@@YAXXZ@4HA", "F", "k"),
    ("?k@?BE@??F@@YAXXZ@4HA", "F", "k"),
    ("_?forestSearchRadius@?BE@??EndPhysics@Tree@@UAEPAVObject@@PAVPhysicsObject@@_N@Z@4MA",
     "Tree::EndPhysics", "forestSearchRadius"),
])
def test_r1_encoded_local_scope(raw, owner, name):
    obj = parse_coff_object(object_bytes(raw, ".bss"))
    decl = "static " + ("int " if name == "k" else "float ") + name + ";"
    text = f"void {owner}() {{ {{\n{ADDRESS}{decl}\n}} }}"
    assert not coff_findings(obj, Source("a.cpp", text), placed_in([]))
    assert coff_findings(obj, Source("a.cpp", text.replace(owner, "Other")), placed_in([]))


@pytest.mark.plant
@pytest.mark.parametrize("header", ["BlackPCH.h", "Nested.h", "Other.h"])
def test_r1_forced_header_retains_text(work, header):
    repo = _Checkout(work)
    _write(work, {
        "src/Black/BlackPCH.h": '#include "Nested.h"\n',
        "src/Black/Nested.h": "", "src/Black/Other.h": "",
        "build.ninja": 'common = /FIBlackPCH.h\n'
                       'build build/BW1W110/src/Black/Room.o: cl src/Black/Room.cpp\n'
                       '  cflags = $common /FI "Other.h"\n'
                       'build build/BW1W110/src/Black/helpdude.o: cl src/Black/helpdude.cpp\n'
                       '  cflags = /O2\n',
    })
    items = {".text F of Black/Room", ".text G of Black/helpdude", ".data ??_R0?AVA@@@8 of Black/Room"}
    claim = WaveClaim(repo.base, {"src/Black/" + header: "int n;"}, {}, {}, (), {}, {"BW1W120": frozenset(items)})
    wave = open_wave(work, claim, ("BW1W120",), LintPolicy())
    expected = header_items(wave).items_before
    assert expected["BW1W120"] == {".text F of Black/Room"}
    assert item_problems(expected, {"BW1W120": frozenset()})


@pytest.mark.plant
@pytest.mark.parametrize("use", [
    "(Sq) = 3;", "((Sq)) += 1;", "++(Sq);", "(Sq)--;", "float* p = &(Sq);",
    "float& r = Sq; r = 3;", "auto &r = ((Sq)); r = 3;", "float &r{Sq}; r = 3;",
])
def test_r1_writable_float_cannot_fold(use):
    source = Source("a.cpp", "static float Sq = 2.0f; float F() { " + use + " return Sq; }")
    assert not folded_number(source, source.decls[0])


@pytest.mark.plant
@pytest.mark.parametrize("forward", [True, False])
def test_r1_extern_does_not_displace_definition(forward):
    obj = parse_coff_object(object_bytes("_k", private=False))
    decl, definition = "extern int k;\n", ADDRESS + "int k;\n"
    text = decl + definition if forward else definition + decl
    assert not coff_findings(obj, Source("a.cpp", text), placed_in([]))
    assert not coff_findings(obj, Source("a.cpp", text + "extern __declspec(align(16)) int k;"), placed_in([]))
    for extra in ("int k;", "extern int k = 3;", "extern int k(3);"):
        assert coff_findings(obj, Source("a.cpp", text + extra), placed_in([]))
    assert coff_findings(obj, Source("a.cpp", ADDRESS + decl + "int k;"), placed_in([]))


@pytest.mark.plant
@pytest.mark.parametrize("prefix", [
    "struct X { X& operator=(int); }; void F(X x) {",
    "class X { public: X& operator=(int); }; void F() { X x;",
    "typedef volatile int V; void F(V x) {",
    "typedef volatile int V; void F(V& x) {",
    "void F(volatile int& x) {", "void F() {",
    "void F(volatile int x) { { int x; }", "void F(X x) { { int x; }",
    "void F() { extern int x;", "void F(int& x) {", "struct intint {}; void F(intint x) {",
])
def test_r1_observable_stores_are_not_dead(prefix):
    stores = " x = 1; x = 2; }"
    assert not any("dead-overwrite" in f.text for f in lint_source(prefix + stores).bans)


@pytest.mark.plant
def test_r1_plain_stores_are_dead():
    stores = " x = 1; x = 2; }"
    for plain in ("void F(unsigned long x) {", "void F() { int x;", "void F(int x) { { X x; }"):
        assert any("dead-overwrite" in f.text for f in lint_source(plain + stores).bans)
    assert any("dead-overwrite" in f.text for f in lint_source("void F(X* x, X* y) { x = y; x = 0; }").bans)


@pytest.mark.plant
@pytest.mark.parametrize("cast", ["static_cast<uint32_t>", "reinterpret_cast<const T*>", "const_cast<T*>"])
def test_r1_cpp_cast_clamps(cast):
    bound = f"{cast} (it->second.Target)"
    assert list(_extra(f"if (value > {bound}) value = it->second.Target;"))
    assert list(_extra(f"{bound} < value ? it->second.Target : value"))
    assert list(_extra(f"if (value > it->second.Target) value = {bound};"))
    assert not list(_extra(f"if (value > {bound}) value = other;"))


@pytest.mark.plant
@pytest.mark.parametrize("header", ["BlackPCH.h", "LHTimer.inl"])
def test_r2_fallback_forced_header(work, header):
    repo = _Checkout(work)
    _write(work, {"src/Black/BlackPCH.h": '#include "LHTimer.inl"\n', "src/Black/LHTimer.inl": ""})
    items = {".text F of Black/Room", ".data ??_R0?AVA@@@8 of Black/Room", ".text G of zlib/inflate.c"}
    claim = WaveClaim(repo.base, {"src/Black/" + header: "int n;"}, {}, {}, (), {}, {"BW1W120": frozenset(items)})
    wave = open_wave(work, claim, ("BW1W120",), LintPolicy())
    assert header_items(wave).items_before["BW1W120"] == {".text F of Black/Room"}


@pytest.mark.plant
@pytest.mark.parametrize("function,folds", [
    ("void F() { ++::Sq; }", False), ("void F() { --(::Sq); }", False),
    ("void F() { float& r = ::Sq; }", False), ("void F() { float* p = &::Sq; }", False),
    ("void F() { (::Sq) += 3; }", False), ("float& F() { return Sq; }", False),
    ("float& C::F() const { return ((::Sq)); }", False), ("float F() { return (Sq + 1); }", True),
    ("const float& F() { return ::Sq; }", True), ("float F(float& out) { return Sq; }", True),
])
def test_r2_float_uses(function, folds):
    source = Source("a.cpp", "static float Sq = 2.0f; " + function)
    assert folded_number(source, source.decls[0]) is folds


@pytest.mark.plant
@pytest.mark.parametrize("extra", ["extern int (k)(3);", "extern int k((3));", "extern int ((k))(((3)));",
                                   ADDRESS + "int k;", ADDRESS.replace("00512340", "00512344") + "int k;"])
def test_r2_duplicate_definition(extra):
    obj = parse_coff_object(object_bytes("_k", private=False))
    text = ADDRESS + "int k;\n"
    headers = placed_in([("a.h", ADDRESS + "extern int k;")])
    for places in (placed_in([]), headers):
        assert coff_findings(obj, Source("a.cpp", text + extra), places)
        assert not coff_findings(obj, Source("a.cpp", text + "extern int (k);"), places)
    if extra.startswith("extern"):
        assert lint_bw1_data(extra)


@pytest.mark.plant
@pytest.mark.parametrize("cast", ["static_cast<int>", "reinterpret_cast<int*>", "const_cast<int*>"])
def test_r2_grouped_clamp(cast):
    for bound in (f"{cast}((y))", f"({cast}(((int)(y))))"):
        assert list(_extra(f"if (x > {bound}) x = y;"))
        assert list(_extra(f"if (x > y) x = {bound};"))
        assert list(_extra(f"x < {bound} ? x : y"))
        assert list(_extra(f"return ({bound} < x ? y : x);"))
        assert list(_extra(f"return (x < y ? x : {bound});"))
        assert not list(_extra(f"if (x > {bound} + z) x = y;"))
        assert not list(_extra(f"x < y ? x : {bound} + z"))
        assert not list(_extra(f"f({bound}) < x ? y : x"))


@pytest.mark.plant
def test_real_block_static_is_emitted():
    path = "src/Black/InterfaceImmersion.cpp"
    file = BW1_ROOT / "build/BW1W120/src/Black/InterfaceImmersion.o"
    if not file.is_file() or not (BW1_ROOT / path).is_file():
        pytest.skip("requires the BW1W120 InterfaceImmersion object")
    text = (BW1_ROOT / path).read_text(encoding="utf8")
    if not re.search(r"static\s+uint32_t\s+debugGameTurn\b", text):
        pytest.skip("requires the historical debugGameTurn declaration")
    assert any("debugGameTurn" in f.text for f in lint_bw1_data(text, path))
    findings = coff_findings(load_object(file, "BW1W120"), Source(path, text), placed_in([]))
    assert any(".bss" in f.text and "debugGameTurn" in f.text for f in findings)


def assert_pinned_changes(old, new):
    """Every changed legacy diagnostic in the pinned checkout has a known source location and reason."""
    lost, gained = Counter(old) - Counter(new), Counter(new) - Counter(old)
    def locations(rows):
        return {re.sub(r"^  .*/", "", line.split(": ", 2)[0]) + ": " + line.split(": ", 2)[1] for line in rows}

    slots = {f"{path}.cpp:{line}: missing-slot" for path, lines in [
        ("CameraModeNew3", [1026, 2402]), ("PSysAtomCore", [28]), ("puzzlegame", [1435, 1736, 1765, 1767, 1769, 1928, 2926])
    ] for line in lines}
    assert len(old) > 1000 and lost.total() == 13 and gained.total() == 10
    assert locations(lost) == slots | {"PlayerComputer.cpp:429: bad-address", "Tree.cpp:696: unparsed", "PhysOb.cpp:16: moved"}
    assert locations(gained) == slots
    assert all("missing-slot: //" not in line and "(f, f, f)" not in line for line in gained)
