"""Writable COFF definitions from individual Windows builds and their source baselines."""
from __future__ import annotations

import pytest

from formats.coff_object import parse_coff_object
from projects.bw1.change import Change
from projects.bw1.coff_data import built_findings, coff_findings
from projects.bw1.data_lint import lint_bw1_data, placed_in
from projects.bw1.layout import MAC_BUILDS, WINDOWS_BUILDS
from projects.bw1.lint import lint
from projects.bw1.lint_plants import _Checkout, _DEPTHS, _FLIP, _ROOM, _write
from projects.bw1.mac_null import _eval_pp
from projects.bw1.mac_source import Source
from projects.bw1.rank4_plants import ADDRESS, object_bytes

BUILD = "BW1W120"
RECORD = "static int Record = 7;\n"
HEADER = "static Colour White(0xFFFFFFFF);\n"


def _unit(name, build=BUILD, *, private=True):
    return parse_coff_object(object_bytes(name, ".bss", private=private), build_id=build)


def _object(root, name, build=BUILD, suffix=".obj"):
    path = (root / "build" / build / _ROOM).with_suffix(suffix)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(object_bytes(name, ".bss"))
    return path


@pytest.mark.parametrize("name", [
    "$S0", "_$S123", "_$S_00D40E34", "$S_a1B2",
    "_?$S427@?CN@??Draw@PHandFX@@QAEXM@Z@4EA", "_?$S1@?1??F@@YAXXZ@4IA", "?$S0@?A@??F@@YAXXZ@4IA",
    "_?$S1@?1??F@?A0x12345678@@YAXXZ@4KA", "_?$S1@?1??F@Inner@Outer@@QAEXXZ@4EA",
    "_?$S1@?1??F@?$Box@H@@QAEXXZ@4IA", "_?$S1@?1???$F@H@@YAXH@Z@4IA",
])
def test_compiler_guard(name):
    assert not coff_findings(_unit(name), Source(_ROOM, ""), placed_in([]))


@pytest.mark.plant
@pytest.mark.parametrize("name", [
    "_$S", "_$S_", "_$S123a", "$S_ABCg", "_$S_00D40E34_more", "_$User", "p$S12",
    "_?$S1@@3HA", "_?$S1a@?1??F@@YAXXZ@4IA", "_?$S1@?Q@??F@@YAXXZ@4IA", "_?$S1@?CN@?F@@YAXXZ@4IA",
    "_?savedUVs@?CN@??Draw@PHandFX@@QAEXM@Z@4V?$GJVector@UUVCoord@@@@A",
    "_?$S1@?1??", "_?$S1@?1??F@@YAXXZ@4HA", "_?$S1@?1??F@@YAXXZ@4VWidget@@A",
    "_?$S1@?1??F@@@4EA", "_?$S1@?1??F@@3HA@4IA", "_?$S1@?1??F@@YAXXZ@4EAextra",
    "_?$S1@?1??F@@YAXXZjunkZ@4EA", "_?$S1@?1??F@@YAX@4EA",
])
def test_guard_lookalikes_are_storage(name):
    (one,) = coff_findings(_unit(name), Source(_ROOM, ""), placed_in([]))
    assert one.severity == "ban" and name in one.text


@pytest.mark.plant
@pytest.mark.parametrize("name", ["_$S1", "_$S_00D40E34", "_?$S1@?1??F@@YAXXZ@4EA"])
def test_external_guard_spelling_is_storage(name):
    (one,) = coff_findings(_unit(name, private=False), Source(_ROOM, ""), placed_in([]))
    assert one.severity == "ban" and name in one.text


@pytest.mark.parametrize("shared_first", [True, False])
def test_one_pass_header_index(shared_first):
    headers = placed_in(iter([
        ("shared.h", ADDRESS + "extern int Shared;\n"),
        ("private.h", HEADER + "static float Scale = get();\nnamespace N { static int Size; }\n"),
        ("other.h", "class C { static int Member; };\nstatic void Func();\nvoid F() { static int Local; }\n"),
    ]))
    if shared_first:
        assert headers.names == {"Shared"}
    assert headers.internal_names == {"White", "Scale", "N::Size"}
    assert headers.names == {"Shared"}


def test_header_top_level_const():
    headers = placed_in([("points.h", """
        const float Angle = (Base * 3) / 4;
        float const Scale = 0.5f;
        const LHPoint P(1.0f, 2.0f);
        const char* const Label = "label";
        const int *ptr, *const Fixed = &value, Count = 1;
        namespace N { const int Table[] = { 1, 2 }; }
    """)])
    assert headers.internal_names == {"Angle", "Scale", "P", "Label", "Fixed", "Count", "N::Table"}
    assert not headers.names


@pytest.mark.plant
def test_inactive_header_cannot_excuse_macro_storage():
    headers = placed_in(iter([("a.h", "#if defined(VERSION_BW1W100)\nstatic int X;\n#endif")]))
    source = Source(_ROOM, '#include "a.h"\n#define DECL(name) static int name;\nDECL(X)')
    assert not coff_findings(_unit("_X", "BW1W100"), source, headers, {"_X"})
    (one,) = coff_findings(_unit("_X"), source, headers, {"_X"})
    assert one.severity == "ban"
    assert headers.internal_names == {"X"}
    assert not coff_findings(_unit("_X", "BW1W100"), source, headers, {"_X"})


@pytest.mark.plant
def test_extern_const_header_redeclaration_is_external():
    headers = placed_in([("a.h", "extern const int X;\nconst int X = 7;\nnamespace N { const int X = 7; }")])
    assert headers.internal_names == {"N::X"}
    (one,) = coff_findings(_unit("_X"), Source(_ROOM, '#include "a.h"\nDECL(X)'), headers, {"_X"})
    assert one.severity == "ban"


def test_versioned_extern_only_affects_matching_build_and_header():
    headers = placed_in([("a.h", "#ifdef VERSION_BW1W100\nextern const int X;\n#endif\nconst int X = 7;"),
                         ("b.h", "extern const int Y;"), ("c.h", "const int Y = 8;")])
    assert headers.internal_for("BW1W100") == {"Y"}
    assert headers.internal_for(BUILD) == {"X", "Y"}


@pytest.mark.plant
@pytest.mark.parametrize("decl", [
    "extern const float Angle;", "extern const float Angle = 1;", "const char* Angle = nullptr;",
    "const int* Angle;", "int const& Angle = value;", "const int *const *Angle = nullptr;",
    "const int (*Angle)(int);", "int (*Angle)(const int);", "Box<const int> Angle;",
    "float Angle = static_cast<const float>(value);", "const float Angle();",
    "struct C { const int Angle; };", "const int C::Angle = 1;", "const volatile int Angle = 1;",
    'extern "C" { const float Angle = 1; }', "inline const float Angle = 1;",
])
def test_header_const_lookalikes_are_not_private(decl):
    headers = placed_in([("points.h", decl)])
    assert not headers.internal_names
    assert coff_findings(_unit("_Angle"), Source(_ROOM, ""), headers, {"_Angle"})


@pytest.mark.plant
def test_const_header_cannot_excuse_source_or_unlisted_storage():
    decl = "const float Angle = 0.5f;"
    headers = placed_in([("points.h", decl)])
    source = Source(_ROOM, '#include "points.h"\n')
    obj = _unit("_Angle")
    assert not coff_findings(obj, source, headers, {"_Angle"})
    assert coff_findings(obj, source, headers, {"Angle"})
    assert coff_findings(_unit("_Angle", private=False), source, headers, {"_Angle"})
    assert coff_findings(obj, Source(_ROOM, decl), headers, {"_Angle"})
    (one,) = lint_bw1_data(decl)
    assert one.severity == "ban" and not headers(one)


@pytest.mark.plant
def test_header_internal_needs_private_symbol_and_no_source_definition():
    headers = placed_in([("colour.h", HEADER)])
    source = Source(_ROOM, '#include "colour.h"\n')
    assert not coff_findings(_unit("_White"), source, headers)
    assert not coff_findings(_unit("_White"), source, headers, {"_White"})
    for names in (set(), {"White"}, {"_White2"}):
        assert coff_findings(_unit("_White"), source, headers, names)
    for obj in (_unit("_White", private=False), _unit("_White$1"), _unit("?White@?1??F@@YAXXZ@4HA")):
        assert coff_findings(obj, source, headers, {obj.symbols[0].name})
    for decl in ("static int White;", "int White;", "void F() { static int White; }"):
        assert coff_findings(_unit("_White"), Source(_ROOM, decl), headers, {"_White"})
    assert not coff_findings(_unit("_White"), Source(_ROOM, ADDRESS + "static int White;"), headers, {"_White"})


@pytest.mark.plant
def test_checkout_uses_each_builds_own_symbols(work):
    headers = placed_in([("colour.h", HEADER + "static int fake;")])
    row = "_White = .data:0x00D40E38; // type:object size:0x4 scope:local\n"
    _object(work, "_White")
    _object(work, "_White", "BW1W110", ".o")
    assert not built_findings(work, _ROOM, "", headers)
    _object(work, "_fake", BUILD, ".o")
    _write(work, {"config/BW1W120/symbols.txt": row + "// _fake = .data:0x00D40E40; // type:object\n",
                  "config/BW1W110/symbols.txt": row.replace("_White", "_WhiteExtra")})
    findings = built_findings(work, _ROOM, "", headers)
    assert [f.text.partition(":")[0] for f in findings] == ["BW1W110 .bss _White", "BW1W120 .bss _fake"]
    assert all(f.severity == "ban" for f in findings)


@pytest.mark.parametrize("build", WINDOWS_BUILDS)
def test_first_matching_arm_and_physical_line_numbers(build):
    text = "".join(("#if" if i == 0 else "#elif") + f" defined(VERSION_{version})\n" + RECORD
                   for i, version in enumerate(WINDOWS_BUILDS)) + "#else\n" + RECORD + "#endif\n"
    obj = _unit("_Record", build)
    (one,) = coff_findings(obj, Source(_ROOM, text), placed_in([]))
    assert one.line == 2 + 2 * WINDOWS_BUILDS.index(build) and "no explicit" in one.text
    assert not coff_findings(obj, Source(_ROOM, ADDRESS + text), placed_in([]))


@pytest.mark.plant
def test_nested_elif_else_comments_and_duplicates():
    outer = "#ifndef VERSION_BW1W100\n#if defined(VERSION_BW1W130) || \\\n    defined VERSION_BW1WCI\n"
    middle = "#elif !defined(VERSION_BW1W120)\n" + RECORD + "#else\n"
    text = outer + ADDRESS + RECORD + middle + RECORD + "#endif\n#endif\n"
    obj = _unit("_Record")
    (one,) = coff_findings(obj, Source(_ROOM, text), placed_in([]))
    assert one.line == 9 and "no explicit" in one.text
    placed = text.replace("#else\n", "#else\n" + ADDRESS)
    assert not coff_findings(obj, Source(_ROOM, placed), placed_in([]))
    duplicate = placed.replace("#else\n", "#else\n" + ADDRESS + RECORD)
    (one,) = coff_findings(obj, Source(_ROOM, duplicate), placed_in([]))
    assert one.severity == "ban" and one.line == 12 and "multiple definitions" in one.text


@pytest.mark.plant
@pytest.mark.parametrize("guard", ["#ifdef VERSION_BW1W120", "#if VERSION_BW1W120", "#if !VERSION_BW1M119",
                                   "#if defined(OTHER)", "#if BUILD_VERSION == 2"])
def test_possible_definitions_are_not_hidden(guard):
    text = "/*\n#if 0\n*/\n" + guard + "\n" + RECORD + "#endif\n" + ADDRESS + RECORD
    (one,) = coff_findings(_unit("_Record"), Source(_ROOM, text), placed_in([]))
    assert "multiple definitions" in one.text


@pytest.mark.plant
def test_unknown_arm_does_not_donate_an_address():
    text = "#if OTHER\n" + ADDRESS + "#else\n" + RECORD + "#endif\n"
    (one,) = coff_findings(_unit("_Record"), Source(_ROOM, text), placed_in([]))
    assert one.line == 4 and one.severity == "ban"


@pytest.mark.plant
def test_unknown_version_cannot_donate_an_address():
    text = "#define VERSION_BW1_ALT 1\n#ifndef VERSION_BW1_ALT\n// BW1W120 00512340\n#endif\nstatic int X=3;"
    (one,) = coff_findings(_unit("_X"), Source(_ROOM, text), placed_in([]))
    assert one.severity == "ban" and one.line == 5


@pytest.mark.parametrize("build", [*WINDOWS_BUILDS, *MAC_BUILDS, "BW1_ALT", "BW1W999", "BW1M000", "BW1W120U", "BW1M119L"])
def test_windows_version_macros(build):
    expected = build == BUILD if build in WINDOWS_BUILDS + MAC_BUILDS else None
    assert _eval_pp(f"defined(VERSION_{build})", WINDOWS_BUILDS.index(BUILD), windows=True) is expected


def test_integer_suffixes_still_work_in_build_comparisons():
    assert _eval_pp("BUILD_VERSION == 2UL", 2, windows=True) is True
    assert _eval_pp("BUILD_VERSION == 0x02u", 2) is True


@pytest.mark.plant
@pytest.mark.parametrize("old, new", [
    (ADDRESS + "static int Y,\n X;", ADDRESS + "static float Y,\n X;"),
    ('#include "a.h"\nstatic int X = \\\n1;', '#include "a.h"\nstatic int X = \\\n2;'),
    ("static int X = \\\n1 + \\\n2;", "static int X = \\\n1 + \\\n3;"),
    ("static int X,\n Y;", "static int X,\n Z;"),
])
def test_baseline_covers_whole_physical_statement(work, old, new):
    _object(work, "_X")
    (same,) = built_findings(work, _ROOM, "\n" + old, placed_in([]), before=old)
    assert same.severity == "review"
    (changed,) = built_findings(work, _ROOM, new, placed_in([]), before=old)
    assert changed.severity == "ban"


@pytest.mark.plant
def test_baseline_must_contain_same_active_unplaced_declaration(work):
    _object(work, "_Record")

    def check(old, new):
        (one,) = built_findings(work, _ROOM, new, placed_in([]), before=old)
        return one.line, one.severity

    assert check(RECORD, RECORD + "void F();") == (1, "review")
    assert check(RECORD, "\n" + RECORD) == (2, "review")
    assert check(None, RECORD) == (1, "ban")
    assert check(RECORD, RECORD.replace("7", "8")) == (1, "ban")
    assert check(ADDRESS + RECORD, RECORD) == (1, "ban")
    assert check("int Other;\n", "int Other;\nvoid F();") == (1, "ban")
    assert check(RECORD, RECORD + RECORD) == (2, "ban")
    assert check("#if 0\n" + RECORD + "#endif", "#if 1\n" + RECORD + "#endif") == (2, "ban")
    assert check("static int Record =\n7;", "static int Record =\n8;") == (1, "ban")


@pytest.mark.plant
def test_lint_keeps_bans_for_promotion_changes_and_unlocated_objects(work):
    repo = _Checkout(work)
    path = _object(work, "_Depths")

    def check(files):
        with repo.changed(files):
            result = lint(Change(work, repo.base))
            (one,) = [f for f in result.reports[_ROOM].findings if "coff" in f.rule]
            return one.rule, one.severity

    edit = {_ROOM: _DEPTHS + "void Added();\n"}
    assert check(edit) == ("unplaced-coff-data", "review")
    assert check(_FLIP) == ("unplaced-coff-data", "ban")
    assert check({_ROOM: _DEPTHS.replace("2", "3")}) == ("unplaced-coff-data", "ban")
    path.write_bytes(object_bytes("_Other"))
    assert check(edit) == ("unplaced-coff-data", "ban")
    path.write_bytes(b"broken object")
    assert check(edit) == ("unreadable-coff", "ban")


@pytest.mark.plant
def test_new_translation_unit_has_no_baseline(work):
    repo = _Checkout(work)
    path = "src/Black/New.cpp"
    obj = (work / "build" / BUILD / path).with_suffix(".obj")
    obj.parent.mkdir(parents=True)
    obj.write_bytes(object_bytes("_Record"))
    with repo.changed({path: RECORD}):
        result = lint(Change(work, repo.base))
        assert any(f.rule == "unplaced-coff-data" for f in result.reports[path].bans)


@pytest.mark.plant
def test_r2_malformed_guard_backref_and_compared_version_predicate():
    # R2-1: unresolved MSVC type backreference '0' with no prior parameter type must not exempt a guard.
    bad = parse_coff_object(object_bytes("_?$S1@?1??F@@YAX0@Z@4IA", ".bss"), build_id=BUILD)
    assert coff_findings(bad, Source("a.cpp", "void F();"), placed_in([]))
    # R2-2: compared version predicate defined(VERSION_BW1W100) == 1 is inactive under BW1W120.
    header = "#if defined(VERSION_BW1W100) == 1\nstatic int X;\n#endif\n"
    obj = parse_coff_object(object_bytes("_X", ".bss"), build_id=BUILD)
    assert coff_findings(obj, Source("a.cpp", "#include \"a.h\"\n"), placed_in([("a.h", header)]), {"_X"})
    active_header = "#if defined(VERSION_BW1W120) == 1\nstatic int X;\n#endif\n"
    assert not coff_findings(obj, Source("a.cpp", "#include \"a.h\"\n"), placed_in([("a.h", active_header)]), {"_X"})
