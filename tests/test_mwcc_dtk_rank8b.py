"""Synthetic PowerPC objects, linked images and DTK templates for Rank 8b."""
import pytest

from compilers import mwcc
from compilers.catalogue import CATALOGUE
from compilers.clues import combine
from compilers.fingerprint import fingerprint_functions, fingerprint_image
from formats.base import BinaryImage, SectionView, make_slice
from formats.nintendo import ARCH
from projects.base import AdapterError
from projects.dtk.layout import compiler_id, read_layout
from projects.dtk.adapter import DtkAdapter
from symbols.readers.debug_fixtures import build_elf


def _comment(comment):
    return combine(mwcc.comment_clues(build_elf({".comment": comment})))


@pytest.mark.parametrize("marker", [b"\0", b"\n"])
def test_binary_comment(marker):
    found = _comment(b"CodeWarrior" + marker + b"\x02\x04\x07\x01\x01")
    assert (found.compiler_id, found.confidence) == ("mwcc_2.4.7", 0.99)


def test_ascii_comment():
    found = _comment(b"CodeWarrior 2.4.7")
    assert found.compiler_id == "mwcc_2.4.7"
    assert found.confidence < 0.99


@pytest.mark.parametrize("suffix", [
    b"!\x02\x04\x07", b"\0\x02\x04", b"\0\x00\x04\x07", b"\n\xff\x04\x07",
    b"\0\x02\xff\x07", b"\0\x02\x04\xff", b"\x002.4.7", b" 2.4.7junk",
])
def test_invalid_comment(suffix):
    assert _comment(b"CodeWarrior" + suffix).compiler_id == "unknown"


_PROLOGUE = bytes.fromhex("9421fff0 7c0802a6 90010014")
_EPILOGUE = bytes.fromhex("7c0803a6 38210010 4e800020")
_MAC = bytes.fromhex("7c0802a6 90010008 9421ffc0")


def _image(parts, kind):
    sections = tuple(
        SectionView(i, f".text{i}", 0x80004000 + i * 256, len(code), 0, code, executable=True)
        for i, code in enumerate(parts)
    )
    return fingerprint_image(b"", BinaryImage(kind, ARCH, "big", sections))


@pytest.mark.parametrize("kind,frame,expected", [
    ("dol", _PROLOGUE, mwcc.NEW), ("dol", _EPILOGUE, mwcc.NEW), ("apple_pef", _MAC, mwcc.MAC),
])
def test_section_boundaries(kind, frame, expected):
    halves = (frame[:8], frame[8:]) * 3
    assert all(not mwcc.frame_styles(part) and not mwcc.epilogue_styles(part) for part in halves)
    assert _image(halves, kind).compiler_id == "unknown"
    assert _image([frame] * 2, kind).compiler_id == "unknown"
    assert _image([frame] * 3, kind).compiler_id == expected


def test_share_uses_all_sections():
    old = bytes.fromhex("7c0802a6 90010004 9421fff0")
    assert _image([_PROLOGUE * 3, old], "dol").compiler_id == "unknown"
    assert _image([_PROLOGUE * 4, old], "dol").compiler_id == mwcc.NEW


def test_function_records_do_not_share_instructions():
    records = []
    for i, code in enumerate((_PROLOGUE[:8], _PROLOGUE[8:])):
        section = SectionView(i, f".text{i}", 0x80004000 + i * 256, len(code), 0, code, executable=True)
        records.append(make_slice(ARCH, section, code, section.va, f"f{i}", (), "test", "main"))
    assert fingerprint_functions(records).compiler_id == "unknown"


def _template(root, libraries, linker="GC/2.6"):
    folder = root / "config/TEST"
    folder.mkdir(parents=True)
    (folder / "config.yml").write_text("object: main.dol\nhash: " + "0" * 40 + "\n")
    (root / "configure.py").write_text(f'config.linker_version = "{linker}"\nconfig.libs = ' + libraries)
    return read_layout(root)


@pytest.mark.parametrize("key", ["mw_version", "compiler_version"])
def test_compiler_precedence(tmp_path, key):
    layout = _template(tmp_path, """[
        {"lib": "one", "mw_version": "GC/1.3.2", "objects": [
            Object(Matching, "first.c", mw_version="GC/1.2.5n", extra_cflags=["-O4"]),
            Object(Matching, "second.c"),
            Object(Matching, "unknown.c", mw_version="GC/9.9"),
            Object(Matching, "default.c", mw_version=config.linker_version),
        ]},
        {"lib": "two", "objects": [Object(NonMatching, "third.cpp")]},
    ]""".replace("mw_version", key))
    assert {unit.name: layout.compiler_of(unit) for unit in layout.units} == {
        "first.c": "mwcc_2.3.3", "second.c": "mwcc_2.4.2",
        "unknown.c": "GC/9.9", "default.c": "mwcc_2.4.7", "third.cpp": "mwcc_2.4.7",
    }
    assert layout.units[0].options == (f"{key}='GC/1.2.5n'", "extra_cflags=['-O4']")


def test_computed_library_names_are_never_evaluated(tmp_path):
    layout = _template(tmp_path, """[
        {"lib": name(), "mw_version": "GC/1.3.2", "objects": [Object(Matching, "a.c")]},
        {"lib": name(), "mw_version": "GC/1.2.5n", "objects": [Object(Matching, "b.c")]},
    ]""")
    assert [unit.module for unit in layout.units] == ["name()", "name()"]
    assert [layout.compiler_of(unit) for unit in layout.units] == ["mwcc_2.4.2", "mwcc_2.3.3"]


def test_unpacked_object_compilers(tmp_path):
    layout = _template(tmp_path, """[
        {"lib": "a", "mw_version": "GC/1.3.2", "objects": [
            Object(Matching, "x.c", **{"mw_version": "GC/9.9"}),
            Object(Matching, "y.c", **{**{"compiler_version": "GC/1.2.5n"}}),
        ]},
    ]""")
    assert [layout.compiler_of(unit) for unit in layout.units] == ["GC/9.9", "mwcc_2.3.3"]
    assert layout.units[0].options == ("**{'mw_version': 'GC/9.9'}",)


def test_unpacked_libraries(tmp_path):
    layout = _template(tmp_path, """[
        {"lib": other(), **{"objects": [Object(Matching, "lost.c")]}},
        {**{**{"lib": "b", "mw_version": "GC/9.9", "objects": [Object(Matching, "b.c")]}},
         "mw_version": "GC/1.3.2"},
    ]""")
    assert [(u.module, u.name, layout.compiler_of(u)) for u in layout.units] == [
        ("other()", "lost.c", "mwcc_2.4.7"), ("b", "b.c", "mwcc_2.4.2"),
    ]


@pytest.mark.parametrize("declaration,expected", [
    ("dict(**LIB)", "mwcc_2.4.2"),
    ("dict(**LIB, **other)", "mwcc_2.4.2"),
    ('dict(**LIB, compiler_version="GC/9.9")', "GC/9.9"),
    ('{**dict(**LIB), "mw_version": "GC/1.2.5n"}', "mwcc_2.3.3"),
    ('dict(LIB, mw_version="GC/9.9")', "GC/9.9"),
    ('dict(dict(**LIB), mw_version="GC/9.9")', "GC/9.9"),
    ('dict({**LIB}, **other, mw_version="GC/9.9")', "GC/9.9"),
    ('dict(LIB | {"mw_version": "GC/1.2.5n"})', "mwcc_2.3.3"),
])
def test_dict_library_unpack(tmp_path, declaration, expected):
    library = '{"lib": "a", "mw_version": "GC/1.3.2", "objects": [Object(Matching, "x.c")]}'
    layout = _template(tmp_path, "[" + declaration.replace("LIB", library) + "]")
    assert [(u.module, u.name, layout.compiler_of(u)) for u in layout.units] == [("a", "x.c", expected)]


def test_positional_dict_merge_order(tmp_path):
    layout = _template(tmp_path, """[
        dict({"lib": "old", "objects": [Object(Matching, "x.c")], "mw_version": "GC/1.3.2"},
             **{"lib": "new"}, mw_version="GC/9.9"),
    ]""")
    assert [(u.module, u.name, layout.compiler_of(u)) for u in layout.units] == [("new", "x.c", "GC/9.9")]


def test_positional_dict_conflict(tmp_path):
    with pytest.raises(AdapterError, match=r"conflicting compilers for x\.c: 'mwcc_2\.4\.2' and 'GC/9\.9'"):
        _template(tmp_path, """[
            {"lib": "a", "objects": [Object(Matching, "x.c")]},
            dict(dict(**{"lib": "b", "objects": [Object(Matching, "x.c")]}),
                 mw_version="GC/9.9"),
        ]""", linker="GC/1.3.2")


def test_dict_library_unpack_with_keyword(tmp_path):
    layout = _template(tmp_path, """[
        dict(**{"lib": "a", "objects": [Object(Matching, "x.c")]}, mw_version="GC/1.3.2"),
    ]""")
    assert [layout.compiler_of(u) for u in layout.units] == ["mwcc_2.4.2"]


def test_dict_library_unpack_conflict(tmp_path):
    with pytest.raises(AdapterError, match=r"conflicting compilers for x\.c: 'mwcc_2\.4\.2' and 'GC/9\.9'"):
        _template(tmp_path, """[
            {"lib": "a", "mw_version": "GC/1.3.2", "objects": [Object(Matching, "x.c")]},
            dict(**{"lib": "b", "mw_version": "GC/9.9", "objects": [Object(Matching, "x.c")]}),
        ]""")


def test_object_option_helper_does_not_add_units(tmp_path):
    layout = _template(tmp_path, """[dict(lib="a", objects=[
        Object(Matching, "x.c", extra_cflags=tools.helper(options=dict(
            lib="b", objects=[Object(Matching, "x.c", mw_version="GC/9.9")]))),
    ])]""", linker="GC/1.3.2")
    assert [(u.module, u.name, layout.compiler_of(u)) for u in layout.units] == [("a", "x.c", "mwcc_2.4.2")]


@pytest.mark.parametrize("objects", [
    '[Object(Matching, "x.c", INNER)]',
    '[Object(Matching, "x.c", extra_cflags=INNER)]',
    '[Object(Matching, "x.c"), tools.helper(INNER, options=INNER)]',
    '[Object(Matching, "x.c")] if INNER else []',
    '[Object(Matching, "x.c") for item in INNER if INNER]',
])
def test_object_arguments_and_conditions_do_not_add_units(tmp_path, objects):
    objects = objects.replace("INNER", 'Object(Matching, "hidden.c")')
    layout = _template(tmp_path, f'[dict(lib="a", objects={objects})]')
    assert [u.name for u in layout.units] == ["x.c"]


@pytest.mark.parametrize("objects", [
    "[A] + [B]", "[A] if enabled else [B]", "[A for item in items] + [B]",
    "[*[A], B]", "list((A, B))", "tuple([A, B])", "{A, B}", "list(A for item in items) + [B]",
])
def test_object_collection_expressions(tmp_path, objects):
    objects = objects.replace("A", 'Object(Matching, "a.c")').replace("B", 'CustomObject(Matching, "b.c")')
    layout = _template(tmp_path, f'[dict(lib="a", objects={objects})]')
    assert [u.name for u in layout.units] == ["a.c", "b.c"]


def test_helper_unpack_is_not_a_library(tmp_path):
    layout = _template(tmp_path, """[
        {"lib": "a", "objects": [Object(Matching, "x.c")]},
        helper(**{"lib": "b", "objects": [Object(Matching, "y.c")]}),
        helper(**dict(**{"lib": "c", "objects": [Object(Matching, "z.c")]})),
        helper(**dict({"lib": "d", "objects": [Object(Matching, "d.c")]}, mw_version="GC/9.9")),
        helper(**{**dict(dict({"lib": "e", "objects": [Object(Matching, "e.c")]}))}),
        helper(dict({"lib": "f", "objects": [Object(Matching, "f.c")]}, mw_version="GC/9.9")),
        helper({**{"lib": "g", "objects": [Object(Matching, "g.c")]}}),
    ]""")
    assert [(u.module, u.name) for u in layout.units] == [("a", "x.c")]


@pytest.mark.parametrize("call", [
    "tools.helper(LIB)", "helper(options=LIB)", "tools.helper([LIB])",
    "helper(options={'nested': [LIB]})", "tools.helper(**dict(options=LIB))",
])
def test_helper_arguments_are_not_libraries(tmp_path, call):
    library = 'dict({"lib": "b", "objects": [Object(Matching, "x.c")]}, mw_version="GC/9.9")'
    layout = _template(tmp_path, '[{"lib": "a", "objects": [Object(Matching, "x.c")]}]\n'
                       + call.replace("LIB", library), linker="GC/1.3.2")
    assert [(u.module, u.name, layout.compiler_of(u)) for u in layout.units] == [("a", "x.c", "mwcc_2.4.2")]


@pytest.mark.parametrize("statement", [
    "config.libs.append(LIB)", "config.libs.extend([dict(LIB)])", "config.libs.insert(0, LIB)",
    "config.libs = list([LIB])", "config.libs = tuple([LIB])",
])
def test_library_container_calls(tmp_path, statement):
    library = '{"lib": "a", "mw_version": "GC/1.3.2", "objects": [Object(Matching, "x.c")]}'
    layout = _template(tmp_path, "[]\n" + statement.replace("LIB", library))
    assert [(u.module, u.name, layout.compiler_of(u)) for u in layout.units] == [("a", "x.c", "mwcc_2.4.2")]


@pytest.mark.parametrize("key", ["mw_version", "compiler_version"])
def test_literal_compilers_are_not_defaults(tmp_path, key):
    layout = _template(tmp_path, """[
        {"lib": "a", "mw_version": "GC/1.3.2", "objects": [
            Object(Matching, "x.c", mw_version="config.linker_version"),
            Object(Matching, "y.c", mw_version=""),
            Object(Matching, "z.c", mw_version=config.linker_version),
            Object(Matching, "inherit.c"),
        ]},
        {"lib": "b", "mw_version": "", "objects": [Object(Matching, "b.c")]},
    ]""".replace("mw_version", key))
    assert [layout.compiler_of(unit) for unit in layout.units] == [
        "config.linker_version", "", "mwcc_2.4.7", "mwcc_2.4.2", "",
    ]
    build, = DtkAdapter().discover_project(tmp_path).builds
    assert build.unit_compiler_overrides == {
        "x.c": "config.linker_version", "y.c": "", "inherit.c": "mwcc_2.4.2", "b.c": "",
    }


@pytest.mark.parametrize("first", ['"GC/9.9"', "config.linker_version"])
def test_conflicting_compilers_for_same_source(tmp_path, first):
    with pytest.raises(AdapterError, match=r"conflicting compilers for x\.c"):
        _template(tmp_path, """[
            {"lib": "a", "mw_version": FIRST, "objects": [Object(Matching, "x.c")]},
            {"lib": "b", "mw_version": "GC/1.3.2", "objects": [Object(Matching, "x.c")]},
        ]""".replace("FIRST", first))


def test_same_source_with_equivalent_compilers(tmp_path):
    layout = _template(tmp_path, """[
        {"lib": "a", "objects": [Object(Matching, "x.c")]},
        {"lib": "b", "mw_version": "GC/2.6", "objects": [Object(Matching, "x.c")]},
    ]""")
    assert [layout.compiler_of(unit) for unit in layout.units] == ["mwcc_2.4.7"] * 2


@pytest.mark.parametrize("folder,alias", [
    ("GC/1.1p1", "mwcc_233_159p1"), ("GC/3.0a5.2", "mwcc_41_60831"), ("Wii/1.0", "mwcc_43_145"),
])
def test_catalogue_builds(folder, alias):
    name = compiler_id(folder)
    assert name and name == compiler_id(alias)
    assert CATALOGUE[name].places[0] == folder
