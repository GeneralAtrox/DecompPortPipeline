"""Examples from other units, and what the headers have inline: `core.wave.idiom_index`, `core.onboard.prepare_types`."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from compilers.registry import CATALOGUE, WORKSPACE_COMPILERS, load_registry
from core.wave.idiom_index import INDEX_FILE
from core.wave.idiom_plants import Bench, run_idiom_plants
from core.onboard.prepare_types import Types, evidence_of, types_in
from matching.dossier import MAX_DOSSIER_BYTES, DossierInput, accessors, build_dossier
from tests.test_prepare_cli import HEADER, NAMES, done, run, workspace

BW1 = Path(r"D:\bw1-decomp")
SOURCE = "void Villager::F8()\n{\n    Age = 77;\n}\n"


@pytest.mark.plant
def test_idiom_plants_all_rejected():
    report = run_idiom_plants()
    assert report.planted >= 26 and report.controls >= 10
    assert report.survived == () and report.refused_controls == ()


def test_types_in_mangled_names():
    assert types_in("?Draw@Hut@@UAEXPAULHMatrix@@ABVPoint@@@Z") == ["Hut", "LHMatrix", "Point"]
    assert types_in("Draw__3HutFP8LHMatrixi") == ["Hut", "LHMatrix"]


def test_accessors_over_several_lines():
    types = ["struct A {", "int Get() const", "{", "  if (X) { return 1; } // }", "  return 0;", "}", "int X;", "};",
             "#define TWICE(x) \\", "  ((x) + (x))"]  # fmt: skip
    assert accessors(types) == [
        "int A::Get() const { if (X) { return 1; } return 0; }", "#define TWICE(x) ((x) + (x))",
    ]  # fmt: skip


def test_prepare_shows_and_evicts_an_example_of_another_unit(work):
    """The whole way: the headers are frozen, a match of `Villager` is an example for `Abode`, whose
    functions call the same, and is none any more once other headers are frozen."""
    registry = load_registry()
    candidates = ("msvc6.5_sp5", "msvc6.6_sp6", "msvc6.0_rtm_sp3", "msvc8.0", "msvc9.0", "msvc10.0")
    compiler = next((c for c in candidates if not registry.resolve(c).is_available), None)
    assert compiler is not None, "need an unavailable MSVC compiler in catalogue for Mode B cap test"
    spec = CATALOGUE[compiler]
    project = workspace(work, compiler, header_roots=["include"])
    home = project.parent
    content = json.loads(project.read_bytes())
    del content["builds"][0]["pch"]  # so that no compiler is run
    project.write_text(json.dumps(content), encoding="utf-8")
    freeze = ("onboard", "--project", str(project), "--until", "headers", "--json")

    def shown() -> set[str]:
        done(run("prepare", "--project", str(project), "--no-ghidra", "--json"))
        output = home / ".work" / "prepare"
        rows = json.loads((output / "index.json").read_bytes())["functions"]
        texts = {row["name"]: (output / row["dossier"]).read_text(encoding="utf-8") for row in rows}
        assert all(len(text.encode()) <= MAX_DOSSIER_BYTES for text in texts.values())
        return {name for name, text in texts.items() if "Age = 77;" in text}

    done(run(*freeze))
    assert shown() == set()
    headers = json.loads((home / INDEX_FILE).read_bytes())["header_wave_id"]
    Bench(home, headers).match(NAMES[8], SOURCE)
    assert shown() == {NAMES[7], NAMES[9]}, "no compiler caps the unit at Mode B: shown to its own unit only"
    tools = home / WORKSPACE_COMPILERS / spec.places[0]
    tools.mkdir(parents=True)
    for name in spec.files_in(spec.places[0]):
        (tools / name).write_bytes(b"not a program")  # only read, for the stamp
    assert shown() == {NAMES[6], NAMES[7], NAMES[9]}, "F6 of Abode calls F7 of Villager"
    assert list(json.loads((home / INDEX_FILE).read_bytes())["entries"]) == [NAMES[8]]
    (home / "include" / "Pch.h").write_text(HEADER.replace("int Age;", "int Age, Size;"), encoding="utf-8")
    done(run(*freeze))
    assert shown() == set()


@pytest.mark.skipif(not (BW1 / "src").is_dir(), reason="bw1-decomp is not on this machine")
def test_real_headers_of_bw1():
    types = Types([BW1 / "src", BW1 / "include"], {})
    matrix = "?Set@Hut@@QAEXPAULHMatrix@@@Z"

    def dossier(callees: tuple[str, ...], offsets: set[int], comparisons: int, function: str = matrix) -> str:
        seen = evidence_of(function, callees, ())
        seen = type(seen)(seen.features, frozenset(offsets), seen.words, comparisons)
        packet = build_dossier(DossierInput(
            function, {"BW1W120": 0x401000}, compiler="msvc6.5_sp5", hints=types.hints(seen),
            disassembly=["mov eax, eax"] * 2000, starter="int a;\n" * 2000,
        ))  # fmt: skip
        assert packet.byte_size <= MAX_DOSSIER_BYTES
        return packet.markdown

    turned = dossier(("_cos", "_sin"), {0, 4, 8, 0x18, 0x1C, 0x20}, 2)
    assert "void LHMatrix::RotateY(float angle) {" in turned and "CLAMP(value, low, high)" in turned
    clamped = dossier((), set(), 2, "?SetLife@Hut@@QAEXM@Z")
    assert "#define CLAMP(value, low, high) if (value < low) { value = low; }" in clamped
    assert "void LHMatrix::PreScale(float x, float y, float z) {" in dossier((), set(range(0, 36, 4)), 0)


@pytest.mark.plant
@pytest.mark.parametrize("declaration", [
    "struct Unshared { int value; };",
    "class Unshared : public Base { int value; };",
    "typedef union { int value; } Unshared;",
    "extern int /* local */ calculate(int);",
    'extern "C" { void calculate(int); }',
])
def test_quarantine_local_declarations(work, declaration):
    from core.wave.idiom_index import LiveMatches, NoExample
    from core.wave.idiom_plants import MATCH, SOURCE

    bench = Bench(work)
    bench.match(source=declaration + "\n" + SOURCE)
    assert MATCH in bench.open().refused
    with pytest.raises(NoExample, match="local"):
        LiveMatches(work).source(MATCH)


@pytest.mark.plant
def test_live_headers_and_literal_control(work):
    from core.wave.idiom_index import LiveMatches, NoExample
    from core.wave.idiom_plants import MATCH, SOURCE

    bench = Bench(work)
    source = "// struct Example { }; extern void helper();\n" + SOURCE
    bench.match(source=source)
    assert LiveMatches(work, bench.wave).source(MATCH) == source
    assert LiveMatches(work).source(MATCH) == source
    with pytest.raises(NoExample, match="headers"):
        LiveMatches(work, "different").source(MATCH)
