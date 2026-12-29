"""`dp.py prepare` and `dp.py onboard --until headers` end to end, on a small workspace made
here: two target builds of which one function differs, a reference build and a header."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import psutil
import pytest

from compilers.registry import CompilerRegistry
from core.onboard import prepare as prepare_module
from core.cleanroom import MARKER
from core.codec import SchemaError
from core.headers.mock import run_mock
from core.headers.snapshot import load_snapshot, snapshot_root, verify_snapshot_intact
from core.onboard.onboard import ingest, open_workspace
from core.onboard.headers import compile_flags, freeze_headers, header_roots, pch_header
from core.onboard.prepare_types import MAX_TYPE_LINES, Types
from matching.dossier import MAX_DOSSIER_BYTES
from matching.starter.starter import pretty_name
from matching.starter.signature import prototype_of
from tests.test_symbol_gates_plants import REFERENCE, TARGET, program, symbols_txt

plant = pytest.mark.plant
REPO = Path(__file__).resolve().parent.parent
NAMES = {i: f"?F{i}@{'Abode' if i < 7 else 'Villager'}@@QAEXXZ" for i in range(2, 10)}
FROM_STRINGS = ("Other::Thing", "Room::Update")  # what the program's own messages name
PATCHED = 4  # the function whose constant the second target build changes
HEADER = """class Abode
{
public:
    int Wood; /* 0x0 */
    void F2();
};
class Villager
{
public:
    int Age; /* 0x0 */
    void F7();
};
"""
quiet_host = pytest.mark.skipif(
    psutil.virtual_memory().percent >= 83, reason="this host is too near the RAM brake"
)


def run(command: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(REPO / "dp.py"), command, *args],
        capture_output=True, text=True, timeout=300, shell=False, cwd=REPO,
    )  # fmt: skip


def workspace(root: Path, compiler: str = "no_such_compiler", **project) -> Path:
    """Returns the path of project.json."""
    home = root / "ws"
    (home / "include").mkdir(parents=True)
    (home / "include" / "Pch.h").write_text(HEADER, encoding="utf-8")
    builds = []
    for build, role, base in (("V1", "target", TARGET), ("V2", "target", TARGET),
                              ("R1", "reference", REFERENCE)):  # fmt: skip
        data, places = program(base)
        if build == "V2":
            old = (0x11000000 + PATCHED * 0x100).to_bytes(4, "little")
            assert data.count(old) == 1
            data = data.replace(old, (0x22000000).to_bytes(4, "little"))
        (home / f"{build}.exe").write_bytes(data)
        (home / f"{build}.txt").write_text(symbols_txt(places, NAMES), encoding="utf-8")
        builds.append({
            "id": build, "role": role, "format": "pe_coff", "arch": "x86_32",
            "binaries": [{"name": "game.exe", "path": f"{build}.exe"}],
            "symbols_hint": f"{build}.txt",
        })  # fmt: skip
    builds[0] |= {
        "default_compiler": compiler, "base_cflags": ["/nologo"],
        "pch": {"header": "include/Pch.h", "pch_name": "Pch.pch"},
    }  # fmt: skip
    content = {
        "schema": "decompile-pipeline-project/1", "name": "made", "adapter": "made",
        "primary_build": "V1", "builds": builds, **project,
    }  # fmt: skip
    path = home / "project.json"
    path.write_text(json.dumps(content), encoding="utf-8")
    return path


def done(result: subprocess.CompletedProcess) -> dict:
    assert result.returncode == 0, result.stdout + result.stderr
    return json.loads(result.stdout)


@plant
def test_prepare_plant_rejects_every_fault():
    report = done(run("prepare", "--plant", "--json"))
    assert report["passed"] and report["planted"] >= 30 and report["controls"] >= 12
    assert report["rejected"] == report["planted"] and report["refused_controls"] == 0


def test_onboard_until_headers_freezes_a_wave_once(work):
    project = workspace(work)
    home = project.parent
    first = done(run("onboard", "--project", str(project), "--until", "headers", "--json"))
    assert first["wave_id"] == "wave-001" and first["header_roots"] == ["include"]
    assert first["pch"] == [] and "no known default_compiler" in first["skipped"][0]["reason"]
    assert json.loads((home / ".work/onboard/headers.json").read_bytes()) == first
    assert (home / ".work/onboard/symbols.json").is_file()
    assert verify_snapshot_intact(snapshot_root(home) / "wave-001")
    again = done(run("onboard", "--project", str(project), "--until", "headers", "--json"))
    assert again == first
    (home / "include" / "Pch.h").write_text(HEADER + "struct New { int A; };\n", encoding="utf-8")
    changed = done(run("onboard", "--project", str(project), "--until", "headers", "--json"))
    assert changed["wave_id"] == "wave-002"
    assert verify_snapshot_intact(snapshot_root(home) / "wave-001")


def test_headers_stage_freezes_a_pch(work):
    project = workspace(work, "msvc6.5_sp5")
    tools = work / "cl"
    tools.mkdir()
    for name in ("cl.exe", "c1.dll", "c1xx.dll", "c2.dll"):
        (tools / name).write_bytes(b"not a program")  # only read, for the stamp
    loaded = open_workspace(project)
    key = ingest(loaded)[0]["key"]
    registry = CompilerRegistry({"msvc6.5_sp5": tools})
    content, kept = freeze_headers(loaded, key, registry=registry, runner=run_mock)
    assert not kept and not content["skipped"]
    assert [entry["build_id"] for entry in content["pch"]] == ["V1"]
    folder = snapshot_root(loaded.root) / content["wave_id"]
    assert verify_snapshot_intact(folder)
    flags = load_snapshot(folder).pch[0].cflags
    assert "/YuPch.h" in flags and str(loaded.root / "include") in flags
    assert freeze_headers(loaded, key, registry=registry, runner=run_mock) == (content, True)


@pytest.mark.parametrize("header, is_found", [
    ("Pch.h", True), ("INCLUDE/pch.h", True), ("other/Pch.h", True), ("Missing.h", False),
])  # fmt: skip
def test_pch_header_is_found_below_the_header_roots(work, header, is_found):
    """The workspace may lie apart from the sources, whose folders `project.json` then names."""
    home = workspace(work).parent
    apart, content = work / "apart", json.loads((home / "project.json").read_bytes())
    apart.mkdir()
    (home / "other").mkdir()
    (home / "other" / "Pch.h").write_text(HEADER, encoding="utf-8")
    roots = [home / "include"] + ([home / "other"] if header.startswith("other") else [])
    content["header_roots"] = list(map(str, roots))
    content["builds"][0]["pch"]["header"] = header
    for build in content["builds"]:
        build["binaries"][0]["path"] = str(home / build["binaries"][0]["path"])
        build["symbols_hint"] = str(home / build["symbols_hint"])
    (apart / "project.json").write_text(json.dumps(content), encoding="utf-8")
    loaded = open_workspace(apart / "project.json")
    build = loaded.project.builds[0]
    if not is_found:
        with pytest.raises(SchemaError, match="V1: no pch header Missing.h"):
            compile_flags(loaded, build, header_roots(loaded))
        return
    found = pch_header(loaded, build, header_roots(loaded))
    assert found == home / ("other" if header.startswith("other") else "include") / "Pch.h"
    flags = compile_flags(loaded, build, header_roots(loaded))
    assert str(found.parent) in flags and str(apart) not in flags


@plant
def test_plant_pch_header_that_may_be_two_files(work):
    project = workspace(work, header_roots=["include"])
    (project.parent / "include" / "more").mkdir()
    (project.parent / "include" / "more" / "Pch.h").write_text(HEADER, encoding="utf-8")
    content = json.loads(project.read_bytes())
    content["builds"][0]["pch"]["header"] = "Pch.h"
    project.write_text(json.dumps(content), encoding="utf-8")
    loaded = open_workspace(project)
    with pytest.raises(SchemaError, match="may be any of"):
        compile_flags(loaded, loaded.project.builds[0], header_roots(loaded))


@quiet_host
def test_prepare_leaves_third_party_units_out(work):
    project = workspace(work, ignored_unit_prefixes=["villager"])
    args = ("--project", str(project), "--no-ghidra")
    summary = done(run("prepare", *args, "--json"))
    count = sum("@Villager@@" in name for name in NAMES.values())
    assert summary["ignored_third_party"] == count == 3
    assert summary["functions"] == len(NAMES) + len(FROM_STRINGS) - count
    rows = json.loads((project.parent / ".work/prepare/index.json").read_bytes())["functions"]
    assert not [row["name"] for row in rows if row["name"].endswith("@Villager@@QAEXXZ")]
    shown = run("prepare", *args)
    assert "ignored_third_party: 3 functions" in shown.stdout, shown.stdout + shown.stderr
    for unit in ("Villager", "VILLAGER"):
        refused = run("prepare", *args, "--unit", unit)
        assert refused.returncode == 2 and refused.stdout == ""
        assert "is third-party: ignored_unit_prefixes has 'villager'" in refused.stderr


@quiet_host
def test_prepare_writes_clusters_and_packets(work):
    project = workspace(work)
    home = project.parent
    done(run("onboard", "--project", str(project), "--until", "headers", "--json"))
    args = ("--project", str(project), "--no-ghidra", "--json")
    summary = done(run("prepare", *args, "--wave", "wave-001"))
    every = {*NAMES.values(), *FROM_STRINGS}
    assert summary["functions"] == len(every) and summary["units"] == 4
    assert summary["wave_id"] == "wave-001"
    assert summary["clusters"] == {
        "identical_twin": len(every) - 1, "compiler_variant_twin": 0, "patch_delta": 1,
    }  # fmt: skip
    output = home / ".work" / "prepare"
    clusters = json.loads((output / "clusters.json").read_bytes())["clusters"]
    assert [c["symbol_id"] for c in clusters if c["klass"] == "patch_delta"] == [NAMES[PATCHED]]
    rows = {r["name"]: r for r in json.loads((output / "index.json").read_bytes())["functions"]}
    assert set(rows) == every
    for row in rows.values():
        dossier = (output / row["dossier"]).read_bytes()
        assert 0 < len(dossier) <= MAX_DOSSIER_BYTES and len(dossier) == row["dossier_bytes"]
        assert (output / row["starter"]).read_text(encoding="utf-8").startswith("// ")
    text = (output / rows[NAMES[3]]["dossier"]).read_text(encoding="utf-8")
    assert "# Abode::F3" in text and "V1=0x" in text and "V2=0x" in text
    assert "caller: Abode::F2" in text and "callee: Abode::F4" in text
    assert "int Wood;" in text and "R1" in text

    one = done(run("prepare", *args, "--unit", "villager"))
    assert one["functions"] == 3 and one["units"] == 1
    clusters = json.loads((output / "clusters.json").read_bytes())["clusters"]
    assert len(clusters) == len(every)  # a unit's run keeps the clusters of the whole project


@plant
def test_plant_headers_of_all_functions_at_once(work, monkeypatch):
    """A function's header lines are made when its packet is near, not all of them ahead of the first."""
    project, read, waiting = workspace(work), [], []

    def header_of(self, symbol: str) -> tuple[str, ...]:
        read.append(symbol)
        return ()

    def packet(*args) -> tuple:
        waiting.append(len(read) - len(waiting))
        return "# f\n", "// f\n", [], ""

    monkeypatch.setattr(prepare_module, "JOBS_AHEAD", 1, raising=False)
    monkeypatch.setattr(Types, "header_of", header_of)
    monkeypatch.setattr(prepare_module, "_packet", packet)
    monkeypatch.setattr(prepare_module, "load_config", lambda _: SimpleNamespace(worker_limits={"compile": 1}))
    summary = prepare_module.prepare(project, ghidra=False, broker_factory=lambda *_: None)
    names = [row["name"] for row in json.loads((project.parent / ".work/prepare/index.json").read_bytes())["functions"]]
    assert summary["functions"] == len(names) == len(read) == len(waiting) > 4
    assert read == names  # each in its place
    assert max(waiting) <= 2, waiting  # one that is worked on, and one that is made meanwhile


@quiet_host
@pytest.mark.parametrize("extra", [("--unit", "Nothing"), ("--wave", "wave-009"),
                                   ("--wave", "../..")])  # fmt: skip
def test_prepare_refuses_what_is_not_there(work, extra):
    result = run("prepare", "--project", str(workspace(work)), "--no-ghidra", *extra)
    assert result.returncode == 2 and "prepare:" in result.stderr, result.stdout + result.stderr


@plant
@pytest.mark.parametrize("command", [("prepare",), ("onboard", "--until", "headers")])
def test_plant_clean_room_workspace_is_refused(work, command):
    project = workspace(work)
    (project.parent / MARKER).write_text("test truth only", encoding="utf-8")
    result = run(*command, "--project", str(project))
    assert result.returncode == 2 and "clean-room" in result.stderr, result.stdout + result.stderr
    assert not (project.parent / ".work").exists()


@plant
@pytest.mark.parametrize("roots", [["../truth"], ["."], ["include", "melee"]])
def test_plant_header_root_that_may_not_be_read(work, roots):
    project = workspace(work, header_roots=roots)
    for folder in (project.parent.parent / "truth", project.parent / "melee"):
        folder.mkdir()
        (folder / "Truth.h").write_text("class Truth;\n", encoding="utf-8")
    (project.parent.parent / "truth" / MARKER).write_text("test truth only", encoding="utf-8")
    result = run("onboard", "--project", str(project), "--until", "headers")
    assert result.returncode == 2, result.stdout + result.stderr
    assert not (project.parent / "state").exists()


def test_a_prototype_is_found_behind_the_lines_that_a_dossier_has_room_for(work):
    many = "".join(f"    void Before{i}(int a);\n" for i in range(MAX_TYPE_LINES + 20))
    text = f"class Town;\nclass Path\n{{\npublic:\n{many}    static bool Make(Town* town, int routes);\n}};\n"
    (work / "Path.h").write_text(text, encoding="utf-8")
    (work / "Free.h").write_text("class Town;\nbool IsNear(Town* town, float distance = 1.0f);\n", encoding="utf-8")
    types = Types([work], {})
    for symbol, wanted in (
        ("?Make@Path@@SA_NPAVTown@@H@Z", "bool Path::Make(Town* town, int routes)"),
        ("?IsNear@@YA_NPAVTown@@M@Z", "bool IsNear(Town* town, float distance)"),
    ):
        assert not any("Make" in line for line in types.of(symbol))
        assert prototype_of(symbol, pretty_name(symbol), types.header_of(symbol)).head == wanted
    assert types.header_of("?Make@Nowhere@@SA_NXZ") == () == types.header_of("?Nothing@@YAXXZ")
    assert Types([], {}).header_of("?IsNear@@YA_NPAVTown@@M@Z") == ()


def test_a_prototype_is_not_taken_from_a_comment_or_from_the_body_of_a_macro(work):
    text = (
        "/* int Go(int old); */\n#define DECLARE \\\n    int Go(int broken); \\\n    void* operator new(size_t broken);\n"
        "// void* operator new(size_t older);\nint Go(int /* int Go(int no); */ now);\nvoid* operator new(size_t size);\n"
    )
    (work / "Go.h").write_text(text, encoding="utf-8")
    (work / "Only.h").write_text("// int Gone(int a);\nint Goner(int a);\n", encoding="utf-8")
    types = Types([work], {})
    for symbol, wanted in (("?Go@@YAHH@Z", "int Go(int now)"), ("??2@YAPAXI@Z", "void* operator new(size_t size)")):
        lines = types.header_of(symbol)
        assert "broken" not in "".join(lines) and "old" not in "".join(lines), lines
        assert prototype_of(symbol, pretty_name(symbol), lines).head == wanted
    assert types.header_of("?Gone@@YAHH@Z") == ()


@plant
@pytest.mark.parametrize("prefix", ["struct Invented { int field; };", "class Fake;", "union Fake { int a; };",
                                    'extern "C" int helper(int);', "extern int helper();"])
def test_neighbor_quarantine(work, prefix):
    from core.audit_fixture import FIRST, SECOND, add_match, small_workspace
    from core.onboard.prepare_neighbors import Neighbors

    root = small_workspace(work / "ws").parent
    units = {FIRST: "Hut.cpp", SECOND: "Hut.cpp"}
    body = "int Hut::Tick(int k)\n{\n    return k;\n}\n"
    add_match(root, FIRST, prefix + "\n" + body)
    neighbors = Neighbors(root, units)
    assert neighbors._code_of(FIRST, body)
    assert not neighbors._code_of(FIRST, prefix + "\n" + body)
    assert not neighbors.of(SECOND)


@plant
def test_neighbor_fallback_requires_active_headers(work):
    from core.audit_fixture import FIRST, SECOND, add_match, edit_ledger, small_workspace
    from core.onboard.prepare_neighbors import Neighbors

    root = small_workspace(work / "ws").parent
    units = {FIRST: "Hut.cpp", SECOND: "Hut.cpp"}
    add_match(root, FIRST, "int Hut::Tick(int k)\n{\n    return k;\n}\n")
    edit_ledger(lambda rows: rows[FIRST].update(header_wave_id="old"))(root)
    assert not Neighbors(root, units, header_wave_id="new").of(SECOND)
    assert Neighbors(root, units, header_wave_id="old").of(SECOND)


def test_free_c_types_header_include_and_unit_filename(work):
    from core.onboard.prepare_inputs import matches_unit
    from core.onboard.prepare_types import Types

    inc = work / "inc"
    inc.mkdir()
    (inc / "stream.h").write_text(
        "struct Stream { int pos; short active; };\n"
        "int stream_tell(struct Stream *s);\n"
    )
    types = Types([inc], {})
    lines = "\n".join(types.of("stream_tell"))
    assert "struct Stream" in lines and "int stream_tell(struct Stream *s);" in lines
    assert types.header_include("stream_tell") == "stream.h"
    assert matches_unit("S_VORBIS_CodecOpenStream", r"D:\a\vkQuake\x64\Release\vorbis.obj", "vorbis.obj")
