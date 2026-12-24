"""`dp.py onboard` end to end, on a small workspace made here: the five streams and their order of
precedence, the files it writes, the compiler cap, and what it refuses."""
from __future__ import annotations

import json
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from core.cleanroom import MARKER
from symbols.cold_fixtures import has_tools
from symbols.graph import SymbolGraph
from tests.binary_fixtures import COFF_RDATA, COFF_TEXT, Sec, Sym, coff_object, pe_file

plant = pytest.mark.plant
REPO = Path(__file__).resolve().parent.parent
TARGET, REFERENCE, DONOR = 0x401000, 0x501000, 0x601000
RDATA = 0x4000  # from the start of the code
COUNT = 80
LIBRARY = 2  # the function that the SDK also holds
MESSAGES = {0: b"Other::Thing(", 1: b"Room::Update("}


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(REPO / "dp.py"), "onboard", *args],
        capture_output=True, text=True, timeout=120, shell=False, cwd=REPO,
    )  # fmt: skip


def body(index: int, call_at: int | None, message: int | None) -> bytes:
    """A function with constants of its own that calls the next one."""
    code = bytearray(b"\x55\x8b\xec")
    if message is not None:
        code += b"\x68" + struct.pack("<I", message) + b"\x58"
    for step in range(20 if index == LIBRARY else 4):
        code += b"\xb8" + struct.pack("<I", 0x11000000 + index * 0x100 + step)
    if call_at is not None:
        code += b"\xe8" + struct.pack("<i", call_at - (len(code) + 5))
    return bytes(code + b"\x5d\xc3")


def program(base: int) -> tuple[bytes, list[int]]:
    """A chain of functions, and where each starts."""
    places = {i: 48 * i + (128 if i > LIBRARY else 0) for i in range(COUNT)}
    code = bytearray(b"\xcc" * (places[COUNT - 1] + 64))
    strings, at = bytearray(b"\0"), {}
    for index, text in MESSAGES.items():
        at[index] = base + RDATA + len(strings)
        strings += text + b"\0"
    for index, start in places.items():
        call = places[index + 1] - start if index + 1 < COUNT else None
        made = body(index, call, at.get(index))
        code[start : start + len(made)] = made
    sections = [
        Sec(".text", bytes(code), COFF_TEXT, va=base),
        Sec(".rdata", bytes(strings), COFF_RDATA, va=base + RDATA),
    ]
    return pe_file(sections), [base + places[i] for i in range(COUNT)]


def symbols_txt(places: list[int], names: dict[int, str]) -> str:
    """With each function's true size."""
    rows = []
    for index, name in names.items():
        call, message = (0 if index + 1 < COUNT else None), (0 if index in MESSAGES else None)
        size = len(body(index, call, message))
        rows.append(f"{name} = .text:0x{places[index]:08X}; // type:function size:0x{size:X}\n")
    return "".join(rows)


def library_object() -> bytes:
    """The object file that the program's `LIBRARY` function came from."""
    code = bytearray(body(LIBRARY, 0, None))
    call = len(code) - 2 - 5
    code[call + 1 : call + 5] = bytes(4)
    text = Sec(".text", bytes(code), COFF_TEXT, ((call + 1, 1, 20),))
    return coff_object([text], [Sym("_sdk_two", 1, 0, True), Sym("_next", 0)])


def project(name: str, builds: list[dict], **extra) -> dict:
    head = {"schema": "decompile-pipeline-project/1", "name": name, "adapter": "generic_dtk"}
    return head | {"primary_build": builds[0]["id"], "builds": builds} | extra


def build(build_id: str, role: str, file: str, **extra) -> dict:
    head = {"id": build_id, "role": role, "format": "pe_coff", "arch": "x86_32"}
    return head | {"binaries": [{"name": "game.exe", "path": file}]} | extra


def workspace(root: Path) -> Path:
    """A target, a reference build with names, an SDK and a donor game. Returns project.json."""
    game, donor = root / "game", root / "donor"
    for folder in (game / "libs", donor):
        folder.mkdir(parents=True)
    target, places = program(TARGET)
    reference, other = program(REFERENCE)
    third, theirs = program(DONOR)
    (game / "target.exe").write_bytes(target)
    (game / "reference.exe").write_bytes(reference)
    (game / "target.txt").write_text(symbols_txt(places, {0: "DebugZero"}))
    refs = {1: "RefOne", LIBRARY: "RefTwo", 3: "RefThree"}
    (game / "reference.txt").write_text(symbols_txt(other, refs))
    (game / "libs" / "sdk.obj").write_bytes(library_object())
    (donor / "donor.exe").write_bytes(third)
    (donor / "donor.txt").write_text(symbols_txt(theirs, {i: f"Donor{i}" for i in range(COUNT)}))
    donor_build = build("D", "target", "donor.exe", symbols_hint="donor.txt")
    (donor / "project.json").write_text(json.dumps(project("donor", [donor_build])))
    builds = [
        build("T", "target", "target.exe", symbols_hint="target.txt", default_compiler="msvc4.2"),
        build("R", "reference", "reference.exe", symbols_hint="reference.txt"),
    ]
    content = project(
        "game", builds, sdk_libraries=["libs"],
        symbol_priors=["../donor", "laptop2:lionhead/Some Game"],
    )  # fmt: skip
    (game / "project.json").write_text(json.dumps(content))
    (game / "machines.local.json").write_text('{"machines": []}')  # not those of this machine
    return game / "project.json"


def read(project_json: Path, name: str) -> dict:
    return json.loads((project_json.parent / ".work/onboard" / name).read_text("utf8"))


@plant
def test_plant_cli_rejects_every_phase_2_fault():
    done = run("--plant", "--json")
    result = json.loads(done.stdout)
    assert done.returncode == 0 and result["passed"], done.stdout + done.stderr
    assert result["planted"] == result["rejected"] >= 70 and not result["refused_controls"]
    assert len(result["suites"]) == 6 + has_tools()  # the cold suite needs Visual C++ 6.5
    assert all(suite["planted"] and suite["controls"] for suite in result["suites"].values())


def test_ingest_writes_fingerprints_and_resumes(work):
    path = workspace(work)
    done = run("--project", str(path), "--until", "ingest")
    assert done.returncode == 0 and "written" in done.stdout, done.stderr
    content = read(path, "ingest.json")
    assert [b["key"] for b in content["binaries"]] == ["T", "R"]
    first = content["binaries"][0]
    assert first["format"] == "pe" and first["fingerprint"]["compiler_id"] != ""
    declared = first["declared"]["*"]
    assert declared["mode_cap"] == "mode_b" and "msvc4.2" in declared["compiler_gap_reason"]
    assert any(gap["compiler_id"] == "msvc4.2" for gap in content["gaps"])
    assert not (path.parent / ".work/onboard/symbols.json").exists()

    before = (path.parent / ".work/onboard/ingest.json").read_bytes()
    again = run("--project", str(path), "--until", "ingest")
    assert "already current" in again.stdout
    assert (path.parent / ".work/onboard/ingest.json").read_bytes() == before
    hint = path.parent / "target.txt"
    hint.write_text(hint.read_text().replace("DebugZero", "DebugNought"))
    changed = run("--project", str(path), "--until", "ingest")
    assert "written" in changed.stdout and read(path, "ingest.json")["key"] != content["key"]


@plant
def test_plant_a_weaker_stream_never_names_over_a_stronger_one(work):
    path = workspace(work)
    done = run("--project", str(path), "--until", "symbols")
    assert done.returncode == 0, done.stdout + done.stderr
    content = read(path, "symbols.json")
    names = {int(n["symbol_id"], 16): n for n in content["builds"]["T"]["names"]}
    places = program(TARGET)[1]
    expected = [
        ("DebugZero", "debug_info"),
        ("Room::Update", "embedded_metadata"),
        ("_sdk_two", "sdk_library"),
        ("RefThree", "cross_build"),
        ("Donor4", "cross_game"),
    ]
    found = [(names[places[i]]["name"], names[places[i]]["stream"]) for i in range(5)]
    assert found == expected
    assert all(content["claims_by_stream"].values()), content["claims_by_stream"]

    graph = SymbolGraph.load(path.parent / ".work/onboard/provenance.json")
    beaten = {(c.kept, c.refused) for c in graph.conflicts("T")}
    for kept, refused in (
        ("DebugZero", "Other::Thing"), ("Room::Update", "RefOne"),
        ("_sdk_two", "RefTwo"), ("RefThree", "Donor3"),
    ):  # fmt: skip
        assert (kept, refused) in beaten
    assert content["ingest_key"] == read(path, "ingest.json")["key"]
    assert content["cross_game"]["gates"]["T"][0]["refusal"] == ""
    assert "laptop2" in content["cross_game"]["skipped_priors"][0]
    assert not list((path.parent / ".work/onboard").glob("*.tmp"))

    before = read(path, "provenance.json")
    assert run("--project", str(path)).returncode == 0
    assert read(path, "provenance.json") == before


@plant
@pytest.mark.parametrize("where", ["game", "donor", "game/libs"])
def test_plant_a_clean_room_input_is_refused(work, where):
    path = workspace(work)
    (work / where / MARKER).write_text("test truth only")
    done = run("--project", str(path), "--until", "symbols")
    assert done.returncode == 2 and "clean-room" in done.stderr, done.stdout + done.stderr
    assert not (path.parent / ".work").exists()


@plant
def test_plant_a_binary_with_another_hash_is_refused(work):
    path = workspace(work)
    content = json.loads(path.read_text())
    content["builds"][0]["binaries"][0]["sha1"] = "0" * 40
    path.write_text(json.dumps(content))
    done = run("--project", str(path), "--until", "ingest")
    assert done.returncode == 2 and "sha1" in done.stderr


def test_headers_stage_needs_a_readable_project(work):
    done = run("--until", "headers")
    assert done.returncode == 2 and "--project" in done.stderr
    done = run("--project", str(work / "p.json"), "--until", "headers")
    assert done.returncode == 2 and "p.json" in done.stderr
