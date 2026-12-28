"""The name graph and streams 3 to 5: planted faults are refused, and real builds are matched in
time and with the required precision."""
from __future__ import annotations

import csv
import json
import re
import struct
import time
from collections import defaultdict
from dataclasses import replace
from functools import cache
from pathlib import Path

import pytest

from core.cleanroom import CleanRoomViolation
from core.codec import SchemaError
from core.schema import ProvenanceRecord
from formats import load_binary
from symbols.cross_build import align_builds, run_cross_build_plants
from symbols.cross_game import Donor, run_cross_game_plants, transplant
from symbols.function_facts import ProgramFacts, function_bounds, gather
from symbols.function_starts import find_starts, fixed_registers, flat_image
from symbols.graph import STREAMS, SymbolGraph, is_placeholder
from symbols.neutral_names import neutral_name
from symbols.readers.pef_pointers import resolve_pointers
from symbols.sdk_matcher import match_libraries, run_sdk_plants
from symbols.sdk_signature import load_library
from symbols.symbol_library import SymbolLibrary, pack_names
from tests.test_formats_and_arch import needs

plant = pytest.mark.plant
REPO = Path(__file__).resolve().parent.parent
BW1 = Path("D:/bw1-decomp")
SKIES = Path("C:/Projects/Phangrade/Integrations/GameCube/SkiesOfArcadia")
SKIES_DC = REPO / ".work/truth/skies_us_1ST_READ.BIN"

SDK_LIMIT_S = 25.0
MIN_PRECISION = 0.99


@plant
@pytest.mark.parametrize("arch", ["sh4", "sh4_le"])
@pytest.mark.parametrize(
    "words,expected",
    [
        # The two halves of a longword and adjacent short literals look like a frame.
        ((0xD001, 11, 9, 0, 0x4F22, 0x2F86, 11, 9), set()),
        ((0x9002, 0x9102, 11, 9, 0x4F22, 0x2F86, 11, 9), set()),
        ((0xC701, 9, 11, 9, 0x4F22, 0x2F86, 11, 9), set()),
        # Branches in alignment fill and in the high half of a literal aim at a lone save.
        ((0xD001, 11, 9, 0xB003, 0, 0xB001, 9, 9, 0x4F22, 11, 9), set()),
        # A real call and a real pointer both aim inside a pool.
        ((0xB004, 9, 0xD001, 11, 9, 0, 0x4F22, 0x2F86, 11, 9), set()),
        ((0xD001, 0xD102, 11, 9, 12, 0x8C01, 0x4F22, 0x2F86, 11, 9), set()),
        # A load-shaped constant cannot hide the real prologue that follows.
        ((0xD001, 9, 11, 9, 0xD000, 0x2F86, 0x4F22, 0x2F86, 11, 9), {12}),
        ((0x9002, 9, 11, 9, 0x4F22, 0x4F22, 0x2F86, 11, 9), {10}),
        # A local bra jumps over the pool. A backward bsr instead names a leaf after it.
        ((0xD001, 0xA003, 9, 0, 0x4F22, 0x2F86, 0x4F22, 0x2F86, 11, 9), set()),
        ((0xD001, 9, 11, 9, 0, 0, 0xE001, 11, 9, 0xBFFB, 9), {12}),
        # A dead load after bra cannot turn the next function into a pool.
        ((0xA002, 9, 0xD001, 9, 11, 9, 0x4F22, 0x2F86, 11, 9), {12}),
        # A forward bra can span a block reached by a later back edge, its pool and a real frame.
        ((0xA00A, 9, 0xD001, 11, 9, 0, 0x4F22, 0x2F86, 0x4F22, 0x2F86, 11, 9, 0xAFF4, 9), {16}),
        # A back edge enters the gap, but a dead load before its destination stays dead.
        ((0xA002, 9, 0xD002, 9, 0x4110, 0x8BFB, 11, 9, 0x4F22, 0x2F86, 0x4F22, 0x2F86, 11, 9), {20}),
        ((0xA002, 9, 0xD002, 9, 0x4110, 0x8BFC, 11, 9, 0x4F22, 0x2F86, 11, 9), {16}),
        # bf reaches the second load. Its literal looks like a bra to the dead first load.
        ((0xA002, 9, 0xD003, 0xD002, 0x4110, 0x8BFC, 11, 9, 0xAFF8, 9, 0x4F22, 0x2F86, 11, 9), {20}),
        # Without bf the only edge cancels itself. Only the last frame is unambiguous.
        ((0xA002, 9, 0xD003, 0xD002, 0x4110, 9, 11, 9, 0xAFF8, 9,
          0x4F22, 0x2F86, 11, 9, 0x4F22, 0x2F86, 11, 9), {28}),
        # A later bsr establishes the alignment even if the fill would claim its target as a slot.
        *[
            ((0x9002, 11, 9, 0, 0x1234, fill, 0x4F22, 0x2F86, 11, 9, 0xBFFA, 9), {12})
            for fill in (0xA000, 0xB000, 0x4F22, 9)
        ],
        # A backward bsr cannot turn an undecodable halfword into an aligned entry.
        *[
            ((0x9002, 11, 9, 0, 0x1234, fill, word, 0xBFFD, 9), expected)
            for fill in (0x8C31, 0xA000, 9)
            for word, expected in ((0x0020, set()), (0xFFFF, set()), (0xE001, {12}))
        ],
        # Treating the preceding mov.l as fill would expose its pool as a frame.
        ((0x9002, 11, 9, 0, 0x1234, 0xD003, 0x0020, 0xBFFD, 9, 11, 9, 0, 0x4F22, 0x2F86, 11, 9), set()),
        # A nearby frame cannot lend an invalid entry its prologue either.
        ((0x9002, 11, 9, 0, 0x1234, 9, 0x0020, 0x4F22, 0x2F86, 11, 9, 0xBFF9, 9), set()),
        # A halfword aligns the known entry after a short literal. Its bits have no meaning.
        *[
            ((0xD001, 0x9103, 11, 9, 16, 0x8C01, 0x1234, fill, 0x4F22, 0x2F86, 11, 9), {16})
            for fill in (0xB000, 0xA000, 0x4F22, 9)
        ],
        # A pointer, a forward call and a backward call each name the leading nop.
        ((0xD001, 9, 11, 9, 12, 0x8C01, 9, 0xE001, 11, 9), {12}),
        ((0xB004, 9, 11, 9, 0, 0, 9, 0xE001, 11, 9), {12}),
        ((11, 9, 9, 0xE001, 11, 9, 0xBFFA, 9), {4}),
        # mova followed by postincrement or a scaled displacement reads two longwords.
        *[
            ((0xC702, a, b, 0x301C, 11, 9, 0x1234, 0x5678, 0x4F22, 0x2F86, 0x4F22, 0x2F86, 11, 9), {20})
            for a, b in ((0x6106, 0x6002), (0x6102, 0x5001))
        ],
        # The slot still reads through r0 before rts, bra, jmp, bf/s, bt/s, bsr or jsr transfers.
        *[
            ((0xC701, a, branch, b, 0x1234, 0x5678, 0x4F22, 0x2F86, 0x4F22, 0x2F86, 11, 9), {16})
            for branch in (11, 0xA008, 0x412B, 0x8F08, 0x8D08, 0xB008, 0x410B)
            for a, b in ((0x6106, 0x6002), (0x6102, 0x5001), (0x6106, 0x6206))
        ],
        # Two postincrement word loads advance by four bytes. The last word is data too.
        ((0xC702, 0x6105, 0x6205, 0x6001, 11, 9, 0, 0, 0x4F22, 0x4F22, 0x2F86, 11, 9), {18}),
        # The same displacement after overwriting r0 or crossing a call is unrelated.
        ((0xC702, 0x6002, 0x5101, 9, 11, 9, 0, 0, 0x4F22, 0x2F86, 11, 9), {16}),
        ((0xC702, 0xE000, 0x5101, 9, 11, 9, 0, 0, 0x4F22, 0x2F86, 11, 9), {16}),
        ((0xC702, 0x410B, 9, 0x5101, 11, 9, 0, 0, 0x4F22, 0x2F86, 11, 9), {16}),
        # jsr @r0 uses a pointer from the pool.
        ((0xD002, 0x400B, 9, 11, 9, 0, 16, 0x8C01, 0xE001, 11, 9), {16}),
    ],
)
def test_sh4_pool_exclusion_and_real_entries(arch, words, expected):
    base = 0x8C010000
    code = struct.pack(f"<{len(words)}H", *words)
    image = replace(flat_image(code, base, arch, "synthetic"), arch=arch)
    assert find_starts(image) == {base + offset for offset in expected}


@plant
@pytest.mark.parametrize("run", [run_sdk_plants, run_cross_build_plants, run_cross_game_plants])
def test_plant_every_matcher_refuses_its_faults(run):
    report = run()
    assert report.passed, (report.survived, report.refused_controls)
    assert report.rejected == report.planted >= 9 and report.controls >= 3


# --- the graph ----------------------------------------------------------------------------------


def claim(name: str, stream: str, confidence=0.9, source="a source", symbol="0x401000"):
    return ProvenanceRecord("build", symbol, name, stream, source, confidence)


@plant
def test_plant_weaker_stream_never_wins():
    for strong, weak in zip(STREAMS, STREAMS[1:]):
        graph = SymbolGraph([claim("Wrong", weak, 1.0), claim("Right", strong, 0.1)])
        assert graph.name("build", "0x401000") == "Right"
        assert [(c.kept, c.refused) for c in graph.conflicts()] == [("Right", "Wrong")]


@plant
def test_plant_equal_claims_leave_no_name():
    graph = SymbolGraph([claim("One", "cross_game"), claim("Two", "cross_game", source="other")])
    assert graph.resolve("build", "0x401000") is None
    assert {conflict.refused for conflict in graph.conflicts()} == {"One", "Two"}
    graph.add(claim("Two", "sdk_library", 0.5))
    assert graph.name("build", "0x401000") == "Two"


def test_agreement_raises_confidence_and_a_conflict_lowers_it():
    alone, agreed, disputed = (
        SymbolGraph([claim("Name", "cross_build", 0.8), *more]).resolve("build", "0x401000")
        for more in ([], [claim("Name", "cross_game", 0.8)], [claim("Other", "cross_game", 0.8)])
    )
    assert disputed.confidence < alone.confidence < agreed.confidence


@plant
def test_plant_placeholders_are_found_and_refused():
    made_up = (
        "fn_00401000 sub_401000 func_80003100 lbl_80003100 gap_01 data_1234 DAT_00401000 "
        "off_401000 flt_401000 dbl_401000 field_0x10 param_1 fn_1_2A40 ?fn_00401000@@YAXXZ "
        "thunk_FUN_00401000 j_sub_401000 D_80012345 jtbl_80012345 byte_401000 word_401000 "
        "dword_401000 sub_ABCDEF param_N"
    ).split()
    real = (
        "data_face func_table offset param_count off_road fn_add ?Update@Room@@UAEXXZ "
        "word_16 byte_count D_Main j_random thunk_table param_Name sub_total sub_FACE"
    ).split()
    assert all(map(is_placeholder, made_up)) and not any(map(is_placeholder, real))
    graph = SymbolGraph()
    assert not graph.add(claim("fn_00401000", "debug_info")) and not len(graph)
    graph.add(claim("Real", "debug_info"))
    symbols = [("0x401000", "fn_00401000"), ("0x402000", "lbl_00402000"), ("0x403000", "_main")]
    assert graph.check_zero_placeholders("build", symbols) == ["0x402000"]


def test_graph_file_keeps_the_claims_of_every_writer(work):
    path = work / "graph.json"
    first = SymbolGraph([claim("One", "sdk_library")])
    first.save(path)
    SymbolGraph([claim("Two", "cross_build", symbol="0x402000")]).save(path)
    loaded = SymbolGraph.load(path)
    assert [found.name for found in loaded.resolved()] == ["One", "Two"]
    content = json.loads(path.read_text("utf8"))
    content["claims"][0]["name"] = "fn_00401000"
    path.write_text(json.dumps(content))
    with pytest.raises(SchemaError):
        SymbolGraph.load(path)


# --- the catalogue of symbol files --------------------------------------------------------------


def library(root: Path, names=(("C", "Room"), ("M", "Room", "Update"))) -> Path:
    """A catalogue with one build, in the layout of the real one."""
    folder = root / "Games" / "engine" / "Game [2001-01-01]"
    folder.mkdir(parents=True)
    entry = {"folder": "Games", "kind": "collection", "index": "Games/index.json"}
    build = {"engine": "engine", "build": folder.name, "index": f"engine/{folder.name}/index.json"}
    files = {
        root / "index.json": {"schema": "pdb-library-root/1", "folders": [entry]},
        root / "Games/index.json": {"schema": "crucible-pdb-library-summary/1", "builds": [build]},
        folder / "index.json": {
            "schema": "crucible-pdb-library-index/1",
            "engine": "engine",
            "names_file": "names.txt.gz",
        },
    }
    for path, content in files.items():
        path.write_text(json.dumps(content))
    (folder / "names.txt.gz").write_bytes(pack_names(list(names)))
    return root


def test_library_names_are_read(work):
    found = SymbolLibrary(library(work / "Library"))
    (build,) = found.builds()
    names = found.names(build)
    assert build.engine == "engine" and "Room" in names.classes
    assert names.denies("Room::Draw") and not names.denies("Room::Update")
    assert not names.denies("Unlisted::Update")


@plant
def test_plant_library_faults_are_refused(work):
    root = library(work / "Library")
    index = root / "Games/index.json"
    content = json.loads(index.read_text())
    for place in ("../../secret/index.json", "D:/other/index.json"):
        content["builds"][0]["index"] = place
        index.write_text(json.dumps(content))
        (build,) = SymbolLibrary(root).builds()
        with pytest.raises(SchemaError):
            SymbolLibrary(root).names(build)
    index.write_text(json.dumps({**content, "schema": "another/1"}))
    with pytest.raises(SchemaError):
        list(SymbolLibrary(root).builds())
    (root / "Games/CLEANROOM.md").write_text("")
    with pytest.raises(CleanRoomViolation):
        SymbolLibrary(root)


# --- real builds --------------------------------------------------------------------------------

_SYMBOL = re.compile(r"(\S+) = \.\w+:0x([0-9A-F]+); // type:function size:0x([0-9A-F]+)")
_NO_NAME = re.compile(r"_\$E|_pef_|\.?fn_")  # numbered by the compiler or by the project's tools


@cache
def bw1_names(build: str) -> tuple[dict[int, list[str]], dict[int, int]]:
    path = BW1 / f"config/{build}/symbols.txt"
    needs(path)
    names, sizes = defaultdict(list), {}
    for name, va, size in _SYMBOL.findall(path.read_text("utf8")):
        names[int(va, 16)].append(name)
        sizes.setdefault(int(va, 16), int(size, 16))
    return dict(names), sizes


@cache
def bw1_facts(build: str) -> ProgramFacts:
    sizes, registers = bw1_names(build)[1], None
    path = BW1 / "orig" / build / ("Black & White" if "M" in build else "runblack-decrypted.exe")
    needs(path)
    image = load_binary(path, build)
    if "M" in build:
        image, toc = resolve_pointers(path.read_bytes(), image)
        registers = {2: toc}
    return gather(image, sizes.items(), registers=registers)


def precision(pairs, left: dict[int, list[str]], right: dict[int, list[str]]) -> tuple[float, int]:
    """The share of pairs whose names are the same method, and how many could be checked."""

    def real(names: list[str]) -> set[str]:
        kept = [name for name in names if not is_placeholder(name) and not _NO_NAME.match(name)]
        return {neutral_name(name) or name for name in kept}

    named = [(real(left.get(a, [])), real(right.get(b, []))) for a, b in pairs]
    checked = [bool(ours & theirs) for ours, theirs in named if ours and theirs]
    return sum(checked) / len(checked), len(checked)


def test_real_sdk_sweep_within_the_time_limit():
    folder = BW1 / "orig/libs/msvc6.5"
    needs(folder)
    names, _ = bw1_names("BW1W120")
    path = BW1 / "orig/BW1W120/runblack-decrypted.exe"
    needs(path)
    started = time.perf_counter()
    report = match_libraries(load_binary(path), [load_library(p) for p in folder.glob("*.lib")])
    elapsed = time.perf_counter() - started
    wrong = []
    for match in report.matches:
        ours = {name.strip("_") for name in (match.signature.name, *match.signature.aliases)}
        known = [name.strip("_") for name in names.get(match.va, ())]
        # The project adds an address where a name comes up twice, and renames a few copies.
        if known and not any(name.startswith(one) for name in known for one in ours):
            wrong.append((hex(match.va), known, ours))
    assert len(report.matches) > 900 and not wrong
    assert elapsed < SDK_LIMIT_S


@pytest.mark.parametrize(
    "left, right, least", [("BW1W120", "BW1M119", 5000), ("BW1W100", "BW1W120", 13000)]
)
def test_real_builds_align(left, right, least):
    found = align_builds(bw1_facts(left), bw1_facts(right)).pairs
    share, checked = precision(found.items(), bw1_names(left)[0], bw1_names(right)[0])
    assert share >= MIN_PRECISION and checked >= least, (share, checked)


def test_real_dreamcast_and_gamecube_builds_align():
    """No symbols exist, so this compares with the pairs that an earlier study found."""
    table, dol = SKIES / "docs/data/dc_to_gc_function_map.csv", SKIES / "decomp/disc/main.dol"
    for path in (table, dol, SKIES_DC):
        needs(path)
    with open(table, encoding="utf8") as file:
        rows = [row for row in csv.DictReader(file) if row["gc_build"] == "gcus" and row["dc_addr"]]
    known = {int(row["dc_addr"], 16): int(row["gc_addr"], 16) for row in rows}
    reverse = {b: a for a, b in known.items()}
    left = flat_image(SKIES_DC.read_bytes(), 0x8C010000, "sh4", "dc")
    right = load_binary(dol, "gc")
    facts = [
        gather(image, function_bounds(image, find_starts(image)), registers=registers)
        for image, registers in ((left, None), (right, fixed_registers(right)))
    ]
    pairs = align_builds(*facts).pairs.items()
    checked = [known.get(a) == b for a, b in pairs if a in known or b in reverse]
    assert len(checked) >= 150 and sum(checked) / len(checked) >= MIN_PRECISION


def test_real_donors_pass_the_gates_or_give_nothing():
    target, truth = bw1_facts("BW1W120"), bw1_names("BW1W120")[0]
    good = Donor("BW1W100", "lionhead", bw1_facts("BW1W100"), bw1_names("BW1W100")[0])
    other = Donor("BW1M119", "lionhead", bw1_facts("BW1M119"), bw1_names("BW1M119")[0])
    report = transplant(target, [good, other])
    assert [bool(gate.refusal) for gate in report.gates] == [False, True]
    given = {found.va: [found.name] for found in report.transplants.values()}
    share, checked = precision(((va, va) for va in given), given, truth)
    assert share >= MIN_PRECISION and checked > 6000
