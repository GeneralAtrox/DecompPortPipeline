"""Both proving grounds on real projects: Ground A is bw1-decomp, Ground B is the GameCube.

Nothing here writes into bw1-decomp, dolsdk2004 or SkiesOfArcadia, and nothing runs a game.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest

from core.cleanroom import FORBIDDEN_REPOS, MARKER, CleanRoomViolation, assert_clean_room_path
from core.stamp import short_temp_dir
from matching.multi_ver import run_compiler
from projects.bw1_adapter import LHDLL, LHVERSION
from projects.bw1_holdout import run_ground_a
from projects.bw1_layout import BW1_ROOT, WINDOWS_BUILDS
from projects.debug_pair import align_pair, build_pair, draft_starters, facts_of, right_pairs
from projects.dtk_tools import objdiff_percent
from projects.holdout import AGNOSTIC, is_proof, name_uses, scan_pipeline
from projects.mwcc import TYPES_HEADER, workspace_compiler
from projects.skies_behaviour import CASES, behaviour
from projects.skies_holdout import SDK_ROOT, SKIES_ROOT, Ground, align_dreamcast, run_ground_b
from symbols.graph import is_placeholder

REPO = Path(__file__).resolve().parents[1]
EXTERNAL = Path("C:/Projects/Phangrade/External")
SKIES_DC = REPO / ".work/truth/skies_us_1ST_READ.BIN"
SKIES_OBJECTS = SKIES_ROOT / "Legacy/BuildWork/pipeline-gated-check-20261020/step0/build/new"
VERIFY_LIMIT_MS = 50.0
MATCH_LIMIT_S = 45.0


def needs(*paths: Path) -> None:
    for path in paths:
        if not path.exists():
            pytest.skip(f"{path} is not on this machine")


# --- no project's name in the pipeline ---------------------------------------------------------


def test_no_module_decides_by_a_projects_name():
    uses = scan_pipeline(REPO)
    assert [use for use in uses if use.decides and not is_proof(use.path)] == []
    assert {"core", "matching"} < set(AGNOSTIC)
    print(f"\n{len(uses)} uses of a name, by file: {dict(Counter(use.path for use in uses))}")


@pytest.mark.plant
@pytest.mark.parametrize("text", [
    'if project == "bw1":\n    pass\n', 'x = 1 if "bw1" in name else 2\n',
    'match adapter:\n    case "bw1_adapter":\n        pass\n', 'found = [u for u in all if u != "bw1"]\n',
    'while not is_bw1:\n    pass\n', 'same = project == "bw1"\n',
])  # fmt: skip
def test_plant_branch_on_a_projects_name(text):
    assert any(use.decides for use in name_uses(text, "core/planted.py"))
    assert name_uses('"""As in bw1."""\n', "core/prose.py") == []


# --- Ground A: bw1-decomp, five builds ---------------------------------------------------------


@pytest.fixture(scope="module")
def ground_a():
    needs(BW1_ROOT)
    return _run(run_ground_a)


def _run(wave):
    with short_temp_dir(f"dual-proving-ground:{wave.__name__}") as folder:
        result = wave(folder)
    print("\n", result.metrics())
    return result


def _within_limits(result) -> None:
    metrics = result.metrics()
    assert metrics["functions"] == 50 and metrics["pch_rebuilds"] == 0 and metrics["capped_tokens"] == 0
    assert metrics["verify_ms_p95"] < VERIFY_LIMIT_MS and metrics["median_s_per_match"] < MATCH_LIMIT_S


def test_ground_a_wave(ground_a):
    _within_limits(ground_a)
    assert ground_a.facts["sha1"] == "50/50" and ground_a.facts["mac_sha1"] == "4/4"
    known = [f for f in ground_a.functions if f.stratum.startswith(("matching", "hidden"))]
    assert len(known) == 38 and all(f.is_match for f in known), ground_a.surprises
    assert all(len(f.verify_ms) >= len(WINDOWS_BUILDS) for f in known)
    capped = [f for f in ground_a.functions if f.stratum.startswith("blocker")]
    assert [(f.outcome, f.output_tokens) for f in capped] == [("MODE_B_CAPPED", 0)] * 4
    assert not {f.fn_id for f in capped} & set(ground_a.facts["asked_of_the_worker"])
    hidden = [f for f in ground_a.functions if f.stratum == "hidden"]
    assert {f.outcome for f in hidden} == {"MATCHED_6C"}


def test_ground_a_goes_through_the_real_judges(ground_a):
    """Mode A is what stood a real link of all five builds, Mode B what its judge accepted."""
    facts = ground_a.facts
    assert facts["relinked"] is True and facts["relink_sha1"] == "25/25"
    assert facts["relink_checks"] and all(facts["relink_checks"].values()), facts["relink_checks"]
    assert facts["relink_checks"]["a mutated object is refused"] is True
    held, refused = facts["held_back_placeholders"], facts["mode_a_refused"]
    assert facts["mode_a_linked"] is True and facts["mode_a"] >= 20 and facts["mode_a_units"] >= 10
    assert facts["mode_a"] + len(held) + len(refused) == len(ground_a.matched)
    assert not held.keys() & refused.keys() and all(held.values()) and all(refused.values())
    # LHDLL has other bytes and LHVersion other references: neither is exact as a whole unit.
    judged = facts["mode_b_judged"]
    assert set(judged) == {LHDLL, LHVERSION} and facts["mode_b"] == 0
    assert judged[LHDLL]["blocker"] == "compiler_gap: msvc6.0_rtm_sp3"
    assert judged[LHVERSION]["blocker"].startswith("link_order: ")
    for unit in judged.values():
        assert not unit["accepted"]
        assert all(": other " in reason for reason in unit["first_reasons"]), "refused for another reason"


# --- Ground B: GameCube, the real mwcceppc -----------------------------------------------------


@pytest.fixture(scope="module")
def ground_b():
    needs(SKIES_ROOT, SDK_ROOT)
    return _run(run_ground_b)


def test_ground_b_wave(ground_b):
    _within_limits(ground_b)
    facts = ground_b.facts
    assert facts["sha1"] == {"decomp/disc/main.dol": True} and facts["broken_control_refused"] is True
    kinds = {"R_PPC_REL24", "R_PPC_EMB_SDA21", "R_PPC_ADDR16_HA", "R_PPC_ADDR16_LO"}
    assert kinds <= set(facts["relocations"])
    hidden = [f for f in ground_b.functions if f.stratum == "sdk/hidden"]
    assert any(f.outcome == "MATCHED_6C" for f in hidden)
    # Whatever did not match says why, and none of it was given out as a match.
    assert all(f.reason and f.match_ratio < 1.0 for f in ground_b.functions if not f.is_match)


def test_ground_b_goes_through_the_real_judges(ground_b):
    """Only units that are exact as a whole can be linked into the DOL. The rest is object-exact,
    and with no compiler gap or link order to name it is no Mode B either."""
    facts = ground_b.facts
    assert facts["relinked"] is True and facts["mutated_object_refused"] is True, facts["relink_detail"]
    assert facts["mode_a_linked"] is True
    assert {"memchr", "strlen", "__OSInitSystemCall"} <= set(facts["mode_a_functions"])
    only, held = facts["object_exact_only"], facts["held_back_placeholders"]
    assert facts["mode_a"] + len(only) + len(held) == len(ground_b.matched)
    assert not {name for name in held if not is_placeholder(name) and not held[name]}
    assert facts["mode_b"] == 0 and facts["mode_b_refused"]
    assert all("no blocker_provenance" in why for why in facts["mode_b_refused"].values())


def test_ground_b_objdiff_agrees_with_the_verdict(work):
    """The game's functions, compiled here, against the objects of an earlier and separate study."""
    needs(SKIES_OBJECTS)
    ground = Ground(SKIES_ROOT, SDK_ROOT)
    types = work / "gc_types.h"
    types.write_text(TYPES_HEADER)
    percents = {}
    for one in [one for one in ground.game_functions() if one.stratum == "game/leaf"]:
        (work / one.symbol).mkdir()
        compiler = workspace_compiler(ground.version, ground.path_of(one.source), types)
        made = run_compiler(compiler, ground.text_of(one.source).encode(), work / one.symbol)
        (earlier,) = SKIES_OBJECTS.glob(f"{one.va:08x}_*/match.o")
        percents[one.symbol] = objdiff_percent(earlier, made, one.symbol)
    assert len(percents) == 10 and set(percents.values()) == {100.0}


def test_ground_b_dreamcast_and_gamecube_align():
    needs(SKIES_DC, SKIES_ROOT)
    found = align_dreamcast(SKIES_DC)
    print("\n", found)
    assert found["checked"] >= 150 and found["correct"] / found["checked"] >= 0.99


# --- Ground B: from an unoptimised build with debug information to the optimised one -----------


@pytest.fixture(scope="module")
def debug_pair():
    """The Dolphin SDK compiled and linked at `-O0 -g` and at `-O4,p`, and aligned."""
    with short_temp_dir("dual-proving-ground:debug pair") as folder:
        pair = build_pair(folder, SDK_ROOT)
        yield pair, align_pair(pair), folder


def test_ground_b_debug_build_names_the_optimised_one(debug_pair):
    pair, found, _ = debug_pair
    debug, optimised = pair.debug.sizes, pair.optimised.sizes
    print(f"\n{len(pair.sources)} units, {len(debug)} and {len(optimised)} functions; "
          f"{len(found.correct)} of {len(found.pairs)} pairs right, {len(found.rewritten)} of them "
          f"other code; {found.seconds:.2f} s; refused {dict(found.alignment.refused)}")  # fmt: skip
    assert len(pair.sources) >= 100 and min(len(debug), len(optimised)) >= 1300
    assert len(found.pairs) >= 140 and set(found.correct) == set(found.pairs)
    assert len(found.rewritten) >= 40, "pairs that were not given away by their bytes"


def test_ground_b_starters_take_the_names_across(debug_pair):
    pair, found, folder = debug_pair
    places = sorted(found.rewritten)
    starters = draft_starters(pair, found, places, folder / "store")
    for va in places:
        name = pair.optimised.names[va]
        assert f"{name}(" in starters[va].source_code, name
        assert starters[va].provenance_sources[-1] == "reference:debug"
    print(f"\n{len(places)} starters with the right name")


def test_ground_b_debug_pair_leaks_nothing(debug_pair):
    pair, _, folder = debug_pair
    for source in pair.sources:
        assert_clean_room_path(SDK_ROOT / source)
        assert not set(Path(source).parts) & set(FORBIDDEN_REPOS)
    with pytest.raises(ValueError):
        facts_of(pair.optimised.image, sorted(pair.optimised.sizes.items()))
    (folder / "marked/src").mkdir(parents=True)
    (folder / "marked" / MARKER).write_text("test truth only")
    with pytest.raises(CleanRoomViolation):
        build_pair(folder / "never", folder / "marked")


@pytest.mark.plant
def test_plant_names_of_the_next_function_are_wrong(debug_pair):
    pair, found, _ = debug_pair
    places = sorted(pair.debug.names)
    shifted = {va: pair.debug.names[after] for va, after in zip(places, [*places[1:], places[0]])}
    assert not right_pairs(found.pairs, pair.optimised.names, shifted)


# --- Ground B: Mode C, for functions whose bytes do not match ----------------------------------


@pytest.fixture(scope="module")
def ground():
    needs(SKIES_ROOT, SDK_ROOT)
    return Ground(SKIES_ROOT, SDK_ROOT)


@pytest.mark.parametrize("is_debug", [False, True], ids=["O4p", "O0g"])
@pytest.mark.parametrize("case", CASES, ids=lambda case: case.symbol)
def test_ground_b_mode_c(ground, case, is_debug):
    """The retail code against the same function written anew, over 96 vectors."""
    one = behaviour(ground, case, is_debug=is_debug)
    vectors = one.backend.vectors()
    assert Counter(vector.group for vector in vectors) == {"dev": 48, "hidden": 48}
    assert one.backend.fills == ("zero", "junk")
    assert one.compiled() != one.original, "it should not match, or Mode A would do"
    report = one.judge()
    ended = Counter(how for _, how in report.mutants)
    print(f"\n{case.symbol}: blocks {report.blocks_hit}/{report.blocks_total}, mutants {dict(ended)}")
    assert report.accepted and not report.reasons and not report.failures
    assert ended["survived"] == 0 and ended["killed"] >= 14


@pytest.mark.plant
@pytest.mark.parametrize("case, old, new", [
    (CASES[0], "format == 44", "format == 38"),
    (CASES[2], "mode, 0)", "chan, 0)"),
])  # fmt: skip
def test_plant_ground_b_mode_c_refuses(ground, case, old, new):
    assert case.text.count(old) == 1
    report = behaviour(ground, case).judge(case.text.replace(old, new))
    assert not report.accepted and report.failures
