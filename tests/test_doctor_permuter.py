"""Phase 4's gate for the Doctor, the permuter and the tie-break solver, on the real MSVC 6."""
from __future__ import annotations

import pytest

from matching.doctor_fixtures import (
    NEAR_MISSES,
    WINDOW_BUILDS,
    X86,
    close,
    close_window,
    compiler_for,
    goal_for,
    has_msvc,
    measure,
)
from matching.order_solver import bss_variants, mwcc_pool_variants, solve_bss_order
from matching.permuter import permute_near_miss
from matching.phase4_plants import run_phase4_matching_plants

pytestmark = pytest.mark.skipif(not has_msvc(), reason="needs the MSVC 6 of bw1-decomp")
LIMIT_S = 45


@pytest.mark.parametrize("case", NEAR_MISSES, ids=lambda case: case.name)
def test_a_near_miss_is_closed_without_tokens(case):
    done = close(case)
    assert not done.start_verified and 0 < done.start_ratio < 1
    assert done.verified and done.seconds < LIMIT_S and done.llm_tokens == 0
    assert case.name.startswith(done.closed_by)


def test_one_number_of_declarations_closes_five_builds():
    done, found = close_window()
    assert not done.start_verified and done.verified and done.seconds < LIMIT_S
    assert found.confirmed and found.window == (13, 14) and len(WINDOW_BUILDS) == 5
    assert found.request.kind == "decl_count_window" and found.request.target_type == "Item"
    assert found.request.proposed_c_decl.count("struct _dp_tiebreak_pad_") == found.padding == 13


@pytest.mark.plant
def test_no_planted_fault_survives():
    for name, report in run_phase4_matching_plants().items():
        assert report.passed, (name, report.survived, report.refused_controls)


# Batches of 16 meet the gate's 6x. Batches of 8 can gain 8x at most, less the runs that confirm
# matches and the time for ten functions instead of one: 5x to 7x where this was measured.
@pytest.mark.parametrize("batch_size, bar", [(8, 4), (16, 6)])
def test_batches_are_faster_and_say_the_same(batch_size, bar):
    speed = measure("small", batch_size)
    assert speed.parity == speed.variants == 160 and speed.matches
    assert speed.speedup >= bar


def test_a_search_is_deterministic_and_gives_up_honestly():
    case = next(case for case in NEAR_MISSES if case.name == "ftol")
    backend, _ = compiler_for(case)
    goal = goal_for(case, backend)
    how = {"arch": X86[0], "compiler": X86[1], "max_variants": 16, "depth": 1}
    one, two = (permute_near_miss(case.near, goal, backend, **how) for _ in range(2))
    assert (one.source, one.tried) == (two.source, two.tried)
    lost = permute_near_miss(case.near.replace("g(k)", "g(k) * k"), goal, backend, **how)
    assert not lost.verified and lost.stage == "none" and lost.closed_by is None


def test_orders_of_variables_and_pools():
    order = solve_bss_order(("g_b", "g_d", "g_a", "g_c"))
    assert order.mentions == ("g_c", "g_a", "g_d", "g_b")
    assert not solve_bss_order(("g_b", "g_a"), fixed_mentions=("g_b",)).solvable
    moved, helped = bss_variants("int g_a;\nint g_b;\nint g_c;\nint g_d;\n", order)
    assert moved.split() == "int g_c; int g_a; int g_d; int g_b;".split()
    assert helped.index("&g_c") < helped.index("&g_a") < helped.index("&g_d") < helped.index("&g_b")
    source = "float mix(float a) { return a * 2.0f + 1.0f; }"
    variants = mwcc_pool_variants(source, "mix__Ff")
    assert len(set(variants)) == len(variants) > 5
    assert "#pragma peephole off" in variants[0] and source in variants[0]
