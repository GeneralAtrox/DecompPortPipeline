"""Phase 4's gate for the Doctor, the permuter and the tie-break solver, on the real MSVC 6."""
from __future__ import annotations

import pytest

from matching.doctor.doctor_fixtures import (
    NEAR_MISSES,
    NearMiss,
    WINDOW_BUILDS,
    X86,
    close,
    close_window,
    compiler_for,
    goal_for,
    has_msvc,
    measure,
)
from matching.doctor.order_solver import bss_variants, mwcc_pool_variants, solve_bss_order
from matching.doctor.permuter import permute_near_miss
from matching.doctor.phase4_plants import run_phase4_matching_plants

pytestmark = pytest.mark.skipif(not has_msvc(), reason="needs the MSVC 6 of bw1-decomp")
LIMIT_S = 45

# `Animal::GetFleeingPositionFromMovingObject` of bw1-decomp in small: calls of a macro in a sum,
# and an `if` whose arms share their tail only if both add and one operand is a double.
_FLEEING = """struct P { float x, y, z; };
extern const float CellMeters;
float __cdecl rnd(float scale, const char* file, int line);
#define FLOAT_RAND(line, scale) rnd(scale, "a.cpp", line)
#define SPREAD 8.0f
struct Coords {
    int x, z;
    float MetersX() const { return x * CellMeters * (1.0f / 65536.0f); }
    float MetersZ() const { return z * CellMeters * (1.0f / 65536.0f); }
    void SetMetersX(float v) { x = (int)(v * 65536.0f / CellMeters); }
    void SetMetersZ(float v) { z = (int)(v * 65536.0f / CellMeters); }
};
void f(Coords* pos, P* side, P* away, float distance)
{
    P offset;
    offset.x = side->x * distance + FLOAT_RAND(204, SPREAD) - SPREAD / 2.0f;
    offset.z = side->z * distance + FLOAT_RAND(205, SPREAD) - SPREAD / 2.0f;
    if (side->x * away->x + side->z * away->z >= 0.0f) {
        pos->SetMetersX(pos->MetersX() + offset.x);
        pos->SetMetersZ(pos->MetersZ() + offset.z);
    } else {
        pos->SetMetersX(pos->MetersX() - offset.x);
        pos->SetMetersZ(pos->MetersZ() - offset.z);
    }
}
"""


def _spelled(source: str, *idioms: str) -> str:
    changes = {
        "paren": [(f"FLOAT_RAND({n}, SPREAD)", f"(FLOAT_RAND({n}, SPREAD))") for n in (204, 205)],
        "widen": [("SetMetersZ(pos->MetersZ()", "SetMetersZ((double)pos->MetersZ()")],
        "neg": [("- offset.x", "+ (-offset.x)"), ("- offset.z", "+ (-offset.z)")],
    }
    for old, new in (change for idiom in idioms for change in changes[idiom]):
        assert old in source
        source = source.replace(old, new)
    return source


_WIDE = "extern double g(double); double f(float x) { return g(x * 2.5) + 1.5; }"
X87_NEAR_MISSES = (
    NearMiss("fp-paren-call", _FLEEING, _spelled(_FLEEING, "paren")),
    NearMiss("fp-double-widen", _FLEEING, _spelled(_FLEEING, "widen")),
    NearMiss("fp-add-neg", _FLEEING, _spelled(_FLEEING, "neg")),
    NearMiss("fp-lit-suffix", _WIDE.replace("2.5", "2.5f"), _WIDE),
)


@pytest.mark.parametrize("case", (*NEAR_MISSES, *X87_NEAR_MISSES), ids=lambda case: case.name)
def test_a_near_miss_is_closed_without_tokens(case):
    done = close(case)
    assert not done.start_verified and 0 < done.start_ratio < 1
    assert done.verified and done.seconds < LIMIT_S and done.llm_tokens == 0
    assert case.name.startswith(done.closed_by)


def test_three_x87_idioms_at_once_are_closed_without_tokens():
    case = NearMiss("x87", _FLEEING, _spelled(_FLEEING, "paren", "widen", "neg"))
    backend, _ = compiler_for(case)
    goal = goal_for(case, backend)
    done = permute_near_miss(case.near, goal, backend, arch=X86[0], compiler=X86[1])
    assert not done.start.verified and done.start.ratio < 1
    assert done.verified and done.result.ratio == 1 and done.llm_tokens == 0
    assert done.source == case.wanted and done.seconds < LIMIT_S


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
@pytest.mark.parametrize("batch_size, bar", [(8, 6), (16, 6)])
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
