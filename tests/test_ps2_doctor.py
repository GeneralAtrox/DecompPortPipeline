"""EE diagnosis must close real CodeWarrior objects on the host, with no model."""
import pytest

from compilers.registry import load_registry
from core.onboard.indexed_plants import EE_PAIRS, doctor_pair
from core.wave.project import compile_flags
from matching.doctor.doctor import rules_for, run_doctor
from matching.doctor.rules_mips import MIPS_RULES
from matching.doctor.subtier_6d import BuildInput, doctor_round, proposals
from matching.variant_compile import CompilerBackend, MatchGoal, judge_alone

COMPILER = "mwps2_3.0b52_030722"
EE = dict(arch="mips_32_le", compiler=COMPILER)


@pytest.fixture
def backend():
    resolved = load_registry().resolve(COMPILER)
    if not resolved.toolchain:
        pytest.skip("needs the PS2 CodeWarrior compiler")
    flags = compile_flags(("-O3,p", "-Cpp_exceptions", "off"), resolved.spec.family)
    return CompilerBackend(resolved.toolchain, flags)


def test_ee_only():
    assert rules_for("r5900", "mwcc_ps2") == rules_for(**EE) == MIPS_RULES
    assert not rules_for("mips_32_le", "gcc")
    assert not rules_for("mips_32_be", COMPILER)
    assert {"ee_" + name for name in EE_PAIRS} == {r.shape for r in MIPS_RULES}


@pytest.mark.parametrize("name", EE_PAIRS)
def test_rewrite_and_planted_mutation(backend, name):
    assert doctor_pair(backend, name, EE_PAIRS[name]) == (True, True)


@pytest.mark.parametrize("head,old,new", [
    ("int f(int x)", "(signed char)x", "(unsigned char)x"),
    ("int f(unsigned char *p)", "p[1]", "((signed char*)p)[1]"),
    ("int f(int a,int b)", "a+b", "b+a"),
    ("float f(float a,float b)", "a*b", "b*a"),
    ("int f(int x,int y)", "x>y ? x : y", "x<=y ? y : x"),
])
def test_doctor_and_6d(backend, head, old, new):
    def source(expression):
        return 'extern "C" ' + head + " { return " + expression + "; }"

    goal = MatchGoal(backend.compile_one(source(new)), "f")
    start = source(old)
    first = judge_alone(backend, goal, start)
    assert first.report and not first.verified
    outcome = run_doctor(start, goal, backend, first=first, **EE)
    assert outcome.verified and outcome.llm_tokens == 0 and outcome.closed_by.startswith("ee_")
    build = BuildInput("pal", backend, goal)
    proposal = doctor_round(start, build, **EE)
    assert proposal and proposal.closed_by == outcome.closed_by
    assert judge_alone(backend, goal, proposal.source).verified
    full = next(proposals(start, [build], **EE))
    assert full.closed_by == outcome.closed_by and judge_alone(backend, goal, full.source).verified
