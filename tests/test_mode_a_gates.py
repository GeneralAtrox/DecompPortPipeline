"""What Mode A refuses at file scope and in the data of a unit, and the policy that bw1-decomp has for it. The faults are
in the suites that `dp.py audit --plant` runs too."""
from __future__ import annotations

import pytest

from formats import load_object
from modes.lint_facts import Facts
from modes.matched_items import matched_items
from modes.mode_a_lint import lint_source
from modes.mode_plants import OFFSET_CONTROLS, OFFSET_FAULTS
from modes.plants_scope import run_item_plants, run_scope_plants
from projects.authentic import authentic_sources
from projects.base import get_adapter
from projects.bw1_layout import BW1_ROOT, WINDOWS_BUILDS

_RULES = {"foreign-inline", "dummy-declaration", "unannotated-data"}


@pytest.mark.plant
@pytest.mark.parametrize("suite, faults, controls", [(run_scope_plants, 31, 22), (run_item_plants, 12, 6)])
def test_plant_suites(suite, faults, controls):
    report = suite()
    assert (report.survived, report.refused_controls) == ((), ())
    assert report.planted >= faults and report.controls >= controls


@pytest.mark.plant
def test_plant_bw1_policy_refuses_what_moves_the_data():
    policy = get_adapter("bw1_adapter").lint_policy()
    text = "static int UnusedStatic;\nstatic const float Scale = 2.0f;\nstatic inline int Square(int k)\n{\n    return k * k;\n}\n"
    assert {one.rule for one in lint_source(text, "src/Black/Any.cpp", policy).bans} == _RULES
    assert not {one.rule for one in lint_source(text, "src/Black/Any.h", policy).bans} & _RULES


def test_real_sources_of_the_time_pass():
    for path, policy in authentic_sources():
        if path.is_file():
            report = lint_source(path.read_text(encoding="utf-8", errors="replace"), str(path), policy)
            assert report.passed, (path, report.bans[:3])


def test_the_items_of_a_real_unit():
    pairs = [[BW1_ROOT / "build" / build / kind / "Black/Abode.o" for kind in ("obj", "src")] for build in WINDOWS_BUILDS]
    pair = next((one for one in pairs if all(path.is_file() for path in one)), None)
    if pair is None:
        pytest.skip(f"no build of Black/Abode in {BW1_ROOT}")
    target, compiled = (load_object(path, "BW1") for path in pair)
    sections = {item.split()[0] for item in matched_items(target, compiled)}
    assert {".text", ".data", ".rdata", ".rdata$r", ".bss"} <= sections


@pytest.mark.parametrize("source", OFFSET_FAULTS)
def test_commuted_object_offsets_are_banned(source):
    bans = [f for f in lint_source(source).bans if f.rule == "offset-cast"]
    assert bans
    assert all(f.text.count("(") == f.text.count(")") for f in bans)


@pytest.mark.parametrize("source", OFFSET_CONTROLS)
def test_ordinary_index_and_buffer_expressions_are_accepted(source):
    assert not lint_source(source).bans


def test_member_types_and_aliases_stay_with_their_owners():
    source = """typedef uintptr_t Addr;
struct A { char* m_data; int read(); };
struct B { B* m_data; int read(); };
int A::read() { return 9[(char*)this->m_data]; }
int B::read() { return 9[(char*)this->m_data]; }
int buffer() { using Addr = char*; Addr buf = get(); return *(int*)(buf+4); }
int address(Addr u) { return *(int*)(0x20+(4+u)); }
"""
    assert [f.line for f in lint_source(source).bans if f.rule == "offset-cast"] == [5, 7]


def test_same_named_records_keep_their_own_fields_inside_and_outside_namespaces():
    source = """namespace A { struct T { T* m_obj; int f(); }; }
namespace B { struct T { [[maybe_unused]] char* (m_obj); int f(); }; }
namespace A { int T::f(){ return 9[(char*)m_obj]; } }
int B::T::f(){ return 9[(char*)this->m_obj]; }
"""
    assert [f.line for f in lint_source(source).bans if f.rule == "offset-cast"] == [3]


def test_aliases_bind_at_declaration_and_cycles_terminate():
    source = """using Addr = ::std::uintptr_t;
int f(Addr u) {
    using Addr = char*;
    Addr buf = get();
    { using Addr = uintptr_t; Addr v = get(); consume(*(int*)(4+v)); }
    consume(*(int*)(4+buf));
    return *(int*)((2)*4+static_cast<uintptr_t>(u));
}"""
    assert [f.line for f in lint_source(source).bans if f.rule == "offset-cast"] == [5, 7]
    cycle = Facts({"A": (("B",), 1), "B": (("A",), 0)})
    assert cycle.plain(["A"], 0) == (["A"], 1)
