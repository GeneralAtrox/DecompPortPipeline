"""Hidden out-of-line calls through BW1 Mac inline definitions."""
from time import perf_counter
from types import SimpleNamespace

import pytest

from projects.bw1.mac_inlines import InlineChecks
from projects.bw1.mac_source import Source


class Checks(InlineChecks):
    """Use the real parser and overload matching with a few known out-of-line names."""

    def __init__(self, methods):
        self.inline_named = Source("src/File.h", "class File {\n" + methods + "\n};\n").declared
        self.inline_named.update(X=[], Y=[], Z=[])
        self.calls_by_body, self.unknown_by_body = {}, {}
        self.expanded, self.seen = set(), {}

    def unknown_calls(self, body, mac, known):
        return {name: SimpleNamespace(label=name) for name in ("X", "Y", "Z")}

    def branches(self, body, mac, known):
        # Fail promptly even if a regression would take factorial time.
        assert id(body) not in self.expanded and id(body) not in self.seen
        self.expanded.add(id(body))
        return super().branches(body, mac, known)

    def hidden(self, name, index=0):
        return self.hidden_calls(self.inline_named[name][index], SimpleNamespace(version="mac"), set(), self.seen)


@pytest.mark.parametrize("size", [15, 16, 20])
def test_recursive_overload_clique(size):
    check = Checks("".join(f"void ReadSafe(T{i} x) {{ ReadSafe(x); }}\n" for i in range(size)))
    start = perf_counter()
    assert check.hidden("ReadSafe") == {}
    assert perf_counter() - start < 0.05
    assert check.expanded == check.seen.keys() == {id(o) for o in check.inline_named["ReadSafe"]}
    assert all(check.hidden("ReadSafe", i) == {} for i in range(size))


def test_diamond_and_cached_overloads():
    check = Checks("""
        void Root() { Left(); Right(); Pick(0); }
        void Left() { Shared(); }
        void Right() { Shared(); }
        void Shared() { X(); }
        void Pick(int i) { Y(); Z(); }
        void Pick(float f) { Y(); }
    """)
    assert set(check.hidden("Pick", 1)) == {"Y"}
    assert check.hidden("Root") == {"X": "X in our inline File::Shared", "Y": "Y in our inline File::Pick"}
    assert len(check.expanded) == len(check.seen) == 6


def test_ties_keep_the_first_overload_and_first_call_site_label():
    check = Checks("""
        void Root() { Pick(0); Other(); }
        void Pick(int i) { X(); }
        void Pick(float f) { Y(); }
        void Other() { X(); }
    """)
    assert check.hidden("Root") == {"X": "X in our inline File::Pick"}


@pytest.mark.parametrize("start", ["A", "B"])
def test_cycle_propagates_unknown_to_every_entry(start):
    check = Checks("""
        void A() { B(); X(); }
        void B() { A(); }
    """)
    assert check.hidden(start) == {"X": "X in our inline File::A"}
    assert check.hidden("A") == check.hidden("B")
    assert len(check.seen) == 2


def test_clean_recursive_overload_wins_over_unknown():
    check = Checks("""
        void A() { Pick(0); }
        void Pick(int i) { X(); }
        void Pick(float f) { A(); }
    """)
    assert check.hidden("A") == check.hidden("Pick", 1) == {}
    assert set(check.hidden("Pick")) == {"X"}


def test_recursive_call_can_choose_its_own_overload():
    check = Checks("""
        void Pick(int i) { if (i > 0) Pick(i-1); }
        void Pick(float f) { X(); }
    """)
    assert check.hidden("Pick") == {}
    assert set(check.hidden("Pick", 1)) == {"X"}


OVERLOAD_CYCLE = """
    void A(int i) { X(); if (i) B(); }
    void A(float f) { Y(); }
    void B() { C(0.0f); }
    void C(int i) { Y(); A(0); }
    void C(float f) { X(); }
"""


@pytest.mark.parametrize("calls", ["B(); C(0.0f);", "C(0.0f); B();"])
def test_cycle_overload_choice_is_independent_of_call_order(calls):
    check = Checks(OVERLOAD_CYCLE + f"void Root() {{ {calls} }}")
    assert set(check.hidden("Root")) == {"X"}


def test_cycle_cache_matches_fresh_query():
    check = Checks(OVERLOAD_CYCLE)
    assert set(check.hidden("B")) == {"X"}
    assert check.hidden("C") == Checks(OVERLOAD_CYCLE).hidden("C")
    assert set(check.hidden("C")) == {"X", "Y"}


def test_every_recursive_alternative_reaches_an_unknown():
    check = Checks("""
        void A() { Pick(0); }
        void Pick(int i) { First(); }
        void Pick(float f) { Second(); }
        void First() { A(); X(); }
        void Second() { A(); X(); }
    """)
    assert set(check.hidden("A")) == {"X"}
    assert len(check.seen) == 5
    assert all(set(result) == {"X"} for result in check.seen.values())


def test_oscillating_overloads_retain_direct_calls():
    # Each int overload has two names iff the next one has one. Around an odd
    # cycle there is no fixed point with first-on-tie overload selection.
    check = Checks("""
        void A(int n) { X(); B(0); }
        void A(float n) { Z(); }
        void B(int n) { Y(); C(0); }
        void B(float n) { X(); }
        void C(int n) { Z(); A(0); }
        void C(float n) { Y(); }
    """)
    for name, direct in zip("ABC", "XYZ"):
        assert direct in check.hidden(name)
    assert len(check.seen) == 6


def test_recursive_self_call_does_not_inherit_other_overload():
    # A viable recursive self-call contributes no additional hidden names beyond
    # the function's own direct calls, regardless of overload declaration order.
    float_first = Checks("""
        void Pick(float f) { X(); }
        void Pick(int i) { Z(); if (i > 0) Pick(i - 1); }
    """)
    assert set(float_first.hidden("Pick", 1)) == {"Z"}

    int_first_multi = Checks("""
        void Pick(int i) { Z(); Y(); if (i > 0) Pick(i - 1); }
        void Pick(float f) { X(); }
    """)
    assert set(int_first_multi.hidden("Pick", 0)) == {"Z", "Y"}
