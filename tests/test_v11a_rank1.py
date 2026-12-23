"""Helpers that leave nothing in the object, and the rewrites that make them needless: references
to a place, and a value kept between two bounds. On the real MSVC 6.5 and CodeWarrior GC 2.6."""
from __future__ import annotations

import pytest

from core.escape_plants import _codewarriors
from core.inline_plants import CONTROLS, GC, HELPERS, MSVC, inline_plants
from core.worker_policy import STRICT, SourcePolicy
from matching import rewrites_data, rewrites_flow
from matching.cxx_types import TypedFunction
from matching.doctor_fixtures import PPC, X86, goal_of, has_msvc, msvc
from matching.permuter import permute_near_miss
from symbols.plant_report import judge_plants

needs_compilers = pytest.mark.skipif(
    not has_msvc() or GC not in _codewarriors(), reason="needs MSVC 6.5 and CodeWarrior GC 2.6"
)
_S = "struct S { int a, b; float x, y; S* n; int arr[8]; };\nextern int g(int);\n"
# The helper as the headers of a game have it. Only the target is compiled with it.
_BOUND = (
    "inline float bound(const float& v, const float& lo, const float& hi)"
    " { return v > lo ? (v < hi ? v : hi) : lo; }\n"
)
# (near miss, wanted)
REFERENCES = {
    "a member behind two pointers": (
        _S + "void f(S* p, int k) { p->n->a += k; g(k); p->n->a -= 3; }",
        _S + "void f(S* p, int k) { int& r = p->n->a; r += k; g(k); r -= 3; }",
    ),
    "an element of an array": (
        _S + "void f(S* p, int k) { p->arr[k] = g(p->arr[k]) + 1; }",
        _S + "void f(S* p, int k) { int& r = p->arr[k]; r = g(r) + 1; }",
    ),
    "a pointer to a pointer": (
        _S + "void f(S** p, int k) { (*p)->a = g((*p)->a) + 1; }",
        _S + "void f(S** p, int k) { int& r = (*p)->a; r = g(r) + 1; }",
    ),
}
_IFS = "if (v < lo) v = lo; else if (v > hi) v = hi;"
_NESTED = "v = v > lo ? (v < hi ? v : hi) : lo;"
_HEAD = "float f(float v, float lo, float hi) {{ {} return v; }}"
CLAMPS = {
    "two branches to a ternary": (_HEAD.format(_IFS), _HEAD.format(_NESTED)),
    "a ternary to two branches": (_HEAD.format(_NESTED), _HEAD.format(_IFS)),
    "integers": tuple(_HEAD.format(one).replace("float", "int") for one in (_IFS, _NESTED)),
    "a helper of the headers that was put in": (
        _S + "void f(S* p, S* q) { if (p->x < q->x) p->x = q->x;"
        " else if (p->x > q->y) p->x = q->y; }",
        _S + _BOUND + "void f(S* p, S* q) { p->x = bound(p->x, q->x, q->y); }",
    ),
}
# MSVC 6 makes the same code of these two, with a reference or without.
_SAME_IN_MSVC = {"an element of an array"}
# Older rules close it too: a local for `p->n` in MSVC 6, one reference after another in GC 2.6.
_ANOTHER_WAY = {"a member behind two pointers"}


def _close(compiler: str, near: str, wanted: str):
    backend = msvc() if compiler == MSVC else _codewarriors()[GC]
    arch, family = X86 if compiler == MSVC else PPC
    goal = goal_of(backend.compile_one(wanted), "f")
    return permute_near_miss(near, goal, backend, arch=arch, compiler=family, deadline_s=20)


def _texts(rewrite, body: str, head: str = "void f(S* p, S** z, int* w, int k)") -> list[str]:
    fn = TypedFunction(f"{_S}{head} {{ {body} }}", "f")
    found = [fn.with_edits(edits) for edits in rewrite(fn)]
    for text in found:
        TypedFunction(text, "f").body  # it can be read
    return [text.removeprefix(f"{_S}{head} {{ ").removesuffix(" }") for text in found]


@needs_compilers
@pytest.mark.plant
def test_no_helper_passes_that_leaves_nothing_in_the_object(work):
    faults, controls = inline_plants(work)
    report = judge_plants(faults, controls)
    assert report.passed, (report.survived, report.refused_controls)
    for compiler in (MSVC, GC):
        assert {f"{compiler}: {what}" for what in HELPERS} <= faults.keys()
        wanted = {f"{compiler}: {what}" for what, one in CONTROLS.items() if compiler in one.compilers}
        assert wanted <= controls.keys()


def test_the_policy_for_helpers_has_its_own_stamp():
    policies = [STRICT, *(SourcePolicy(**{name: True}) for name in STRICT.to_json())]
    assert len({policy.stamp for policy in policies}) == len(policies) == 4
    assert not STRICT.allow_tu_local_inline and STRICT.stamp == ""


@needs_compilers
@pytest.mark.parametrize("compiler", (MSVC, GC))
@pytest.mark.parametrize("name", REFERENCES)
def test_a_reference_closes_a_near_miss(name, compiler, monkeypatch):
    near, wanted = REFERENCES[name]
    done = _close(compiler, near, wanted)
    assert done.verified and done.llm_tokens == 0
    if compiler == MSVC and name in _SAME_IN_MSVC:
        assert done.stage == "start"
        return
    assert not done.start.verified
    if name not in _ANOTHER_WAY:
        assert done.closed_by == "r_store_via_ref"
        assert "int& ref" in done.source
        monkeypatch.setattr(rewrites_data, "ref_hoist", lambda fn: iter(()))
        assert not _close(compiler, near, wanted).verified


@needs_compilers
@pytest.mark.parametrize("compiler", (MSVC, GC))
@pytest.mark.parametrize("name", CLAMPS)
def test_another_spelling_of_a_clamp_closes_a_near_miss(name, compiler, monkeypatch):
    near, wanted = CLAMPS[name]
    done = _close(compiler, near, wanted)
    assert done.verified and not done.start.verified and done.llm_tokens == 0
    assert done.closed_by == "minmax"
    assert "inline" not in done.source
    monkeypatch.setattr(rewrites_flow, "clamp", lambda fn: iter(()))
    assert not _close(compiler, near, wanted).verified


def test_what_a_reference_may_stand_for():
    def texts(body: str) -> list[str]:
        return _texts(rewrites_data.ref_hoist, body)

    assert texts("p->a = g(p->a);") == [
        "{ int& ref = p->a; ref = g(ref); }", "int& ref = p->a; ref = g(ref);",
    ]  # fmt: skip
    assert texts("*w = g(*w);")[0] == "{ int& ref = *w; ref = g(ref); }"
    assert texts("(*z)->b = g((*z)->b);")[-1] == "int& ref = (*z)->b; ref = g(ref);"
    assert "{ int& ref = p->a; ref = 1; g(ref); } g(k);" in texts("p->a = 1; g(p->a); g(k);")
    both = "int& ref_0_ = p->a; int& ref_1_ = p->b; ref_0_ = ref_1_; ref_1_ = g(ref_0_);"
    assert both in texts("p->a = p->b; p->b = g(p->a);")
    assert texts("p->a = k;") == []  # it is named once
    assert texts("k = k * k; g(k);") == []  # a local, and no `*k`
    for moved in ("p->a = 1; p = p->n; p->a = 2;", "p->arr[k] = 1; k++; p->arr[k] = 2;"):
        assert not [text for text in texts(moved) if "p->a = 1" not in text and "arr[k] = 1" not in text]


@pytest.mark.parametrize(
    "body",
    [
        "v = v > lo ? (v < hi ? v : hi) : lo;", "v = v < hi ? (v > lo ? v : lo) : hi;",
        "v = v < lo ? lo : (v > hi ? hi : v);", "v = lo > v ? lo : (hi < v ? hi : v);",
        "if (v < lo) v = lo; else if (v > hi) v = hi;",
        "if (v > hi) { v = hi; } else { if (v < lo) { v = lo; } }",
        "if (v < lo) v = lo; else if (v > hi) v = hi; else v = v;",
    ],
)
def test_every_spelling_of_a_clamp_gives_the_others(body):
    texts = _texts(rewrites_flow.clamp, body, "void f(float v, float lo, float hi)")
    assert "{ v = v > lo ? (v < hi ? v : hi) : lo; }" in texts
    assert "{ if (v < lo) v = lo; else if (v > hi) v = hi; }" in texts
    assert len(texts) == len(set(texts)) == 12


def test_the_place_of_a_clamp_is_kept():
    head = "float f(float v, float lo, float hi, float* w)"
    texts = _texts(rewrites_flow.clamp, "*w = v > lo ? (v < hi ? v : hi) : lo;", head)
    assert "{ if (v < lo) *w = lo; else if (v > hi) *w = hi; else *w = v; }" in texts
    texts = _texts(rewrites_flow.clamp, "return v > lo ? (v < hi ? v : hi) : lo;", head)
    assert "{ if (v < lo) return lo; else if (v > hi) return hi; else return v; }" in texts


@pytest.mark.parametrize(
    "body",
    [
        "v = v > lo ? (v > hi ? v : hi) : lo;",  # the greatest of three
        "v = v < lo ? (v < hi ? v : hi) : lo;", "v = v > lo ? (k < hi ? k : hi) : lo;",
        "v = v > lo ? v : lo;", "if (v < lo) k = lo; else if (v > hi) v = hi;",
        "if (v < lo) v = lo; else if (v > hi) v = lo;", "if (v < lo) { g(1); v = lo; } else v = hi;",
    ],
)
def test_what_is_no_clamp_is_left_alone(body):
    assert _texts(rewrites_flow.clamp, body, "void f(float v, float lo, float hi, float k)") == []
