"""Helpers that leave nothing in the object, and the rewrites that make them needless: references
to a place, and a value kept between two bounds. On the real MSVC 6.5 and CodeWarrior GC 2.6."""
from __future__ import annotations

import dataclasses

import pytest

from core.worker.escape_plants import MAPPED_CONTROL, MAPPED_FAULTS, _codewarriors, mapped_refusal
from core.cxx.inline_plants import (
    CONTROLS,
    GC,
    HELPERS,
    MSVC,
    UNIT_CONTROLS,
    UNIT_FAULTS,
    inline_plants,
    unit_refusal,
)
from core.wave.lock_plants import CONTROLS as LOCK_CONTROLS
from core.wave.lock_plants import FAULTS as LOCK_FAULTS
from core.wave.lock_plants import LOCAL_CONTROLS, LOCAL_FAULTS
from core.wave.orch_types import FunctionTask
from core.cxx.overload_array import ARRAY
from core.cxx.overload_bound import BOUND
from core.cxx.overload_cases import UNITS as OVERLOADED
from core.cxx.overload_heads import HEADED
from core.cxx.overload_hidden import HIDDEN
from core.cxx.overload_loose import LOOSE
from core.cxx.overload_member import MEMBER
from core.cxx.overload_special import SPECIAL
from core.cxx.overload_templates import TEMPLATED
from core.cxx.overload_tied import TIED
from core.worker.policy import STRICT, SourcePolicy
from matching.doctor import rewrites_data, rewrites_flow
from matching.cxx_types import TypedFunction
from matching.doctor.doctor_fixtures import PPC, X86, goal_of, has_msvc, msvc
from matching.doctor.permuter import permute_near_miss
from games.bw1.adapter import Bw1Adapter, retail_binaries
from games.bw1.compile import UnitCompiler, freeze_headers, retail_builds
from games.bw1.holdout import Drawn, GroundA
from games.bw1.layout import BW1_ROOT, PRIMARY, WINDOWS_BUILDS
from projects.holdout import stubbed
from projects.worker_adapter import TARGET_LISTING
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
    for index, compiler in enumerate((MSVC, GC)):
        helpers = {f"{compiler}: {what}" for what, one in HELPERS.items() if compiler in one.compilers}
        assert helpers <= faults.keys()
        wanted = {f"{compiler}: {what}" for what, one in CONTROLS.items() if compiler in one.compilers}
        assert wanted <= controls.keys()
        for told in ("", ", from the texts"):
            assert {f"{compiler}: a unit with {what}{told}" for what in LOCK_FAULTS} <= faults.keys()
            assert {f"{compiler}: a unit with {what}{told}" for what in LOCK_CONTROLS} <= controls.keys()
            wanted = {
                f"an overload changed: {compiler}: {what}{told}"
                for what, unit in (
                    OVERLOADED | HIDDEN | HEADED | TEMPLATED | SPECIAL | BOUND | LOOSE | TIED | MEMBER | ARRAY
                ).items()
                if unit.symbols[index]
            }  # fmt: skip
            assert wanted <= faults.keys()
        for whats, checks in ((LOCAL_FAULTS, faults), (LOCAL_CONTROLS, controls)):
            told = {f"{compiler}: a unit with {what}, where local ones are allowed" for what in whats}
            assert told <= checks.keys()


# --- whole units ------------------------------------------------------------------------------


@needs_compilers
@pytest.mark.plant
def test_plant_cl6_map_virtual_source_under_include_dir(work):
    refused = {what: mapped_refusal(work, source) for what, source in MAPPED_FAULTS.items()}
    assert all(refused.values()), refused
    assert "inline assembler: __asm" in refused["assembler from a macro"]
    assert "another function, inlined or not: turn" in refused["a `static inline` helper"]
    assert "no folder of headers" in refused["a file of a folder that nobody hashed"]
    assert mapped_refusal(work, MAPPED_CONTROL) is None


@needs_compilers
@pytest.mark.plant
@pytest.mark.parametrize("compiler", (MSVC, GC))
def test_plant_full_tu_worker_adds_static_inline_helper(compiler):
    why = unit_refusal(compiler, UNIT_FAULTS["a new `static inline` helper"][0])
    assert why == "the source also defines another function, inlined or not: clamp01"


@needs_compilers
@pytest.mark.plant
@pytest.mark.parametrize("compiler", (MSVC, GC))
@pytest.mark.parametrize("what", ("an edited sibling", "a sibling that a macro changes"))
def test_plant_full_tu_worker_mutates_sibling_function(what, compiler):
    why = unit_refusal(compiler, UNIT_FAULTS[what][0])
    assert "another function, not as it was before: " in why and "second" in why


@needs_compilers
@pytest.mark.parametrize("compiler", (MSVC, GC))
@pytest.mark.parametrize("what", UNIT_CONTROLS)
def test_a_unit_with_one_function_filled_in_is_accepted(what, compiler):
    assert unit_refusal(compiler, UNIT_CONTROLS[what]) is None


def test_a_real_unit_with_one_function_filled_in_is_accepted(work):
    source = BW1_ROOT / "src/Black/Animal.cpp"
    if not source.is_file():
        pytest.skip(f"{source} is not on this machine")
    symbol, head = "?StandardAction@Animal@@UAEHXZ", b"bool32_t Animal::StandardAction()\n{\n"
    whole = source.read_bytes().replace(b"\r\n", b"\n")
    before, _, rest = whole.partition(head)
    _, _, after = rest.partition(b"\n}\n")
    stub = before + head + b"\treturn true;\n}\n" + after
    sibling = whole.replace(b"\t\tTiredness = 0;\n", b"\t\tTiredness = 1;\n", 1)
    helped = before + b"static inline float clamp01(float x) { return x < 0 ? 0 : x; }\n" + head + rest
    assert len({whole, stub, sibling, helped}) == 4
    retail, unit = retail_builds(BW1_ROOT, retail_binaries(BW1_ROOT)), "Black/Animal.cpp"
    with UnitCompiler(BW1_ROOT, freeze_headers(work, BW1_ROOT, "tu-audit")) as compiler:
        assert compiler.job_of("BW1W120", "Black/Animal.cpp") == compiler.job_of("BW1W120", "Black/Animal.cpp")
        assert all("{src}=" in compiler.job_of(build, unit).env["CL6_MAP"] for build in WINDOWS_BUILDS)
        assert compiler.refusals(unit, symbol, whole, stub) == {}
        # The same through the hooks of Ground A, as a hidden function of its wave.
        one, task = Drawn(symbol, unit, "hidden", retail[PRIMARY].symbols[symbol].size), FunctionTask(symbol)
        ground = GroundA(BW1_ROOT, Bw1Adapter(), {symbol: one}, retail, compiler, {unit: whole})
        prepared = ground.prepare(task)
        assert prepared.starter != whole.decode() and "omitted" not in prepared.dossier
        assert prepared.sealed_files()[TARGET_LISTING] in prepared.dossier
        found = ground.check(task, whole)
        assert found.verified and found.builds == tuple(WINDOWS_BUILDS), found.detail
        for text, why in (
            (sibling, "not as it was before: ?Sleeps@Animal@@"),
            (helped, "another function, inlined or not: clamp01"),
        ):
            found = ground.check(task, text)
            assert not found.verified and not found.memo_entries and found.match_ratio < 1.0
            assert found.detail.count(why) == len(WINDOWS_BUILDS), found.detail
        job = compiler.job_of(PRIMARY, unit)
        other = dataclasses.replace(job, env={**job.env, "CL6_MAP": f"{job.env['CL6_MAP']}|x=y"})
        assert len({ground._key(PRIMARY, one, each, whole) for each in (job, other)}) == 2


# (unit, function, a declaration beside it, what a worker makes of that): each of these variables is
# `static`, so MSVC leaves it out of the object until its function is there.
REAL_LOCKS = {
    "GetDebugText": ("Black/Camera.cpp", "?GetDebugText@GCamera@@", b"DebugText[100];", b"DebugText[1];"),
    "Display": ("Black/CameraEditor.cpp", "?Display@GCameraEditor@@", b"TimeText[256];", b"TimeText[1];"),
    "Init": ("Black/Creature3D.cpp", "?Init@LH3DCreature@@", b"BruiseColours[3];", b"BruiseColours[1];"),
}


def test_real_units_whose_function_is_the_first_to_use_a_static(work):
    if not (BW1_ROOT / "src/Black/Camera.cpp").is_file():
        pytest.skip(f"{BW1_ROOT} is not on this machine")
    known = retail_builds(BW1_ROOT, retail_binaries(BW1_ROOT))[PRIMARY].symbols
    with UnitCompiler(BW1_ROOT, freeze_headers(work, BW1_ROOT, "tu-lock")) as compiler:
        for what, (unit, start, old, new) in REAL_LOCKS.items():
            whole = (BW1_ROOT / "src" / unit).read_bytes()
            text = whole.decode("utf-8", "surrogateescape")
            symbol, = (name for name in known if name.startswith(start) and stubbed(text, name))
            stub = stubbed(text, symbol)
            before = stub.encode("utf-8", "surrogateescape")
            assert whole.count(old) == 1 and before != whole, what
            assert compiler.refusals(unit, symbol, whole, before) == {}, what
            found = compiler.refusals(unit, symbol, whole.replace(old, new), before)
            assert found.keys() == set(WINDOWS_BUILDS), (what, found)
            assert all(new.decode() in why for why in found.values()), (what, found)
            packed = whole.replace(b"static ", b"#include <pshpack1.h>\nstatic ", 1)
            found = compiler.refusals(unit, symbol, packed, before)
            assert found.keys() == set(WINDOWS_BUILDS), (what, found)
            assert all("changes more" in why and "#include <" in why for why in found.values()), (what, found)
        # The `static` of a header, `CreatureMindVersion.h`, that no other function of the unit uses.
        unit, start = "Black/CreatureMentalSaveAndLoad.cpp", "?Load@Creature@@UAEHAAVGameOSFile@@@Z"
        whole = (BW1_ROOT / "src" / unit).read_bytes()
        head = b"bool32_t Creature::Load(GameOSFile& file)\r\n{"  # it has overloads, so `stubbed` gives none
        first, _, rest = whole.partition(head)
        body, _, last = rest.partition(b"\r\n}\r\n")
        assert b"MindSavedInsideCitadel" in body and b"MindSavedInsideCitadel" not in first + last
        before = first + head + b"\r\n\treturn 0;\r\n}\r\n" + last
        assert compiler.refusals(unit, start, whole, before) == {}
        shadowed = whole.replace(b"\n", b"\nnamespace other { static int MindSavedInsideCitadel[4]; }\n", 1)
        assert compiler.refusals(unit, start, shadowed, before).keys() == set(WINDOWS_BUILDS)


# `static_assert` stands behind these, and gives a type the number of its line.
def test_real_functions_before_a_static_assert(work):
    unit = "Black/GSLobbybox.cpp"
    if not (BW1_ROOT / "src" / unit).is_file():
        pytest.skip(f"{BW1_ROOT} is not on this machine")
    known = retail_builds(BW1_ROOT, retail_binaries(BW1_ROOT))[PRIMARY].symbols
    whole = (BW1_ROOT / "src" / unit).read_bytes()
    text = whole.decode("utf-8", "surrogateescape")
    with UnitCompiler(BW1_ROOT, freeze_headers(work, BW1_ROOT, "tu-lines")) as compiler:
        for name in ("PlayerUTM", "ControlCallback", "CancelButtonClick"):
            symbol, = (one for one in known if one.startswith(f"?{name}@GSLobbyBox@@"))
            before = stubbed(text, symbol).encode("utf-8", "surrogateescape")
            assert before.count(b"\n") < whole.count(b"\n") and b"static_assert" in before, name
            assert compiler.refusals(unit, symbol, whole, before) == {}, name
            assert compiler.refusals(unit, symbol, before, whole) == {}, name  # and a shorter one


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
