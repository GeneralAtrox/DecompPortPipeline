"""Faults of the rewrites that the Doctor and the permuter try: x87 variants where there is no x87
code, numbers that change, and names for casts and parameters that lose a type or do not compile.

They are compiled by the real MSVC 6 of bw1-decomp. Nothing that they compile is ever run.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from matching.cxx_types import TypedFunction
from matching.doctor.doctor import classify_diff
from matching.doctor.doctor_fixtures import MSVC_FLAGS, NEAR_MISSES, X86, goal_of, msvc
from matching.doctor.rules_x86 import FP_RULES
from matching.multi_ver import CompileError
from matching.doctor.permuter import permute_near_miss
from matching.doctor.permuter_steerer import Steerer
from matching.doctor.rewrites_alias import CAP, cast_member_hoist, param_ref_alias
from matching.doctor.rewrites_flow import Edits
from matching.variant_compile import CompilerBackend, judge_alone

Checks = dict[str, bool]

HEAD = "extern int g_a, g_b; extern int g_t[]; extern int one(int); extern int two(int);\n"
RIGHT = HEAD + "int f(int a, int b) { int r = one(a + g_a); return ((r + b) ^ 0x10) + g_t[1]; }"
BASE = RIGHT.replace("r + b", "r - b")


# --- float arithmetic -------------------------------------------------------------------------

# (near miss, target): none has float instructions among the rows that differ.
_WITHOUT_X87 = {
    "sums and calls of integers": (BASE, RIGHT),
    "a counter and a pointer": (
        HEAD + "int f(int *p, int n) { int i = n - 1; g_a = *(p + i - 1); return one(i) + i; }",
        HEAD + "int f(int *p, int n) { int i = n - 1; g_a = *(p + i - 2); return one(i) - i; }",
    ),
    "a float function that differs in an integer": (
        HEAD + "float f(float x, int a) { if (a < 3) g_a = a; return x - 2.0f; }",
        HEAD + "float f(float x, int a) { if (a > 3) g_a = a; return x - 2.0f; }",
    ),
}
_REALS = (
    "double h(float); float f(float x, float y) { float r = (h(x) + 10.0f) * 0.1f - y / 2;"
    " if (r > 1e3) r = (double)x - 0.5; else r = x + 0.5f; return h(r - 16777217.0) / 4.0f; }"
)


def _numbers(text: str) -> list[float]:
    """The numbers of a source, in order, whatever their width."""
    return [float(one) for one in re.findall(r"(?<![\w.])\d[\d.]*(?:e\d+)?", text)]


def x87_plants() -> tuple[Checks, Checks]:
    backend, how = msvc(), {"arch": X86[0], "compiler": X86[1]}
    shapes = {rule.shape for rule in FP_RULES}
    faults: Checks = {}
    for name, (near, wanted) in _WITHOUT_X87.items():
        goal = goal_of(backend.compile_one(wanted), "f")
        report, steerer = goal.verify(backend.compile_one(near)), Steerer(goal.symbol, *X86)
        found = classify_diff(report, near, function="f", **how)
        faults[f"a diagnosis of x87 code for {name}"] = bool(shapes & {one.shape for one in found})
        made = [*steerer.candidates(near, report), *steerer.candidates(near + " ", None)]
        faults[f"an x87 variant for {name}"] = bool(shapes & {steerer.shapes[one] for one in made})
    fn, controls = TypedFunction(_REALS, "f"), {}
    for rule in FP_RULES:
        made = [fn.with_edits(edits) for edits in rule.rewrite(fn)]
        faults[f"{rule.shape} gives a number another value"] = any(
            _numbers(text) != _numbers(_REALS) for text in made
        )
        faults[f"{rule.shape} repeats itself, or the source"] = len({*made, _REALS}) <= len(made)
        faults[f"{rule.shape} makes too many variants"] = len(made) > 12
        controls[f"{rule.shape} has something to change"] = bool(made)
    near = "float f(float x, float y) { return x * 10.0f - y; }"
    goal = goal_of(backend.compile_one(near.replace("10.0f", "10.0001f")), "f")
    faults["10.0f for 10.0001f"] = permute_near_miss(near, goal, backend, depth=1, **how).verified
    mapped = tuple(flag.replace("{src}", r"C:\dev\f.cpp") for flag in MSVC_FLAGS)
    for name, env, kind in (
        ("flags and a variable without the source", {"CL6_MAP": r"C:\a=C:\dev"}, faults),
        ("a variable that shows the source", {"CL6_MAP": r"{src}=C:\dev\f.cpp"}, controls),
    ):
        try:
            kind[name] = bool(CompilerBackend(backend.toolchain, mapped, env=env))
        except ValueError:
            kind[name] = False
    return faults, controls


# --- names for casts and parameters -------------------------------------------------------------

_TYPES = (
    "struct I { int a[7]; }; struct J : I { int b[6]; static J Infos[]; };\n"
    "struct M { int x, z; int X() const; int Z() const; };\n"
    "extern int g(int); extern I* made(); extern int go(const M&);\n"
    "struct L { I* info; L* next; I** all; int k; int f(const M& pos, M own, int n, I* p, const L* q); };\n"
)
_IN = "int L::f(const M& pos, M own, int n, I* p, const L* q) {{ {} }}"
# Bodies in which a new local could go wrong: every variant of them has to compile.
_CASTS = {
    "a declaration": "int d = g(n); int t = (const J*)info - J::Infos; return d + t;",
    "a named cast": "g(n); int t = static_cast<const J*>(q->info) - J::Infos; return t;",
    "five of them": "g(((J*)info)->b[0]); g(((J*)p)->b[1]); g(((J*)next->info)->b[2]);"
    " g(((const J*)q->info)->b[3]); return ((J*)all[n])->b[4];",
    "one that is used again": "g(((J*)info)->b[0]); n++; g(((J*)info)->b[1]); return ((J*)info)->b[2];",
    "an arm without braces": "if (n) return ((J*)info)->b[0]; else if (((J*)p)->b[1]) n++; return n;",
    "a `case`": "switch (n) { case 1: n = ((J*)info)->b[0]; break; default: n = ((J*)p)->b[1]; } return n;",
    "a jump over it": "g(n); if (n) goto out; g(1); n = ((J*)info)->b[0]; out: return n;",
    "a local of the block": "g(n); I* mine = next->info; g(n); return ((J*)mine)->b[0];",
}
_PARAMETERS = {
    "a reference in two blocks": "int a = pos.X(); if (n) { g(pos.X()); g(pos.Z()); } return a + pos.Z();",
    "an object of its own": "g(own.X()); own.x = n; return own.z;",
    "both": "g(own.X() + pos.X()); if (n) { g(own.Z() - pos.Z()); } return own.z * pos.z;",
    "a jump over it": "if (n) goto out; g(pos.X()); n = pos.Z(); out: return n;",
    "a `case`": "switch (n) { case 1: g(pos.X()); g(pos.Z()); break; default: n = 0; } return n;",
    "a use of the whole": "g(n); go(pos); int a = pos.X(); go(own); return a + pos.Z();",
}
# Nothing here is a place that is cast to a pointer, or an object whose members are used twice.
_NO_CASTS = {
    "a call's result": "return ((J*)made())->b[0];",
    "a number": "return g((I*)0 == p);",
    "a null pointer by name": "enum { NULL }; return p == (I*)NULL;",
    "a sum": "return ((J*)(p + n))->b[0];",
    "a conversion to a number": "return (int)info + (int)p;",
    "a pointer that moves": "return ((J*)(p++))->b[0];",
    "a local that has it already": "J* mine = (J*)info; return mine->b[0];",
    "a loop's condition": "while (((J*)next->info)->b[0]) next = next->next; return 0;",
}
_NO_PARAMETERS = {
    "a pointer": "g(q->k); return q->k;",
    "one use": "return pos.X();",
    "a number": "g(n); return n;",
    "a local of the same name": "{ M pos; g(pos.X()); g(pos.Z()); } return 0;",
}
_Rewrite = Callable[[TypedFunction], Iterator[Edits]]


def _made(rewrite: _Rewrite, source: str, name: str) -> list[str]:
    fn = TypedFunction(source, name)
    return [text for edits in rewrite(fn) if (text := fn.with_edits(edits))]


def _compiles(source: str) -> bool:
    try:
        return bool(msvc().compile_one(source))
    except CompileError:
        return False


def alias_plants() -> tuple[Checks, Checks]:
    """The two near misses that they are made for have to close by the rewrite's own variants."""
    faults: Checks = {}
    controls: Checks = {}
    near_misses = {case.name: case for case in NEAR_MISSES}
    for rewrite, bodies, others, fixture, wanted in (
        (cast_member_hoist, _CASTS, _NO_CASTS, "hoisted-load-cast", "const J* held = (const J*)info;"),
        (param_ref_alias, _PARAMETERS, _NO_PARAMETERS, "r_store_via_ref-param", "const M& ref = pos;"),
    ):
        what = rewrite.__name__
        for name, body in bodies.items():
            source = _TYPES + _IN.format(body)
            made = _made(rewrite, source, "L::f")
            controls[f"{what}, {name}: it compiles, and has variants"] = _compiles(source) and bool(made)
            faults[f"{what}, {name}: over {CAP} variants"] = len(made) > CAP
            faults[f"{what}, {name}: a repetition"] = len({*made, source}) <= len(made)
            faults[f"{what}, {name}: a variant that does not compile"] = not all(map(_compiles, made))
        for name, body in others.items():
            faults[f"{what} takes {name}"] = bool(_made(rewrite, _TYPES + _IN.format(body), "L::f"))
        case, backend = near_misses[fixture], msvc()
        goal = goal_of(backend.compile_one(case.wanted), case.function)
        scope = "L::f" if rewrite is cast_member_hoist else "T::f"
        made = _made(rewrite, case.near, scope)
        faults[f"{what} drops a `const`"] = not made or not all(wanted in text for text in made)
        results = [judge_alone(backend, goal, text) for text in made]
        controls[f"{what} closes its near miss alone"] = any(one.verified for one in results)
        controls["the near miss is one: " + fixture] = not judge_alone(backend, goal, case.near).verified
        # The same with another operand or member: a name for the wrong thing is no match.
        other = case.wanted.replace("i - J::Infos", "i - J::Infos - 1").replace("p.MapZ()", "p.MapX()")
        goal = goal_of(backend.compile_one(other), case.function)
        faults[f"{what} closes another function"] = other == case.wanted or permute_near_miss(
            case.near, goal, backend, arch=X86[0], compiler=X86[1], depth=1
        ).verified
    return faults, controls
