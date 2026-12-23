"""Helpers in a source that the compiler puts into the function, so that the object has nothing of
them: `static inline`, in a namespace without a name, in a class inside the function. Only the text
tells. Each goes through the real MSVC 6.5 and CodeWarrior GC 2.6, and what each leaves in the
object is checked, so that a plant can't pass for another reason than the one it is about.
"""
from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import NamedTuple

from core.escape_plants import _codewarriors
from core.object_audit import extra_definition
from core.sealed_text import SealedText
from core.stamp import short_temp_dir
from core.wave_fixture import run_wave, small_spec, writes
from core.worker_expansion import expansion_refusal
from core.worker_policy import STRICT, SourcePolicy
from formats import ObjectUnit, load_object
from matching.doctor_fixtures import msvc
from matching.multi_ver import CompileJob, run_compiler
from matching.permuter_batch import symbol_of
from matching.variant_compile import CompilerBackend

Checks = dict[str, bool]
LOCAL = SourcePolicy(allow_tu_local_inline=True)
MSVC, GC = "MSVC 6.5", "GC 2.6"
MORE = {MSVC: ("/Ob2",), GC: ("-inline", "auto")}  # what puts a helper in that does not ask for it
_INCLUDE = '#include "lean_context.h"\n'
_KNOWN = "extern int q(int);\n"
_USE = "int f(int a) { return h(a) * 3 + q(a); }\n"
_BODY = "{ return x ^ 5; }"


class Helper(NamedTuple):
    """`own` is the source behind a header `lean`. `leaves` names the compilers that keep a copy in
    the object, which `object_audit` then refuses too, whatever the text says."""

    own: str
    lean: str = _KNOWN
    is_local: bool = False  # no other file can see it, so it may be allowed
    leaves: tuple[str, ...] = ()
    compilers: tuple[str, ...] = (MSVC, GC)
    needs_more: bool = False

    @property
    def source(self) -> str:
        return _INCLUDE + self.own


_CLASS = f"{_KNOWN}struct V {{ int n; int m(int x); }};\n"
_SWAP = (
    f"{_KNOWN}template<class T, class C> inline void order(T* a, T* b, C c)"
    " { if (c(*b, *a)) { T t = *a; *a = *b; *b = t; } }\n"
)
_CMP = "struct Cmp { bool operator()(int x, int y) const { return x < y; } };"
_ORDERS = "order(a, a + 1, Cmp()); return q(*a); }\n"
STATIC_INLINE = Helper(f"static inline int h(int x) {_BODY}\n{_USE}", is_local=True)
HELPERS = {
    "a `static inline` helper": STATIC_INLINE,
    "an inline helper in a namespace without a name": Helper(
        f"namespace {{ inline int h(int x) {_BODY} }}\n{_USE}", is_local=True
    ),
    # MSVC 6 writes out every member of a class inside a function, even where it puts it in.
    "a static member of a class inside the function": Helper(
        f"int f(int a) {{ struct H {{ static int h(int x) {_BODY} }};"
        " return H::h(a) * 3 + q(a); }\n",
        is_local=True, leaves=(MSVC,), needs_more=True,
    ),
    # CodeWarrior keeps a dead copy of it, where MSVC 6 keeps none.
    "a plain `static` helper that is put in unasked": Helper(
        f"static int h(int x) {_BODY}\n{_USE}", is_local=True, leaves=(GC,), needs_more=True
    ),
    "an `inline` helper that others could see": Helper(f"inline int h(int x) {_BODY}\n{_USE}"),
    "a template of the source": Helper(f"template<class T> inline T h(T x) {_BODY}\n{_USE}"),
    "a member of a header's class": Helper(
        "inline int V::m(int x) { return x ^ n; }\n"
        "int f(V* v, int a) { return v->m(a) * 3 + q(a); }\n", _CLASS,
    ),
    "a member of a class of the source": Helper(
        f"struct W {{ static int h(int x) {_BODY} }};\n{_USE.replace('h(a)', 'W::h(a)')}"
    ),
    "an `operator()` that the source calls itself": Helper(
        f"struct Cmp {{ int operator()(int x) const {_BODY} }};\n{_USE.replace('h(a)', 'Cmp()(a)')}",
        _SWAP,
    ),
    "a comparator that is called besides": Helper(
        f"{_CMP}\nint f(int* a) {{ a[2] = Cmp()(a[3], a[4]); {_ORDERS}", _SWAP
    ),
}  # fmt: skip
CONTROLS = {
    "a helper of the header": Helper(_USE, f"{_KNOWN}static inline int h(int x) {_BODY}\n"),
    "a header's class with its member": Helper(
        "int f(V* v, int a) { return v->m(a) * 3 + q(a); }\n",
        f"{_CLASS}inline int V::m(int x) {{ return x ^ n; }}\n",
    ),
    "a comparator for a header's template": Helper(f"{_CMP}\nint f(int* a) {{ {_ORDERS}", _SWAP),
    "a comparator inside the function": Helper(  # MSVC 6 takes no such class for a template
        f"int f(int* a) {{ {_CMP} {_ORDERS}", _SWAP, compilers=(GC,)
    ),
    "a static variable of the function": Helper(  # the game of a wave holds only zeros
        "int f(int a) { static int n; n += a; return q(n); }\n"
    ),
    "a parameter that points to a function, and values that are calls": Helper(
        "int f(int (*done)(int)) { int t[2][2] = { { q(1), 2 }, { done(3), 4 } };"
        " return t[0][0] + q(t[1][0]); }\n"
    ),
}


def _backends() -> dict[str, CompilerBackend]:
    found = {MSVC: msvc(), **_codewarriors()}
    return {name: found[name] for name in (MSVC, GC) if name in found}


def _others(unit: ObjectUnit, name: str) -> set[str]:
    """The functions of an object beside one."""
    return {
        symbol.name for symbol in unit.symbols
        if symbol.is_function and symbol.section_index and symbol.name != name
    }  # fmt: skip


def _is_text_taken(
    compiler: str, backend: CompilerBackend, helper: Helper, policy: SourcePolicy
) -> bool:
    """Whether the text passes. What is left in the object has to be what the plant says."""
    flags = backend.flags
    if helper.needs_more:
        flags = (*MORE[compiler], *(flag for flag in flags if flag != "/Ob1"))
    unit = dataclasses.replace(backend, flags=flags).compile_one(helper.lean + helper.own)
    target = unit.slice_symbol(name := symbol_of(unit, "f"))
    sealed = (SealedText.of("lean_context.h", helper.lean),)
    job = CompileJob(backend.toolchain, flags, "no headers", target, sealed_files=sealed)
    source = helper.source.encode()
    with short_temp_dir(f"inline {compiler} {helper} {policy}") as folder:
        made = load_object(run_compiler(job, source, folder), "plant")
        left = _others(made, name)
        if left & {site.target_name for site in made.slice_symbol(name).relocs}:
            raise ValueError(f"{compiler} calls the helper, it does not put it in: {helper.own}")
        is_seen = extra_definition(made, name) is not None
        if not (bool(left) == is_seen == (compiler in helper.leaves)):
            raise ValueError(f"{compiler} leaves {left}, which was not foreseen: {helper.own}")
        why = expansion_refusal(job, source, folder, policy, unit=made, symbol=name)
    if why and not why.startswith("the source also defines another function, inlined or not"):
        raise ValueError(f"refused for another reason: {why}")
    return why is None


def _wave_spec(home: Path, helper: Helper, policy: SourcePolicy = STRICT):
    whole = helper.lean + helper.own
    near = whole.replace("* 3", "* 5").replace("q(*a)", "q(a[1])").replace("q(n)", "q(a)")
    return small_spec(home, whole, near.replace("+ q(t", "- q(t"), lean=helper.lean, policy=policy)


def _stamp_plants(folder: Path) -> tuple[Checks, Checks]:
    """Whether a match that a loose policy let through is one under the strict policy."""
    strict, loose = (_wave_spec(folder, STATIC_INLINE, policy) for policy in (STRICT, LOCAL))
    first = run_wave(folder, loose, writes(STATIC_INLINE.source))
    second = run_wave(folder, strict, writes(STATIC_INLINE.source))
    build, text = strict.builds[0], STATIC_INLINE.source.encode()
    allowed = dataclasses.replace(build, policy=LOCAL)
    others = {SourcePolicy(allow_asm=True).stamp, SourcePolicy(allow_tuning=True).stamp}
    faults = {
        "a match with a helper, in a later strict wave": second.entry.is_match,
        "the strict verdict has the key of the loose one": build.key(text) == allowed.key(text),
        "the strict policy has the stamp of the loose one": STRICT.stamp == LOCAL.stamp,
        "another policy has the stamp of the one for helpers": LOCAL.stamp in others,
    }
    controls = {
        "that match, where helpers are allowed": first.entry.outcome == "MATCHED_6C",
        "the policy keeps through JSON": SourcePolicy.from_json(LOCAL.to_json()) == LOCAL,
    }
    return faults, controls


def inline_plants(folder: Path) -> tuple[Checks, Checks]:
    faults: Checks = {}
    controls: Checks = {}
    for compiler, backend in _backends().items():
        for what, helper in HELPERS.items():
            faults[f"{compiler}: {what}"] = _is_text_taken(compiler, backend, helper, STRICT)
            told = controls if helper.is_local else faults
            told[f"{compiler}: {what}, where local ones are allowed"] = _is_text_taken(
                compiler, backend, helper, LOCAL
            )
        for what, helper in CONTROLS.items():
            if compiler in helper.compilers:
                controls[f"{compiler}: {what}"] = _is_text_taken(compiler, backend, helper, STRICT)
    # The same in whole waves of MSVC 6.5 with /Ob1, where a plain `static` helper is called.
    for number, (what, helper) in enumerate(HELPERS.items()):
        home = folder / f"h{number}"
        done = run_wave(home / "s", _wave_spec(home / "s", helper), writes(helper.source))
        faults[f"{what}, in a wave"] = done.is_accepted
        done = run_wave(home / "l", _wave_spec(home / "l", helper, LOCAL), writes(helper.source))
        told = controls if helper.is_local and not helper.needs_more else faults
        told[f"{what}, in a wave that allows local ones"] = done.is_accepted
    for number, (what, helper) in enumerate(CONTROLS.items()):
        if MSVC in helper.compilers:
            home = folder / f"c{number}"
            done = run_wave(home, _wave_spec(home, helper), writes(helper.source))
            controls[f"{what}, in a wave"] = done.entry.outcome == "MATCHED_6C"
    more_faults, more_controls = _stamp_plants(folder / "stamp")
    return faults | more_faults, controls | more_controls
