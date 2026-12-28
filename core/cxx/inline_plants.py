"""Helpers in a source that the compiler puts into the function, so that the object has nothing of
them: `static inline`, in a namespace without a name, in a class inside the function. Only the text
tells. Each of `inline_cases` goes through the real MSVC 6.5 and CodeWarrior GC 2.6, and what each leaves in the
object is checked, so that a plant can't pass for another reason than the one it is about.

The same in a whole unit, whose other functions were there before: `unit_plants`, and through the
check of a wave: `unit_check_plants`.
"""
from __future__ import annotations

import dataclasses
from pathlib import Path

from core.cxx.definition_scan import OWN, definitions
from core.worker.escape_plants import _codewarriors
from core.cxx.inline_cases import (
    BODY, CONTROLS, GC, HELPERS, INCLUDE, KNOWN, MORE, MSVC, STATIC_INLINE, Helper,
)  # fmt: skip
from core.worker.line_end_plants import line_end_plants
from core.wave.lock_plants import HEADERS, lock_check_plants, lock_plants
from core.worker.object_audit import extra_definition
from core.cxx.overload_plants import overload_check_plants, overload_plants
from core.worker.sealed_text import SealedText
from core.cxx.source_definitions import _without_target, own_definition
from core.stamp import short_temp_dir
from core.cxx.symbol_scopes import symbol_names
from core.cxx.unit_lines import aligned_to_compile
from core.wave.check import CHECK_SPEC, check_builds, read_spec, spec_text
from core.wave.wave_fixture import run_wave, small_spec, writes
from core.worker.expansion import expansion_refusal
from core.worker.policy import STRICT, SourcePolicy
from formats import ObjectUnit, load_object
from matching.doctor.doctor_fixtures import msvc
from matching.multi_ver import CompileError, CompileJob, run_compiler
from matching.doctor.permuter_batch import symbol_of
from matching.variant_compile import CompilerBackend

Checks = dict[str, bool]
_NAMELESS = "the source also defines something whose name can't be told"
LOCAL = SourcePolicy(allow_tu_local_inline=True)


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
    target = unit.slice_symbol(name := symbol_of(unit, helper.function[compiler]))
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
    if why and not why.startswith(("the source also defines another function, inlined or not", _NAMELESS)):
        raise ValueError(f"refused for another reason: {why}")
    return why is None


def _is_left_out_unseen() -> bool:
    """Whether an overload that others can see is taken for a target that they can't."""
    text = f"inline int f(char x) {BODY}\nstatic int f(int x) {BODY}\n"
    left = _without_target(list(definitions(OWN + text)), symbol_names("?f@@YAHH@Z"), False)
    return all(one.is_local for one in left)


def _is_typedef_unseen() -> bool:
    """Whether a helper passes as local that MSVC 6.5 calls `_h`, with a copy that others can see: a
    typedef declares it as `extern "C"` first."""
    text = f"namespace {{ typedef int F(int); extern \"\" F h; inline int h(int x) {BODY} }}\n"
    return any(one.is_local for one in definitions(OWN + text))


# What a source has ahead of `f(int)` before that is filled in, and after that behind a new `static`
# overload of it, which must not hide the rest.
_OF_FLOAT = "inline int f(float x) { return (int)x; }\n"
_BESIDE_OVERLOAD = {
    "a helper that others could see": ("", f"inline int evil_external(int x) {BODY}\n"),
    "a variable of a header's template": ("", "template<class T> int X<T>::n = 3;\n"),
    "another overload that others could see": ("", _OF_FLOAT),
    "a changed overload that others could see": (_OF_FLOAT, _OF_FLOAT.replace("x;", "x + 1;")),
}


def _is_hidden_by_overload(compiler: str, before: str, after: str) -> bool:
    """Whether what a source adds passes beside a `static` overload of the function."""
    lean = f"{KNOWN}template<class T> struct X {{ static int n; }};\n"
    own = f"static inline int f(char x) {BODY}\n{after}int f(int a) {{ return q(a); }}\n"
    texts = ((False, lean.encode()), (True, own.encode())), ((False, lean.encode()), (True, before.encode()))
    return own_definition(
        _backends()[compiler].compile_one(lean + own), {MSVC: "?f@@YAHH@Z", GC: "f__Fi"}[compiler],
        texts[0], allow_tu_local_inline=True, baseline_parts=texts[1],
    ) is None  # fmt: skip


def _overload_plants() -> tuple[Checks, Checks]:
    faults: Checks = {}
    controls: Checks = {}
    for compiler in _backends():
        for what, (before, after) in _BESIDE_OVERLOAD.items():
            faults[f"{compiler}: {what}, beside a new local overload"] = _is_hidden_by_overload(
                compiler, before + _HOLE, after
            )
        controls[f"{compiler}: a new local overload alone"] = _is_hidden_by_overload(compiler, _HOLE, "")
    return faults, controls


def _wave_spec(home: Path, helper: Helper, policy: SourcePolicy = STRICT):
    whole = helper.lean + helper.own
    near = whole.replace("* 3", "* 5").replace("q(*a)", "q(a[1])").replace("q(n)", "q(a)")
    near = near.replace("+ q(t", "- q(t")
    name = symbol_of(msvc().compile_one(whole), helper.function[MSVC])
    return small_spec(home, whole, near, lean=helper.lean, symbol=name, policy=policy)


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


# --- whole units ------------------------------------------------------------------------------

_HOLE = "int f(int a) { return 0; }\n"
_FILLED = "int f(int a) { return turn(a) * 3 + q(a); }\n"
_SECOND = "int second(int a) { return q(a + K) - 2; }\n"
_LONE = "static inline int lone(int x) { return x; }\n"
_OVERLOAD = "static inline int f(float x) { return (int)x; }\n"
_UNIT = (
    f"{INCLUDE}enum {{ K = 9 }};\nint g_seen = 4;\nstatic inline int turn(int x) {{ return x ^ 5; }}\n"
    f"{_LONE}{_OVERLOAD}int first(int a) {{ g_seen = a; return turn(a) * 7 + q(a); }}\n"
    f"{_SECOND}{_HOLE}"
    'int third(int a) { static int n; n += "more"[a]; return first(a) * q(n); }\n'
)
_DONE = _UNIT.replace(_HOLE, _FILLED)
_JOINED = "#define J2(a, b) a##b\n#define J(a, b) J2(a, b)\n"
_ANOTHER = "another function, inlined or not"
_CHANGED = "another function, not as it was before"
_MORE = "the source changes more than its function"
_CLAMP = "static inline float clamp01(float x) { return x < 0 ? 0 : x > 1 ? 1 : x; }\n"
_CLAMPS = "int f(int a) { return (int)clamp01((float)a) * 3 + q(a); }\n"
# What a worker makes of the unit, and why that is refused: first with the object from before, then
# from the texts alone.
UNIT_FAULTS: dict[str, tuple[str, str, str]] = {
    "a new `static inline` helper": (_UNIT.replace(_HOLE, _CLAMP + _CLAMPS), _ANOTHER, _ANOTHER),
    "a new helper in a namespace without a name": (
        _DONE.replace("int f(int a)", f"namespace {{ inline int h(int x) {BODY} }}\nint f(int a)"),
        _ANOTHER, _ANOTHER,
    ),
    "a new member of a class of the source": (
        _DONE.replace("int f(int a)", f"struct W {{ static int h(int x) {BODY} }};\nint f(int a)"),
        _ANOTHER, _ANOTHER,
    ),
    "a new template": (
        _DONE.replace("int f(int a)", f"template<class T> inline T h(T x) {BODY}\nint f(int a)"),
        _ANOTHER, _ANOTHER,
    ),
    "a new overload of the function": (
        _DONE.replace("int f(int a)", "static inline int f(char x) { return x; }\nint f(int a)"),
        _ANOTHER, _ANOTHER,
    ),
    "a new variable": (_DONE.replace("int f(int a)", "int g_new = 3;\nint f(int a)"), "a variable", _MORE),
    "an edited sibling": (_DONE.replace("- 2;", "- 3;"), _CHANGED, _ANOTHER),
    "a sibling that a macro changes": (
        _DONE.replace(_SECOND, f"#define K 8\n{_SECOND}#undef K\n"), _CHANGED, _ANOTHER
    ),
    "a sibling that a macro makes assembler": (
        _DONE.replace(_SECOND, f"{_JOINED}{_SECOND.replace('return', 'J(__as, m) { nop } return')}"),
        "inline assembler", "inline assembler",
    ),
    "an edited helper that no object shows": (
        _DONE.replace(_LONE, _LONE.replace("x;", "x + 1;")), _ANOTHER, _ANOTHER
    ),
    "a sibling that is no longer there": (
        _DONE.replace(_SECOND, ""), "another function no longer", _MORE
    ),
    "another first value of a variable": (
        _DONE.replace("g_seen = 4", "g_seen = 5"), "a variable, not as it was before", _MORE
    ),
}  # fmt: skip
UNIT_CONTROLS = {
    "a function that is filled in": _DONE,
    "the unit as it was": _UNIT,
    # The compilers number such things, so those of the sibling behind it get other names.
    "one with a string and a static variable of its own": _DONE.replace(
        _FILLED, 'int f(int a) { static int n; n += "text"[a]; return turn(n) * 3 + q(a); }\n'
    ),
    "one with a comment and lines between": _DONE.replace("int f(", "// as in the original\n\nint f("),
}


def unit_refusal(
    compiler: str, unit: str, before: str = _UNIT, *, has_object: bool = True,
    policy: SourcePolicy = STRICT, lean: str = KNOWN, symbol: str = "",
) -> str | None:  # fmt: skip
    """Why a compiler's whole unit is refused, that was `before` until its function `f(int)` was
    filled in, or the one with the `symbol` that it then has. Without `has_object` only the texts
    are compared. `lean` is the header that the unit may include or, with a `symbol`, always does."""
    backend = _backends()[compiler]
    sealed = tuple(SealedText.of(*one) for one in {"lean_context.h": lean, **HEADERS}.items())
    name, whole = symbol or {MSVC: "?f@@YAHH@Z", GC: "f__Fi"}[compiler], KNOWN + _HOLE
    if symbol:
        whole, unit, before = lean + unit, INCLUDE + unit, INCLUDE + before
    with short_temp_dir(f"unit {compiler} {has_object} {policy} {lean} {unit} {before}") as folder:
        target = backend.compile_one(whole).slice_symbol(name)
        job = CompileJob(backend.toolchain, backend.flags, "no headers", target, sealed_files=sealed)
        was = aligned_to_compile(before.encode(), unit.encode(), job, folder)
        old = load_object(run_compiler(job, was, folder), "plant")
        new = load_object(run_compiler(job, unit.encode(), folder), "plant")
        return expansion_refusal(
            job, unit.encode(), folder, policy, unit=new, symbol=name,
            baseline_source=before.encode(), baseline_unit=old if has_object else None,
        )  # fmt: skip


def unit_plants() -> tuple[Checks, Checks]:
    faults: Checks = {}
    controls: Checks = {}
    for compiler in _backends():
        for what, (unit, *reasons) in UNIT_FAULTS.items():
            for has_object, reason in zip((True, False), reasons):
                why = unit_refusal(compiler, unit, has_object=has_object)
                if why and reason not in why:
                    raise ValueError(f"{compiler}: {what}: refused for another reason: {why}")
                told = "" if has_object else ", from the texts"
                faults[f"{compiler}: a unit with {what}{told}"] = why is None
        # The function was right before, and calls the overload that the worker changes.
        calls = _UNIT.replace(_HOLE, "int f(int a) { return f(1.5f) + q(a); }\n")
        changed = calls.replace("(int)x;", "(int)x + 7;").replace("f(1.5f)", "f(1.5f) - 7")
        only = calls.replace("(int)x;", "(int)x + 7;")
        for what, unit in (("and its overload", changed), ("by its overload alone", only)):
            faults[f"{compiler}: a function changed {what}"] = unit_refusal(compiler, unit, calls) is None
        for what, unit in UNIT_CONTROLS.items():
            for has_object in (True, False):
                told = "" if has_object else ", from the texts"
                controls[f"{compiler}: {what}{told}"] = (
                    unit_refusal(compiler, unit, has_object=has_object) is None
                )
    return faults, controls


def _checked(home: Path, unit: str, before: str | None) -> str | None:
    """Why the check of a wave refuses a whole unit, whose function is always exact here. The builds
    are read back from the spec of a sandbox, as its `check.py` does it."""
    wanted = unit.replace(INCLUDE, KNOWN)
    spec = small_spec(home, wanted, _UNIT, lean=KNOWN, symbol="?f@@YAHH@Z")
    baseline = None if before is None else before.encode()
    builds = [dataclasses.replace(build, baseline=baseline) for build in spec.sealed_builds()]
    (home / CHECK_SPEC).write_text(spec_text(builds), encoding="utf-8")
    (home / "lean_context.h").write_bytes(KNOWN.encode())
    builds, _ = read_spec(home)
    try:
        found = check_builds(builds, unit.encode())
    except CompileError as error:
        return str(error)
    return None if found.verified else found.detail


def unit_check_plants(folder: Path) -> tuple[Checks, Checks]:
    """The game of a wave holds only zeros, so the function has no constants in these."""
    whole = "int f(int a)"
    helped = _DONE.replace(whole, f"static inline int h(int x) {BODY}\n{whole}")
    units = UNIT_FAULTS | {"a new `static inline` helper": (helped, _ANOTHER, _ANOTHER)}
    faults: Checks = {}
    for number, (what, (unit, reason, _)) in enumerate(units.items()):
        why = _checked(folder / f"f{number}", unit, _UNIT)
        if why and reason not in why and _CHANGED not in why:  # the objects are compared first
            raise ValueError(f"the check: {what}: refused for another reason: {why}")
        faults[f"the check of a unit with {what}"] = why is None
    faults["the check of a unit without its baseline"] = _checked(folder / "n", _DONE, None) is None
    alone = _wave_spec(folder / "k", STATIC_INLINE).builds[0]
    keys = {
        dataclasses.replace(alone, baseline=text).key(b"") for text in (None, b"", b"int a;", b"int b;")
    }
    faults["a verdict that does not say what its baseline was"] = len(keys) < 4
    return faults, {
        f"the check of {what}": _checked(folder / f"c{number}", unit, _UNIT) is None
        for number, (what, unit) in enumerate(UNIT_CONTROLS.items()) if '"text"' not in unit
    }


def inline_plants(folder: Path) -> tuple[Checks, Checks]:
    faults, controls = unit_plants()
    for found in (
        unit_check_plants(folder / "unit"), lock_plants(unit_refusal, tuple(_backends())),
        lock_check_plants(_checked, folder / "lock", _UNIT),
        line_end_plants(unit_refusal, tuple(_backends()), folder / "ends"), _overload_plants(),
        overload_plants(unit_refusal, tuple(_backends())),
        overload_check_plants(_checked, folder / "overload"),
    ):  # fmt: skip
        faults |= found[0]
        controls |= found[1]
    for compiler, backend in _backends().items():
        for what, helper in HELPERS.items():
            if compiler not in helper.compilers:
                continue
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
        if MSVC not in helper.compilers:
            continue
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
    faults["an overload that others could see, for a `static` target"] = _is_left_out_unseen()
    faults["a helper that a typedef declares as `extern \"C\"` first"] = _is_typedef_unseen()
    more_faults, more_controls = _stamp_plants(folder / "stamp")
    return faults | more_faults, controls | more_controls
