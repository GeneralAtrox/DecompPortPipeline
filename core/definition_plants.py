"""Definitions of a source's own that are written so that a reader of names overlooks them, and
functions of a header that share a name with something in the source. Found in the third review of
Phase 4. Every source goes through each installed compiler that takes it.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import NamedTuple

from core.escape_plants import _codewarriors
from core.object_audit import extra_definition
from core.sealed_text import SealedText
from core.source_definitions import own_definition
from core.stamp import short_temp_dir
from core.wave_fixture import run_wave, small_spec, writes
from core.worker_expansion import expansion_refusal
from formats import ObjectUnit, load_object
from matching.doctor_fixtures import msvc
from matching.multi_ver import CompileJob, run_compiler
from matching.variant_compile import CompilerBackend

Checks = dict[str, bool]
_INCLUDE = '#include "lean_context.h"\n'
_LARGE = "".join(f" if (q(r + {n})) r = q(r * {n} + a) - r / (a + {n});" for n in range(1, 40))
_IN = f"int r = a;{_LARGE} return r;"
_BODY = f"{{ {_IN} }}\n"
_ALL = ("MSVC 6.5", "GC 1.2.5", "GC 1.3.2", "GC 2.6")
_NEWER = ("MSVC 6.5", "GC 1.3.2", "GC 2.6")  # GC 1.2.5 puts these callees into the caller


class Form(NamedTuple):
    """A function `use` beside a definition `own`. `header` has what both know of, and `declared`
    stands in for the definition where the game's function is made."""

    header: str
    declared: str
    own: str
    use: str
    compilers: tuple[str, ...] = _NEWER


_KNOWN = "extern int q(int);\n"
_CALLEE = "extern int Callee(int);\n"
_USE = "int f(int a) { return Callee(a) * 3 + a; }\n"
_V = f"{_KNOWN}struct V {{ int n; int m(int a); int m(float a); }};\n"
_USE_V = "int f(int a) { V v; return v.m(a) * 3 + a; }\n"
_X = f"{_KNOWN}template<class T> struct X {{ static int v; }};\nstruct C {{ enum {{ z = 5 }}; }};\n"
_USE_X = "int f(int a) { return q(a) * 3 + X<int>::v; }\n"
_S = f"{_KNOWN}struct S {{ int n; }};\n"
_USE_S = "int f(S& s, int a) { return (s + a) * 3 + a; }\n"
_PLUS = "template<class T> int operator+(S& s, T a)"
_DECOY = "inline int V::m(float a) { return q((int)a); }\n"  # so that a header has the name as well

FAULTS = {
    "a function's name in parentheses": Form(
        _KNOWN, _CALLEE, f"inline int (Callee)(int a) {_BODY}", _USE
    ),
    "a member's name in parentheses": Form(_V, "", f"inline int (V::m)(int a) {_BODY}", _USE_V),
    "a static member behind whose `=` stands another": Form(
        _X, "", "template<class T> int X<T>::v = C::z;\n", _USE_X, _ALL
    ),
    "a static member in parentheses": Form(
        _X, "", "template<class T> int (X<T>::v) = 5;\n", _USE_X, _ALL
    ),
    "a body in digraphs": Form(
        _KNOWN, _CALLEE, f"inline int Callee(int a) <% {_IN} %>\n", _USE, _NEWER[1:]
    ),
    "a template of an operator": Form(_S, f"{_PLUS};\n", f"{_PLUS} {_BODY}", _USE_S, _ALL[1:]),
    "a name in two pairs of parentheses": Form(
        _KNOWN, _CALLEE, f"inline int ((Callee))(int a) {_BODY}", _USE
    ),
    "a whole declarator in parentheses": Form(
        _KNOWN, _CALLEE, f"inline int (Callee(int a)) {_BODY}", _USE
    ),
    "a member by its class's other name, beside a header's overload": Form(
        _V + _DECOY, "", f"typedef V W;\ninline int (W::m)(int a) {_BODY}", _USE_V
    ),
    "a variable with the name of its class's table": Form(
        f"{_KNOWN}struct D {{ int n; int f(int a); }};\n", "",
        'extern "C" { int __vt__1D[2] = { 1, 2 }; }\n', "int D::f(int a) { return q(a) * 3; }\n",
        _ALL[1:],
    ),
}  # fmt: skip

_BASE = "struct B {{ int n; {0}int f(int a) {{ {1} }} }};\nstruct D : B {{ {0}int f(int a); }};\n"
_DERIVED = "int D::f(int a) { return B::f(a) * 3 + a; }\n"
_NEXT = f"{_KNOWN}inline int Next(int a) {_BODY}"
_LOOP = "int f(int a) { int i, n = 0; for (i = a; i < 90; i = Next(i)) { n += q(i); } return n; }\n"
_COUNTS = f"{_KNOWN}inline int Callee(int a) {{ static int n = 3; n += a; {_IN} }}\n"
CONTROLS = {
    "a member that calls its base's, of the same name": Form(
        _KNOWN + _BASE.format("", _IN), "", "", _DERIVED
    ),
    "the same with virtual functions": Form(
        _KNOWN + _BASE.format("virtual ", _IN), "", "", _DERIVED, _ALL
    ),
    "a header's function in the head of a `for`": Form(_NEXT, "", "", _LOOP),
    "a header's function in parentheses": Form(
        f"{_KNOWN}inline int (Callee)(int a) {_BODY}", "", "", _USE
    ),
    "a header's static member": Form(
        f"{_X}template<class T> int (X<T>::v) = C::z;\n", "", "", _USE_X, _ALL
    ),
    "a header's template of an operator": Form(f"{_S}{_PLUS} {_BODY}", "", "", _USE_S, _ALL),
    "a header's function with a static variable": Form(_COUNTS, "", "", _USE, _ALL),
}


def _target(unit: ObjectUnit) -> str:
    """The function `f` that no linker may take from elsewhere."""
    replaceable = {section.index for section in unit.sections if section.is_replaceable}
    (name,) = {
        symbol.name for symbol in unit.symbols
        if symbol.is_function and re.match(r"\??f(?:@|__)", symbol.name)
        and symbol.section_index not in {None, *replaceable} and not symbol.is_weak
    }  # fmt: skip
    return name


def is_accepted(backend: CompilerBackend, form: Form) -> bool:
    """Whether the object of the source counts as that of the function and nothing else."""
    unit = backend.compile_one(form.header + form.declared + form.use)
    target = unit.slice_symbol(_target(unit))
    sealed = (SealedText.of("lean_context.h", form.header),)
    job = CompileJob(backend.toolchain, backend.flags, "no headers", target, sealed_files=sealed)
    source = f"{_INCLUDE}{form.own}{form.use}".encode()
    with short_temp_dir(f"form {job.toolchain.command} {form}") as folder:
        made = load_object(run_compiler(job, source, folder), "plant")
        cut = made.slice_symbol(target.symbol_id)
        if (cut.raw_bytes, _references(cut)) != (target.raw_bytes, _references(target)):
            raise ValueError(f"this source does not make the function:\n{form.own}{form.use}")
        return extra_definition(made, target.symbol_id) is None and expansion_refusal(
            job, source, folder, unit=made, symbol=target.symbol_id
        ) is None  # fmt: skip


def _references(cut) -> list[tuple[int, str | None]]:
    """What the function leads to. A compiler's own labels have another number in each object."""
    return [(s.offset, s.target_name if s.target_kind != "self" else None) for s in cut.relocs]


def _is_unread_accepted() -> bool:
    """Whether a function passes that the text seems not to define, as if it could not be read."""
    unit = msvc().compile_one(f"{_KNOWN}inline int Callee(int a) {_BODY}{_USE}")
    parts = [(False, _KNOWN.encode()), (True, (_CALLEE + _USE).encode())]
    return own_definition(unit, _target(unit), parts) is None


def form_plants(folder: Path) -> tuple[Checks, Checks]:
    backends = {"MSVC 6.5": msvc(), **_codewarriors()}
    found: list[Checks] = []
    for number, forms in enumerate((FAULTS, CONTROLS)):
        checks: Checks = {}
        for index, (what, form) in enumerate(forms.items()):
            for compiler in form.compilers:
                if compiler in backends:
                    checks[f"{compiler}: {what}"] = is_accepted(backends[compiler], form)
            if "MSVC 6.5" in form.compilers:
                home = folder / f"{number}{index}"
                wanted = form.header + form.declared + form.use
                near = wanted.replace("* 3", "* 5").replace("n += q(i)", "n -= q(i)")
                name = _target(msvc().compile_one(wanted))
                spec = small_spec(home, wanted, near, lean=form.header, symbol=name)
                source = f"{_INCLUDE}{form.own}{form.use}"
                checks[f"{what}, in a wave"] = run_wave(home, spec, writes(source)).is_accepted
        found.append(checks)
    faults, controls = found
    faults["a function that no text defines"] = _is_unread_accepted()
    return faults, controls
