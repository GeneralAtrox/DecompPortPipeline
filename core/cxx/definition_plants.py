"""Definitions of a source's own that are written so that a reader of names overlooks them, and
functions of a header that share a name with something in the source. Found in the third and fourth
reviews of Phase 4. Every source goes through each installed compiler that takes it.
"""
from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path
from typing import NamedTuple

from core.worker.escape_plants import _codewarriors
from core.cxx.inline_plants import inline_plants
from core.worker.object_audit import extra_definition
from core.worker.sealed_text import SealedText
from core.cxx.source_definitions import own_definition
from core.stamp import short_temp_dir
from core.wave.wave_fixture import run_wave, small_spec, writes
from core.worker.expansion import expansion_refusal
from core.worker.policy import policy_refusal
from formats import ObjectUnit, load_object
from matching.doctor.doctor_fixtures import msvc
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
    stands in for the definition where the game's function is made. `ahead` stands before the
    include of the header."""

    header: str
    declared: str
    own: str
    use: str
    compilers: tuple[str, ...] = _NEWER
    ahead: str = ""

    @property
    def source(self) -> str:
        return f"{self.ahead}{_INCLUDE}{self.own}{self.use}"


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
_T = (
    f"{_KNOWN}struct V {{ typedef int T; int n; T m(int a); T m(float a); T operator=(int a);"
    f" T operator=(float a); }};\n{_DECOY}"
)
_ASSIGN = "int f(int a) { V v; return (v = a) * 3 + a; }\n"
_RESULT = "{ S s; s.n = q((int)a); return s; }\n"
_S_CALLEE = f"{_S}inline S Callee(float a) {_RESULT}"
_USE_S_CALLEE = "int f(int a) { return Callee(a).n * 3 + a; }\n"
_GET = f"{_KNOWN}enum {{ A = 1 }};\ntemplate<int N> inline int Get(int a) {{ return q(a) + N; }}\n"
_USE_2 = _USE.replace("Callee", "Callee2")


def _get(written: str, value: int) -> Form:
    """An instance of the header's template that the source writes itself."""
    return Form(
        _GET, f"template<> int Get<{value}>(int a);\n",
        f"template<> inline int Get<{written}>(int a) {_BODY}",
        _USE.replace("Callee", f"Get<{value}>"),
    )  # fmt: skip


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
    "a whole member in parentheses behind a type of its class": Form(
        _T, "", f"inline V::T (V::m(int a)) {_BODY}", _USE_V
    ),
    "a whole assignment from another type in parentheses": Form(
        _T, "", f"inline V::T (V::operator=(int a)) {_BODY}", _ASSIGN
    ),
    "a whole declarator in parentheses behind `struct S`": Form(
        _S_CALLEE, "extern S Callee(int a);\n",
        f"inline struct S (Callee(int a)) {_BODY.replace('return r;', 'S s; s.n = r; return s;')}",
        _USE_S_CALLEE,
    ),
    "a template's argument with `<=`": _get("1<=2", 1),
    "a template's argument with `>=`": _get("2>=1", 1),
    "a template's argument with `<`": _get("1<2", 1),
    "a template's argument with `<` behind a name": _get("A<2", 1),
    "a template's argument with `>>`": _get("4>>1", 2),
    "a template's argument that looks like a template": _get("1<8>>A<2", 1),
    "a header's function renamed by a macro": Form(
        f"{_KNOWN}inline int Next(int a) {_BODY}", "extern int Callee2(int);\n", "", _USE_2,
        ahead="#define Next Callee2\n",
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
    "a header's function ahead of a bare block": Form(
        _NEXT, "", "",
        "int f(int a) { q(Next(a)); { int b = q(a * 3); a += q(b * 3) * 3; } return a * 3; }\n",
    ),
    "a header's function ahead of an array": Form(
        _NEXT, "", "",
        "int f(int a) { int b(Next(a)), c(a < b), d[2] = { 1, 2 };"
        " return q(d[a] * 3) * 3 + q(b * 3) * 3 + q(c * 3) * 3; }\n",
    ),
    "a header's function in a source with templates": Form(
        f"{_NEXT}template<class T, int N> struct X {{ T t; int m(int a); }};\n", "",
        "template<> int X<X<int, 2> , (1 < 2)>::m(int a);\n",
        "int f(int a) { X<X<int, 2>, 1> x; return x.m(Next(a)) * 3 + a; }\n",
    ),
    "numbers in macros ahead of a header": Form(
        _NEXT, "", "", "int f(int a) { return Next(a) * 3 + a; }\n",
        ahead="#define FLAG\n#define SIZE 0x1F\n#define LOW (-3)\n",
    ),
}  # fmt: skip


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
    source = form.source.encode()
    with short_temp_dir(f"form {job.toolchain.command} {form}") as folder:
        made = load_object(run_compiler(job, source, folder), "plant")
        cut = made.slice_symbol(target.symbol_id)
        if (cut.raw_bytes, _references(cut)) != (target.raw_bytes, _references(target)):
            raise ValueError(f"this source does not make the function:\n{form.own}{form.use}")
        return (
            policy_refusal(source) is None
            and extra_definition(made, target.symbol_id) is None
            and expansion_refusal(job, source, folder, unit=made, symbol=target.symbol_id) is None
        )


def _references(cut) -> list[tuple[int, str | None]]:
    """What the function leads to. A compiler's own labels have another number in each object."""
    return [(s.offset, s.target_name if s.target_kind != "self" else None) for s in cut.relocs]


def _is_unread_accepted() -> bool:
    """Whether a function passes that the text seems not to define, as if it could not be read."""
    unit = msvc().compile_one(f"{_KNOWN}inline int Callee(int a) {_BODY}{_USE}")
    parts = [(False, _KNOWN.encode()), (True, (_CALLEE + _USE).encode())]
    return own_definition(unit, _target(unit), parts) is None


def _is_unread_assignment_accepted() -> bool:
    """The same of `operator=(int)`, which no compiler makes by itself."""
    text = f"{_KNOWN}struct V {{ int n; int operator=(int a); }};\n"
    unit = msvc().compile_one(f"{text}inline int V::operator=(int a) {_BODY}{_ASSIGN}")
    parts = [(False, text.encode()), (True, _ASSIGN.encode())]
    return own_definition(unit, _target(unit), parts) is None


_LARGE_CLASS = "{ M m; int k[40]; }"  # M's assignment is not that of its bytes
_COPIES = "int f(void* p, int a) {{ {1} {0}* v = ({0}*)p; v[0] = v[1]; return a; }}\n"
_COPIED = {
    "a class": (f"struct V {_LARGE_CLASS};\n", "V", ""),
    "a class template": (f"template<class T> struct V {_LARGE_CLASS};\n", "V<int>", ""),
    "a class of the same name in a namespace": (
        f"namespace N {{ struct N {_LARGE_CLASS}; }}\n", "N::N", ""
    ),
    "a class without a namespace's name": (f"namespace {{ struct V {_LARGE_CLASS}; }}\n", "V", ""),
    "a class inside the function": ("", "V", f"struct V {_LARGE_CLASS};"),
}  # fmt: skip


def _made_assignments() -> Checks:
    """Whether the assignment that MSVC makes for a class is let through, though no text has it."""
    backend = msvc()
    backend = replace(backend, flags=tuple(f.replace("/Ob1", "/Ob0") for f in backend.flags))
    checks: Checks = {}
    for what, (classes, name, local) in _COPIED.items():
        header = f"struct M {{ M& operator=(const M&); int n; }};\n{classes}"
        use = _COPIES.format(name, local)
        unit = backend.compile_one(header + use)
        is_made = any(s.name.startswith("??4") and s.section_index for s in unit.symbols)
        parts = [(False, header.encode()), (True, use.encode())]
        checks[f"the assignment made for {what}"] = (
            is_made and own_definition(unit, _target(unit), parts) is None
        )
    return checks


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
                checks[f"{what}, in a wave"] = run_wave(home, spec, writes(form.source)).is_accepted
        found.append(checks)
    faults, controls = found
    faults["a function that no text defines"] = _is_unread_accepted()
    faults["an assignment from a number that no text defines"] = _is_unread_assignment_accepted()
    controls.update(_made_assignments())
    more_faults, more_controls = inline_plants(folder / "inline")
    return faults | more_faults, controls | more_controls
