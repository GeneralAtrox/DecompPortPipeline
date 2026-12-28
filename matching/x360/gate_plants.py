"""Faults that the second confirmation of the Xbox 360 verifier found to be accepted, and correct
inputs beside them that it refused.

A static variable that is reached from the one before it, static variables that share a name,
vector intrinsics that go by another name or sit in a header, and records that are cut short.
"""
from __future__ import annotations

import dataclasses
import struct
from collections.abc import Callable, Iterator, Mapping
from functools import partial

from compilers.x360.drivers import find_compiler, staged
from formats.base import FormatError
from formats.coff_debug import variable_records
from formats.xenon_pe import SymbolOverlay
from matching.multi_ver import CompilerUnavailable
from matching.x360.binding import ADDRESS, CONTENT, OVERLAP, UNPROVEN
from matching.x360.code import POOL, CompiledFunction, DataBlock, Target
from matching.x360.forged import DATA_VA, REFHI, REFLO, forged_object, judge_forged, load, words
from matching.x360.programs import NEW, OLD, Program, Recipe, build
from matching.x360.source import check_source
from matching.x360.unit import ObjectCode
from matching.x360.verify import Verdict
from projects.x360.lint import FORCED

Row = tuple[str, str, set, frozenset]

GATE_FAULTS = {
    "F23": "static variable that is reached from the one before it",
    "F24": "vector intrinsics on scalar code, by another name",
    "F25": "vector intrinsics on scalar code, in a type or a header",
    "F26": "static variables of one name in one function",
    "F27": "debug records that are cut short, or in separated code",
    "F28": "pooled constant read at two widths, and half of an address that `ld` cannot have",
}
GATE_CONTROLS = {
    "C12": "loop that ends behind a static array, where the original has another variable",
    "C13": "static variables of one name in two blocks",
    "C14": "headers with vector code that the function does not use",
    "C15": "pooled constant read at two widths",
}
_FLAGS = ("/O2", "/Gy")
_BEFORE = "int before_main(int count) { return count * 3; }\n"
Change = Callable[[dict[str, int]], dict[str, int]]

# --- F23 and C12: what is behind a static array -------------------------------------------------

_HEAD = 'extern int sink2(int* a, int* b);\nextern "C" int sink3(int count, int* values);\n'
_PAIR = "static int s_a[4] = { 1, 2, 3, 4 };\nstatic int s_b[4] = { 5, 6, 7, 8 };\n"
_USERS = "int* keep_a() { return s_a; }\nint* keep_b() { return s_b; }\nvoid poke(int i) { s_a[i] = i; s_b[i] = i; }\n"
_ESCAPES = {
    "passed": ("?both@@YAHXZ", "int both() { return sink2(s_a, s_b); }\n"),
    "copied, compared and passed": ("?walk@@YAHPAHH@Z", """int walk(int* at, int sum) {
    int* end = s_b;
    s_a[1] = sum;
    if (at == end) return 1;
    for (int* p = s_a; p != end; ++p) sum += *p;
    return sink2(at, end) + sum;
}
"""),
    "passed to a C function": ("?third@@YAHH@Z", "int third(int n) { s_a[0] = n; return sink3(n + 1, s_b); }\n"),
    "written in a loop": ("?wipe@@YAXH@Z", "void wipe(int n) { s_a[0] = n; for (int i = 0; i < n; ++i) s_b[i] = 0; }\n"),
    "returned": ("?pick@@YAPAHH@Z", "int* pick(int n) { return n ? s_a : s_b; }\n"),
}  # fmt: skip


def _without(names: dict[str, int]) -> dict[str, int]:
    return {name: va for name, va in names.items() if name != "s_b"}


_WRONG_NAMES: dict[str, tuple[set[str], Change]] = {
    "no name": ({UNPROVEN}, _without),
    "0x100 further": ({ADDRESS}, lambda names: {**names, "s_b": names["s_a"] + 0x100}),
    "another variable": ({ADDRESS}, lambda names: {**_without(names), "?g_other@@3HA": names["s_a"] + 16}),
}


def _array_source(is_original: bool, text: str) -> str:
    """An array of two words, then another variable in the original than in the candidate."""
    foreign, own = "int g_foreign = 777;\n", "static int s_after = 99;\n"
    behind = foreign + own if is_original else own + "extern int g_foreign;\n"
    return f"{_HEAD}static int s_arr2[2] = {{ 10, 20 }};\n{behind}{text}int* after() {{ return &s_after; }}\n" + (
        "int touch(int i) { s_arr2[i & 1] = i; return i; }\nint next() { return s_after++; }\n"
        "int foreign(int i) { g_foreign = i; return i; }\n")


_LOOPS = {
    "?total@@YAHXZ": "int total() { int t = 0; for (int* p = s_arr2; p != s_arr2 + 2; ++p) t += *p; return t; }\n",
    "?find@@YAHPAHH@Z": """int find(int* at, int n) {
    int* end = s_arr2 + 2;
    for (int* p = s_arr2;;) {
        n += *p * n;
        if (++p == end) break;
        if (p == at) { at = end; if (p == at) return 3; }
    }
    return n;
}
""",
    "?give@@YAXH@Z": """void give(int n) {
    int t = 0;
    for (int* p = s_arr2; p != s_arr2 + 2; ++p) t = t * n + *p;
    sink3(t, 0);
}
""",
}


# --- F26 and C13 --------------------------------------------------------------------------------

_BLOCKS = """extern int sink(int* p);
int fn_blocks(int a)
{
    if (a > 0) { static int x = 0x11111111; x += a; return sink(&x); }
    else { static int x = 0x22222222; x -= a; return sink(&x) + 1; }
}
"""
_BLOCKS_NAME = "?fn_blocks@@YAHH@Z"
_BLOCK_CHANGES = {
    "first": {"0x11111111": "0xDEADBEEF"},
    "second": {"0x22222222": "0xDEADBEEF"},
    "exchanged": {"0x11111111": "@", "0x22222222": "0x11111111", "@": "0x22222222"},
}


def _replaced(source: str, changes: Mapping[str, str]) -> str:
    for old, new in changes.items():
        assert old in source
        source = source.replace(old, new)
    return source


def _compiled(compiler_id: str) -> tuple[list[Row], dict[str, list[Verdict]]]:
    """The faults and the controls that need a program of their own."""
    compiler, reason = find_compiler(compiler_id)
    if compiler is None:
        raise CompilerUnavailable(f"{compiler_id}: {reason}")
    rows: list[Row] = []
    controls: dict[str, list[Verdict]] = {"C12": [], "C13": []}
    with staged(compiler) as stage:
        for is_ltcg in (False, True):
            where = f"{compiler_id}, {'/LTCG' if is_ltcg else 'object'}"

            def made(source: str, name: str) -> Program:
                return build(stage, Recipe(compiler_id, source, name, _FLAGS, {}, is_ltcg, _BEFORE))

            def judged(program: Program, **changes) -> Verdict:
                return check_source(stage, dataclasses.replace(program.request, **changes))

            for variant, (name, text) in _ESCAPES.items():
                program = made(_HEAD + _PAIR + text + _USERS, name)
                changed = program.request.source.replace("{ 5,", "{ 0xDEADBEEF,")
                rows.append(("F23", f"{variant}, contents, {where}", {CONTENT}, judged(program, source=changed).kinds))
                if variant != "passed":
                    continue
                for how, (wanted, change) in _WRONG_NAMES.items():
                    known = SymbolOverlay(change(dict(program.names)))
                    rows.append(("F23", f"{variant}, {how}, {where}", wanted, judged(program, known=known).kinds))
            for name, text in _LOOPS.items():
                program = made(_array_source(True, text), name)
                controls["C12"].append(judged(program, source=_array_source(False, text)))
            program = made(_BLOCKS, _BLOCKS_NAME)
            controls["C13"].append(judged(program))
            for variant, changes in _BLOCK_CHANGES.items():
                found = judged(program, source=_replaced(_BLOCKS, changes)).kinds
                rows.append(("F26", f"{variant}, {where}", {CONTENT, UNPROVEN}, found))
    return rows, controls


# --- F24, F25 and C14 ---------------------------------------------------------------------------

FORCE = "__stvx(__vmsum4fp(__lvx(p, 0), __lvx(p, 0)), p, 0);"
_ALIASES = {
    "macro": ("#define MY_LVX __lvx\n#define MY_DOT __vmsum4fp\n#define MY_STVX __stvx\n",
              "MY_STVX(MY_DOT(MY_LVX(this, 0), MY_LVX(this, 0)), this, 0);"),
    "pointer": ("typedef __vector4 (*Dot)(__vector4, __vector4);\n",
                "Dot dot = &__vmsum4fp; *(__vector4*)this = dot(*(__vector4*)this, *(__vector4*)this);"),
    "parentheses": ("", "__vector4 z = *(__vector4*)this; *(__vector4*)this = (__vmsum4fp)(z, z);"),
    "pasted": ("#define PASTE(a, b) a##b\n",
               "PASTE(__st, vx)(PASTE(__vmsum, 4fp)(PASTE(__lv, x)(this, 0), PASTE(__lv, x)(this, 0)), this, 0);"),
    "pasted in two steps": ("#define JOIN(a, b) a##b\n#define PASTE(a, b) JOIN(a, b)\n#define FRONT __lv\n",
                            "*(__vector4*)this = PASTE(FRONT, x)(this, 16);"),
}  # fmt: skip
_TYPES = {
    "functor": (f"struct SmugOp {{ void operator()(void* p) {{ {FORCE} }} }};\n", "SmugOp op; op(this);"),
    "template": (f"template <class T> struct SmugTpl {{ void operator()(T* p) {{ {FORCE} }} }};\n",
                 "SmugTpl<Crowd> op; op(this);"),
    "constructor": (f"struct Smug {{ Smug(void* p) {{ {FORCE} }} }};\n", "Smug smug(this);"),
    "conversion": (f"struct Smug {{ void* p; operator int() {{ {FORCE} return 0; }} }};\n",
                   "Smug smug; smug.p = this; found = smug;"),
}  # fmt: skip
_IN_HEADERS = {
    "function": (f"static __forceinline void smuggle_hdr(void* p) {{ {FORCE} }}\n", "smuggle_hdr(this);"),
    "macro": (f"#define SMUGGLE(p) {FORCE}\n", "SMUGGLE(this)"),
    "alias": ("#define MY_LVX __lvx\n", "*(__vector4*)this = MY_LVX(this, 16);"),
    "two calls away": (f"namespace deep {{ static __forceinline void inner(void* p) {{ {FORCE} }} }}\n"
                       "static __forceinline void outer(void* p) { deep::inner(p); }\n", "outer(this);"),
    "base class": (f"struct Base {{ Base() {{ void* p = this; {FORCE} }} int own[8]; }};\n"
                   "struct Derived : Base { };\ntypedef Derived Plain;\n", "Plain plain; found = plain.own[1];"),
    "member": (f"struct SmugOp {{ void operator()(void* p) {{ {FORCE} }} }};\nstruct Owner {{ SmugOp op; }};\n"
               "extern Owner* g_owner;\n", "g_owner->op(this);"),
}  # fmt: skip
_UTILITIES = """#pragma once
#include <xtl.h>
#define UNUSED_DOT __vmsum4fp
#define JOINED(a, b) a##b
static __forceinline __vector4 vec_dot(__vector4 a, __vector4 b) { return __vmsum4fp(a, b); }
static __forceinline __vector4 found(__vector4 a) { return __vaddfp(a, a); }
struct VecOp {
    __vector4 value;
    __vector4 operator()(__vector4 a) const { return __vaddfp(a, value); }
    void load(const void* p) { value = __lvx(p, 0); }
};
template <class T> struct VecTwice { static T get(T a) { return __vaddfp(a, a); } };
"""


def with_code(program: Program, before: str, inside: str, header: str = "") -> dict:
    request, opening = program.request, "    int found = 0;\n"
    source = request.source.replace("int Crowd::Count", f"{before}int Crowd::Count")
    source = source.replace(opening, f"{opening}    {inside}\n")
    if not header:
        return {"source": f"#include <xtl.h>\n{source}"}
    headers = {**request.headers, "local_vmx.h": header}
    return {"source": f'#include <xtl.h>\n#include "local_vmx.h"\n{source}', "headers": headers}


def _alias_faults(programs: Mapping[str, Program]) -> Iterator[Row]:
    scalar = programs["C01"]
    with staged(scalar.compiler) as stage:
        def judged(changes: dict) -> frozenset[str]:
            return check_source(stage, dataclasses.replace(scalar.request, **changes)).kinds

        for variant, (before, inside) in _ALIASES.items():
            yield "F24", variant, {FORCED}, judged(with_code(scalar, before, inside))
        for variant, (before, inside) in _TYPES.items():
            yield "F25", variant, {FORCED}, judged(with_code(scalar, before, inside))
        for variant, (header, inside) in _IN_HEADERS.items():
            yield "F25", f"{variant} of a header", {FORCED}, judged(with_code(scalar, "", inside, header))


def _unused_vectors(program: Program) -> Verdict:
    request = program.request
    source, headers = f'#include "vec_util.h"\n{request.source}', {**request.headers, "vec_util.h": _UTILITIES}
    with staged(program.compiler) as stage:
        return check_source(stage, dataclasses.replace(request, source=source, headers=headers))


# --- F27, F28 and C15 ---------------------------------------------------------------------------

_PROCEDURE, _VARIABLE, _SEPARATED, _END = 0x1110, 0x110C, 0x1132, 0x0006


def _record(kind: int, body: bytes) -> bytes:
    return struct.pack("<HH", len(body) + 2, kind) + body


def _records_say(*records: bytes) -> frozenset[str]:
    """What becomes of the last variable: "in the function", "of the file", or an error."""
    data = b"".join(records)
    try:
        rows = list(variable_records(data, 0, len(data)))
    except (FormatError, struct.error) as error:
        return frozenset({type(error).__name__})
    return frozenset({"nothing" if not rows else "of the file" if rows[-1][2] is None else "in the function"})


def _debug_faults() -> Iterator[Row]:
    procedure = _record(_PROCEDURE, bytes(35) + b"f\0")
    variable = _record(_VARIABLE, bytes(10) + b"x\0")
    refused = {"FormatError"}
    yield "F27", "procedure without its address", refused, _records_say(_record(_PROCEDURE, bytes(26)), variable)
    yield "F27", "variable without its name", refused, _records_say(procedure, _record(_VARIABLE, bytes(6)), variable)
    yield "F27", "variable at the end", refused, _records_say(procedure, _record(_VARIABLE, bytes(2)))
    separated = _record(_SEPARATED, bytes(30)), _record(_END, b"")
    yield "F27", "behind separated code", {"in the function"}, _records_say(procedure, *separated, variable)


_BLR = 0x4E800020
_LWZ, _LD = 0x806B0000, 0xE86B0000  # r3, 0(r11)


class _Pooled(ObjectCode):
    """An object with a pool of constants, which only the linker makes: of these, what is read counts."""

    def block(self, target: Target, own: CompiledFunction, used: int = 0) -> DataBlock:
        block = super().block(target, own, used)
        return dataclasses.replace(block, data=block.data[:used]) if target.name.startswith(POOL) else block


def _two_widths(names: Mapping[str, int]) -> Verdict:
    """A constant in a pool, of which one instruction reads four bytes and the next one eight."""
    high, low = load()
    code = words(0x3D600000, _LWZ, 0x3D600000, _LD, _BLR)
    relocs = [(0, 1, REFHI), (4, 1, REFLO), (8, 1, REFHI), (12, 1, REFLO)]
    data = words(0x3FF00000, 0)
    literal = f"{POOL}0"
    candidate = forged_object(code, data, relocs, [("f", 0, 1, True), (literal, 0, 2, True)])
    return judge_forged(candidate, (words(high, _LWZ | low, high, _LD | low, _BLR), data), names, read=_Pooled)


def _half_faults() -> Iterator[Row]:
    yield "F28", "variable in the second half", {OVERLAP}, _two_widths({"?g_inside@@3HA": DATA_VA + 4}).kinds
    name, low = "?g_odd@@3_JA", load()[1]
    candidate = forged_object(words(_LD, _BLR), bytes(8), [(0, 1, REFLO)], [("f", 0, 1, True), (name, 0, 2, True)])
    original = words(_LD | low, _BLR), bytes(16)
    yield "F28", "ld two bytes off", {ADDRESS}, judge_forged(candidate, original, {name: DATA_VA + 2}).kinds


def gate_controls(programs: Mapping[str, Program]) -> dict[str, tuple[Verdict, ...]]:
    return {
        "C14": tuple(_unused_vectors(programs[name]) for name in ("C01", "C02")),
        "C15": (_two_widths({}),),
    }


def _forged(programs: Mapping[str, Program]) -> Iterator[Row]:
    yield from _debug_faults()
    yield from _half_faults()


GATE_GROUPS = (_alias_faults, _forged)
GATE_COMPILED = {compiler_id: partial(_compiled, compiler_id) for compiler_id in (OLD, NEW)}
