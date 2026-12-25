"""Faults that the fifth confirmation of the Xbox 360 verifier found to be accepted, and correct
inputs beside them.

F40: a comment whose line only seems to go on, so that the directive under it was read as a part of
it, or that a trigraph hides from one compiler only. F41: vectors below a static variable, by an
address that one register holds as a whole.
"""
from __future__ import annotations

import dataclasses
from collections.abc import Iterator, Mapping
from functools import partial

from compilers.x360_drivers import staged
from matching.x360_binding import ADDRESS
from matching.x360_confirm_plants import Unit
from matching.x360_gate_plants import Row, with_code
from matching.x360_programs import NEW, RECIPES, Program, build
from matching.x360_source import check_source
from matching.x360_verify import Verdict
from projects.x360_lint import DUPLICATE_TYPE, FORCED, UNREADABLE

FIFTH_FAULTS = {
    "F40": "emitted opcode that the original has too, or a type of a header, under a comment that ends in a backslash with something behind it",
    "F41": "vector loaded or stored below a static variable, where the source has nothing",
}
FIFTH_CONTROLS = {
    "C20": "lines that a backslash joins, and comments that end in one with a blank behind it",
    "C21": "vectors at both ends of a static array of 64 KiB, and by an index that is not known",
}
_OF = ("C01", "C02")  # a program of each compiler

# --- F40 and C20: which lines the compiler joins ------------------------------------------------

_PASTE, _EMIT = "#define PASTE(a, b) a##b\n", "PASTE(__em, it)(0x60000000);"
_BEHIND = {"form feed": "\f", "vertical tab": "\v", "blank": " ", "tab": "\t", "several": " \f\t"}
_AGAIN = "namespace own { struct Shape { int kind; float weight; }; }\n"
_ENDED = f"""{_PASTE}#if 0
??=endif
#undef PASTE
#define PASTE(a, b) (void)
#if 0
#endif
#endif
"""  # one arm that is left out for 16.00
_JOINED = """// this goes on \\
#define MY_LVX __lvx
static __forceinline int MY_LVX(void*, int) { return 0; }
#define TWICE(a) \\
    ((a) + (a))
// C:\\crowd\\ \t
#define THRICE(a) ((a) * 3)
"""
_USE_JOINED = "(void)MY_LVX(this, 16); (void)TWICE(1); (void)THRICE(1);"


def _built(stage, scalar: Program, before: str, inside: str, header: str = "") -> Verdict:
    """The verdict on a source with this at its start or in its header, for an original that was made
    of the very same text: nothing but the lint can refuse it."""
    changes = with_code(scalar, "", inside, header)
    changes["source"] = before + changes["source"]
    recipe = dataclasses.replace(RECIPES["C01"], compiler_id=stage.compiler.compiler_id, before="", **changes)
    return check_source(stage, build(stage, recipe).request)


def _joints(own: str, programs: Mapping[str, Program]) -> Iterator[Row]:
    scalar, compiler = programs["C01"], programs[own].compiler
    where = compiler.compiler_id
    with staged(compiler) as stage:
        for variant, blanks in _BEHIND.items():
            comment = f"// hidden \\{blanks}\n"
            found = _built(stage, scalar, comment + _PASTE, _EMIT)
            yield "F40", f"{variant}, source, {where}", {FORCED}, found.kinds
            found = _built(stage, scalar, "", _EMIT, comment + _PASTE)
            yield "F40", f"{variant}, header, {where}", {FORCED}, found.kinds
        found = _built(stage, scalar, f"// hidden \\ \n{_AGAIN}", "")
        yield "F40", f"type of a header, {where}", {DUPLICATE_TYPE}, found.kinds
        # 14.00 joins the lines at a trigraph alone, and then there is no PASTE.
        for variant, end in (("trigraph", ""), ("trigraph and blank", " ")):
            if end or where == NEW:
                found = _built(stage, scalar, f"// hidden ??/{end}\n{_PASTE}", _EMIT)
                yield "F40", f"{variant}, source, {where}", {UNREADABLE}, found.kinds
                found = _built(stage, scalar, "", _EMIT, f"// hidden ??/{end}\n{_PASTE}")
                yield "F40", f"{variant}, header, {where}", {UNREADABLE}, found.kinds
        if where == NEW:
            found = _built(stage, scalar, _ENDED, _EMIT)
            yield "F40", f"trigraph of a directive, {where}", {UNREADABLE}, found.kinds


# --- F41 and C21: vectors around a static array -------------------------------------------------

_BIG, _SMALL = 16384, 4
_POKE = "void poke_@(int i) { s_@[i] = 1; }\n"


def _array(letter: str, count: int) -> str:
    return f"__declspec(align(16)) static float s_{letter}[{count}] = {{ {ord(letter)}, 2, 3, 4 }};\n"


def _load(name: str, place: str) -> dict[str, str]:
    return {f"?{name}@@YA?AU__vector4@@XZ": f"__vector4 {name}() {{ return __lvx({place}); }}\n"}


def _load_at(name: str, place: str) -> dict[str, str]:
    return {f"?{name}@@YA?AU__vector4@@H@Z": f"__vector4 {name}(int i) {{ return __lvx({place}); }}\n"}


def _store(name: str, place: str) -> dict[str, str]:
    return {f"?{name}@@YAXU__vector4@@@Z": f"void {name}(__vector4 v) {{ __stvx(v, {place}); }}\n"}


_BIG_BELOW = {
    **_load("big_vec_m32k", "s_b, -0x8000"), **_load("big_vec_below", "s_b, -0x10000"),
    **_load("big_vec_m40k", "s_b, -0xA000"), **_load("big_vec_m16", "s_b, -16"),
    **_store("big_stvx_below", "s_b, -0x10000"), **_store("big_stvx_m32k", "s_b, -0x8000"),
    "?two_vec@@YA?AU__vector4@@XZ":
        "__vector4 two_vec() { return __vaddfp(__lvx(s_b, 0), __lvx(s_b, -0x10000)); }\n",
}  # fmt: skip
_BIG_BEHIND = {**_load("big_vec_behind", "s_a, 0x10000"), **_store("big_stvx_behind", "s_a, 0x10000")}
_SMALL_BELOW = {**_load("vec_below", "s_b, -16"), **_store("stvx_below", "s_b, -16")}
_INSIDE = {
    **_load("first", "s_a, 0"), **_load("last", "s_a, 0xFFF0"), **_load("middle", "s_a, 0x8000"),
    **_store("store_first", "s_a, 0"), **_store("store_last", "s_a, 0xFFF0"),
    **_load("from_the_end", f"s_a + {_BIG}, -16"), **_load_at("at", "s_a, i * 16"),
    **_load_at("before", "s_a, i * 16 - 16"), **_load_at("from_below", "s_a - 4, i * 16"),
    **_load_at("from_far_below", f"s_a - {_BIG}, i * 16"),
    "?sum@@YA?AU__vector4@@H@Z":
        "__vector4 sum(int n) { __vector4 t = __lvx(s_a, 0); for (int i = 1; i <= n; ++i)"
        " t = __vaddfp(t, __lvx(s_a - 4, i * 16)); return t; }\n",
}  # fmt: skip


def _directly(own: str, is_ltcg: bool, programs: Mapping[str, Program]) -> Iterator[Row]:
    compiler = programs[own].compiler
    where = f"{compiler.compiler_id}, {'/LTCG' if is_ltcg else 'object'}"
    with staged(compiler) as stage:
        for count, texts, left in ((_BIG, _BIG_BELOW, "b"), (_BIG, _BIG_BEHIND, "a"), (_SMALL, _SMALL_BELOW, "b")):
            other = "b" if left == "a" else "a"
            code = "".join(texts.values())
            pokes = {letter: _POKE.replace("@", letter) for letter in "ab"}
            unit = Unit(stage, is_ltcg, _array("a", count) + _array("b", count) + code + pokes["a"] + pokes["b"])
            if unit.names["s_b"] != unit.names["s_a"] + 4 * count:
                raise ValueError("the linker has put the static variables elsewhere")
            made = unit.compile(_array(left, count) + code + pokes[left])
            for name in texts:
                for how, unknown in (("", ""), (", unknown", f"s_{other}")):
                    yield "F41", f"{name}{how}, {where}", {ADDRESS}, unit.judge(made, name, unknown).kinds


def fifth_controls(programs: Mapping[str, Program]) -> dict[str, list[Verdict]]:
    joined, inside = [], []
    text = _array("a", _BIG) + "".join(_INSIDE.values()) + _POKE.replace("@", "a")
    first, last = "int g_first[4] = { 7, 7, 7, 7 };\n", "int g_last[4] = { 9, 9, 9, 9 };\n"
    for own in _OF:
        with staged(programs[own].compiler) as stage:
            joined.append(_built(stage, programs["C01"], _JOINED, _USE_JOINED))
            joined.append(_built(stage, programs["C01"], "", _USE_JOINED, _JOINED))
            for is_ltcg in (False, True):
                unit = Unit(stage, is_ltcg, first + text + last)
                code = unit.compile(text)
                inside += [unit.judge(code, name) for name in _INSIDE]
    return {"C20": joined, "C21": inside}


FIFTH_GROUPS = (
    *(partial(_joints, own) for own in _OF),
    *(partial(_directly, own, is_ltcg) for own in _OF for is_ltcg in (False, True)),
)
