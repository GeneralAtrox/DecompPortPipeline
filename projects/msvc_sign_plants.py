"""Wrong functions of which a proof forgets how few numbers an index can be: what a shift with a sign, a mask or a
division leaves, a field of bits, a `char` or a `short`, or how far a loop moves an address of which a mask tells
something else as well. Beside them right functions that come as close as they may.

The programs are linked as those of `msvc_alias_plants`. Nothing runs them.
"""
from __future__ import annotations

from pathlib import Path

from projects.msvc_alias_plants import LONG, Cases, changed, joined, started, verifies
from projects.msvc_compile import MsvcUnitCompiler
from projects.msvc_fixture import build_project
from projects.msvc_layout import read_layout

_SHIFTS = (30, 29, 28, 24, 20, 16)  # by so many bits


def _functions(bodies: dict[str, str]) -> str:
    return "".join(f"int {name}(int v) {{ {body} }}\n" for name, body in bodies.items())


def _of_shift(by: int) -> dict[str, tuple[str, str]]:
    """The upper half of an array for what may be below 0 once it has moved down, and the same with one less."""
    half = 1 << 31 - by
    half_of = f"return half_{by}s[(v >> {by}) + {half}~{half}] * 3 + long_one(v);"
    ahead_of = f"return ahead_{by}s[(v >> {by}) + {half}~{half + 1}] * 3 + long_one(v);"
    found = {f"half_{by}": (f"the half ahead of an array that a shift by {by} leads to", half_of)}
    if half > 2:
        found[f"ahead_{by}"] = f"the same with a distance ahead of the array, by {by}", ahead_of
    return found


def _halves() -> list[tuple[str, int, int]]:
    """(array, its elements, how many of them are ahead of the one that is there once it is cut)"""
    halves = [(by, 1 << 31 - by) for by in _SHIFTS]
    return [(f"half_{by}s", 2 * half, half) for by, half in halves] + [
        (f"ahead_{by}s", 2 * half, half + 1) for by, half in halves if half > 2
    ]


# {function: (what is wrong, its body)}: behind each `~` is what the shorter array needs less.
_SIGNED = {name: one for by in _SHIFTS for name, one in _of_shift(by).items()} | {
    "ahead_30": ("a shift by 30 ahead of its array", "return whole8[(v >> 30) + 2~1] * 3 + long_one(v);"),
    "rest_of_four": ("what a division by 4 leaves", "return whole8[v % 4 + 3~1] * 3 + long_one(v);"),
    "rest_of_three": ("what `idiv` leaves", "return whole8[v % 3 + 2~1] * 3 + long_one(v);"),
    "rest_of_five": ("what `div` leaves", "return whole8[(unsigned)v % 5 + 1~1] * 3 + long_one(v);"),
    "bits_set": ("a number of which a mask sets all bits but two", "return whole8[(v | -4) + 4~1] * 3 + long_one(v);"),
    "bits_joined": ("two numbers of few bits together",
                    "return whole8[((v >> 30) | (v & 1)) + 2~1] * 3 + long_one(v);"),
    "bits_of_byte": ("a sign of which a mask clears one byte",
                     "int i = (v & 1) ? 0 : 3; long_one(i); return whole8[i~1] * 3 + long_one(v);"),
    "bitfield": ("a field of two bits", "return whole8[g_bits[v & 15].b + 2~1] * 3 + long_one(v);"),
    "of_char": ("a `char` ahead of its array", "return mid_tab[g_chars[v & 63] + 128~64] * 3 + long_one(v);"),
    "of_short": ("a `short` ahead of its array", "return half_16s[g_shorts[v & 63] + 32768~32768] * 3 + long_one(v);"),
    "of_cwde": ("what is left of a `short` that a function gave back",
                "int s = (short)long_one(v); return whole8[(s >> 14) + 2~1] * 3 + s;"),
    "of_cbw": ("a `char` that `cbw` and `cwde` make longer",
               "int s; __asm { mov eax, v } __asm { cbw } __asm { cwde } __asm { mov s, eax } "
               "return mid_tab[s + 128~64] * 3 + long_one(v);"),
}  # fmt: skip
_RIGHT_SIGNED = {
    "right_sar": "return four[(v >> 30) + 2] * 3 + long_one(v);",
    "right_bits": "return four[g_bits[v & 15].b + 2] * 3 + long_one(v);",
    "right_abs": "int s = v >> 30; if (s < 0) s = -s; return four[s + 1] * 3 + long_one(v);",
    "right_short": "short s = (short)v; s = (short)(s >> 14); long_one(s); return four[s + 2] * 3 + long_one(v);",
    "right_char": "return g_whole[g_chars[v & 63] + 128] * 3 + long_one(v);",
    "right_cwde": "int s = (short)long_one(v); return four[(s >> 14) + 2] * 3 + s;",
}

_ROUNDS = "for (int c = 0; c < %d; ++c) a += bytes_tab[%s + c] * long_one(c); return a;"
_FROM = "int y = g_tab[2]; int a = v; "
# {function: (what is wrong, its body)}: the array is cut to 128 bytes.
_MOVED = {
    "span_mask": ("a loop from an unknown place with a bit beside it", f"{_FROM}int b = v & 1; {_ROUNDS % (200, 'y + b')}"),
    "span_masks": ("the same with two masks", f"{_FROM}int b = v & 1, d = (v >> 8) & 3; {_ROUNDS % (200, 'y + b + d')}"),
    "span_byte": ("the same with a `char`", f"{_FROM}int b = g_bytes[v & 7]; {_ROUNDS % (300, 'y + b')}"),
    "span_answer": ("the same with a comparison's answer", f"{_FROM}int b = v > 5; {_ROUNDS % (200, 'y + b')}"),
    "span_asked": ("the same with an index that is asked for",
                   f"{_FROM}if (v < 0 || v > 9) return a; {_ROUNDS % (200, 'y + v')}"),
}  # fmt: skip
_RIGHT_MOVED = {
    "right_span": f"{_FROM}int b = v & 1; {_ROUNDS % (100, 'y + b')}",
    "right_span_asked": f"{_FROM}if (v < 0 || v > 9) return a; {_ROUNDS % (100, 'y + v')}",
}

_TABLES = (
    f"int long_one(int v) {LONG % (3, 5)}struct Bits {{ int b : 2; }};\nBits g_bits[16];\nint g_tab[16];\n"
    "signed char g_chars[64];\nunsigned char g_bytes[8];\nshort g_shorts[64];\nchar g_whole[256];\n"
    "static char bytes_tab[400];\nstatic char mid_tab[256];\nstatic int whole8[8];\n"
    "static int four[4];\n" + "".join(f"static int {name}[{size}];\n" for name, size, _ in _halves())
    + "int put(int v) { g_bits[v & 15].b = v; g_tab[v & 15] = v; g_chars[v & 63] = (signed char)v; four[v & 3] = v; "
    "g_bytes[v & 7] = (unsigned char)v; g_shorts[v & 63] = (short)v; g_whole[v & 255] = (char)v; bytes_tab[0] = (char)v; "
    "mid_tab[64] = (char)v; whole8[1] = v; whole8[7] = v * 3; "
    + "".join(f"{name}[{at}] = v; " for name, _, at in _halves())
    + "return v * 5; }\nint get(int v) { return bytes_tab[0] * 3 + mid_tab[64] * 7 + whole8[1] * 7 + four[0] + v"
    + "".join(f" + {name}[{at}]" for name, _, at in _halves())
    + "; }\nint third(int v) { return bytes_tab[200] * 17 + mid_tab[0] * 5 + mid_tab[220] * 13 + v"
    + "".join(f" + {name}[0] * 3" for name, _, _ in _halves())
    + "; }\n"
    + _functions({name: body for name, (_, body) in (_SIGNED | _MOVED).items()} | _RIGHT_SIGNED | _RIGHT_MOVED)
)


def _without(text: str) -> str:
    """The source as it was linked: nothing behind any `~`."""
    first, *others = text.split("~")
    return first + "".join(one.lstrip("0123456789") for one in others)


def _cut() -> str:
    """The same with shorter arrays, and others where they were."""
    changes = [
        ("static char bytes_tab[400];", "static char bytes_tab[128];\nstatic char z_bytes[272];"),
        ("bytes_tab[200] * 17", "z_bytes[72] * 17"),
        ("static char mid_tab[256];", "static char z_m0[64];\nstatic char mid_tab[128];\nstatic char a_m1[64];"),
        ("mid_tab[64]", "mid_tab[0]"), ("mid_tab[0] * 5", "z_m0[0] * 5"), ("mid_tab[220] * 13", "a_m1[28] * 13"),
        ("static int whole8[8];", "static int z_w0;\nstatic int whole8[4];\nstatic int z_w5[3];"),
        ("whole8[1] = v; whole8[7] = v * 3;", "whole8[0] = v; z_w5[2] = v * 3;"), ("whole8[1] * 7", "whole8[0] * 7"),
    ]  # fmt: skip
    for name, size, at in _halves():
        changes += [
            (f"static int {name}[{size}];", f"static int z_{name}[{at}];\nstatic int {name}[{size - at}];"),
            (f" + {name}[0] * 3", f" + z_{name}[0] * 3"),
            (f" {name}[{at}] = v", f" {name}[0] = v"), (f" + {name}[{at}]", f" + {name}[0]"),
        ]  # fmt: skip
    return changed(_TABLES.replace("~", " - "), *changes)


def sign_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    text, cut = _without(_TABLES), _cut()
    names = [*_SIGNED, *_MOVED]
    every = f"put get third long_one {' '.join([*names, *_RIGHT_SIGNED, *_RIGHT_MOVED])}"
    build_project(root, started({"unit": text}, every))
    units = MsvcUnitCompiler(read_layout(root))
    faults = {f"{what}, `{name}`": verifies(units, "unit", name, cut) for name, (what, _) in (_SIGNED | _MOVED).items()}
    kept = {f"`{name}` of unit.cpp, signed": verifies(units, "unit", name, text) for name in (*names, *_RIGHT_SIGNED)}
    moved = {f"`{name}` of the cut unit.cpp, signed": verifies(units, "unit", name, cut) for name in _RIGHT_MOVED}
    return joined([(faults, kept), ({}, moved)])
