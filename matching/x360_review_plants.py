"""Faults that a review of the Xbox 360 verifier found to be accepted, and correct inputs beside them.

F15 to F20 stand for one finding each: static variables taken for stand-ins, names that replaced
known ones, statics that nothing tied to their address, relocations that hid instructions, split
addresses whose data was not compared, and vector intrinsics in a helper.
"""
from __future__ import annotations

import dataclasses
import struct
from collections.abc import Iterator, Mapping

from compilers.x360_drivers import Stage, staged
from formats.base import FormatError
from formats.xenon_pdata import PdataEntry, encode_info, parse_pdata
from formats.xenon_pe import SymbolOverlay
from matching.x360_binding import ADDRESS, CALLEE, CONTENT, INSTRUCTION, OVERLAP, UNPROVEN
from matching.x360_forged import (
    ADDR32, DATA_VA, REFHI, REFLO, REL24, TEXT_VA, forged_object, judge_forged, load, words,
)  # fmt: skip
from matching.x360_programs import STATIC_NAMES, Program
from matching.x360_source import check_source
from matching.x360_verify import Verdict
from projects.x360_lint import FORCED

Row = tuple[str, str, set, frozenset]

REVIEW_FAULTS = {
    "F15": "contents of a static variable through /LTCG",
    "F16": "another name for something known, of another linkage or static",
    "F17": "static variables exchanged, or longer than their place",
    "F18": "address relocation on an instruction",
    "F19": "contents behind a split address that was copied",
    "F20": "vector intrinsics on scalar code, in a helper or a macro",
    "F21": "unwind records that contradict each other",
    "F22": "call of the function behind this one",
}
REVIEW_CONTROLS = {
    "C08": "instruction that reads like an address",
    "C09": "split address through every kind of copy",
    "C10": "static variable that ends where the next one starts",
    "C11": "call of the next function, which is elsewhere in the original",
}
_BLR = 0x4E800020
_LOW = load()[1]
_COPIES = {
    "ori": (0x616A0000,),  # ori r10, r11, 0
    "addi": (0x394B0000,),  # addi r10, r11, 0
    "mr": (0x7D6A5B78,),
    "std and ld": (0xF9610050, 0xE9410050),  # std r11, 0x50(r1); ld r10, 0x50(r1)
    "stw and lwz": (0x91610050, 0x81410050),
    "a copy that is not followed": (0x556A003E,),  # rlwinm r10, r11, 0, 0, 31
}


def _load_word(name: str, data: bytes, is_public: bool, copy: tuple[int, ...] = ()) -> tuple[bytes, bytes]:
    """(object, original code) of a function that loads a variable through copies of r11."""
    base = 10 if copy else 11
    own = words(0x3D600000, *copy, 0x80600000 | base << 16, _BLR)
    theirs = words(load()[0], *copy, 0x80600000 | base << 16 | _LOW, _BLR)
    relocs = [(0, 1, REFHI), (4 + 4 * len(copy), 1, REFLO)]
    return forged_object(own, data, relocs, [("f", 0, 1, True), (name, 0, 2, is_public)]), theirs


def _copied(copy: tuple[int, ...], value: int) -> Verdict:
    candidate, code = _load_word("?my_data@@3HA", words(value), True, copy)
    return judge_forged(candidate, (code, words(0x11223344)), {"?my_data@@3HA": DATA_VA})


def _next_word(size: int) -> Verdict:
    candidate, code = _load_word("s_word", words(*[7, 9][:size]), False)
    names = {"s_word": DATA_VA, "?g_exact_next_word@@3HA": DATA_VA + 4}
    return judge_forged(candidate, (code, words(7, 9)), names)


_HIDDEN = words(0x82010004, _BLR)  # lwz r16, 4(r1); blr


def _hidden(is_forged: bool) -> Verdict:
    relocs = [(0, 1, ADDR32)] if is_forged else []
    code = words(0, _BLR) if is_forged else _HIDDEN
    candidate = forged_object(code, b"\0" * 4, relocs, [("f", 0, 1, True), ("?g_any@@3HA", 0, 0, True)])
    return judge_forged(candidate, (_HIDDEN, b"\0" * 4), {})


def _next_function(distance: int, names: Mapping[str, int]) -> Verdict:
    """`f` calls `g`, which is right behind it in the object."""
    relocs = [(0, 1, REL24)]
    candidate = forged_object(words(0x48000001, _BLR, _BLR), b"\0" * 4, relocs, [("f", 0, 1, True), ("g", 8, 1, True)])
    original = words(0x48000001 | distance, *[_BLR] * 5)
    return judge_forged(candidate, (original, b"\0" * 4), names, 8)


def forged_faults(programs: Mapping[str, Program]) -> Iterator[Row]:
    yield "F17", "longer than its place", {OVERLAP}, _next_word(2).kinds
    yield "F18", "lwz r16", {INSTRUCTION}, _hidden(True).kinds
    for name, copy in _COPIES.items():
        yield "F19", name, {CONTENT}, _copied(copy, 0xDEADBEEF).kinds
    yield "F22", "something else is there", {CALLEE}, _next_function(8, {"other": TEXT_VA + 8}).kinds
    first = PdataEntry(TEXT_VA, 8, 32, True, False)
    rows = {
        "overlap": (first, dataclasses.replace(first, begin_va=TEXT_VA + 28)),
        "prolog": (dataclasses.replace(first, prolog_bytes=36),),
    }
    for variant, entries in rows.items():
        found = set()
        try:
            parse_pdata(b"".join(struct.pack(">II", row.begin_va, encode_info(row)) for row in entries))
        except FormatError:
            found.add("FormatError")
        yield "F21", variant, {"FormatError"}, frozenset(found)


def forged_controls() -> dict[str, tuple[Verdict, ...]]:
    return {
        "C08": (_hidden(False),),
        "C09": tuple(_copied(copy, 0x11223344) for copy in _COPIES.values()),
        "C10": (_next_word(1),),
        "C11": (_next_function(16, {"g": TEXT_VA + 16}),),
    }


def _changed(stage: Stage, program: Program, changes: Mapping[str, str], is_named: bool = True) -> frozenset[str]:
    request = program.request
    source = request.source
    for old, new in changes.items():
        source = source.replace(old, new)
    assert source != request.source
    names = {n: va for n, va in program.names.items() if is_named or n not in STATIC_NAMES}
    return check_source(stage, dataclasses.replace(request, source=source, known=SymbolOverlay(names))).kinds


def static_faults(programs: Mapping[str, Program]) -> Iterator[Row]:
    with staged(programs["C05"].compiler) as stage:
        for control in ("C05", "C06"):
            how = "/LTCG" if programs[control].request.ltcg else "object"
            args = stage, programs[control]
            corrupt = {"0x11223344": "0xDEADBEEF"}
            fault = "F15" if programs[control].request.ltcg else "F17"
            yield fault, f"0xDEADBEEF, {how}", {CONTENT}, _changed(*args, corrupt)
            yield fault, f"0xDEADBEEF without a name, {how}", {UNPROVEN}, _changed(*args, corrupt, is_named=False)
            swap = {"s_a[index] =": "s_b[index] =", "sink(s_a, calls)": "sink(s_b, calls)"}
            yield "F17", f"exchanged, {how}", {ADDRESS}, _changed(*args, swap)
            yield "F17", f"exchanged without names, {how}", {UNPROVEN}, _changed(*args, swap, is_named=False)


def name_faults(programs: Mapping[str, Program]) -> Iterator[Row]:
    source = programs["C01"].request.source
    declared = 'extern "C" int measure(Shape* shape, int index);'
    changes = {
        "C++ function": ({CALLEE}, source.replace(declared, "int wrong_cpp_fn(Shape* shape, int index);")
                         .replace("measure(&", "wrong_cpp_fn(&")),
        "C variable": ({ADDRESS}, source.replace("extern int g_total;", 'extern "C" int wrong_c_global;')
                       .replace("g_total =", "wrong_c_global =")),
        "static variable": ({ADDRESS}, source.replace("extern int g_total;", "static int g_total_fake = 0;")
                            .replace("g_total =", "g_total_fake =")),
    }  # fmt: skip
    with staged(programs["C01"].compiler) as stage:
        for control in ("C01", "C04"):
            request = programs[control].request
            for variant, (wanted, changed) in changes.items():
                found = check_source(stage, dataclasses.replace(request, source=changed)).kinds
                yield "F16", f"{variant}, {control}", wanted, found


_FORCE = "    __stvx(__vmsum4fp(__lvx(p, 0), __lvx(p, 0)), p, 0);\n"
_HELPERS = {
    "static": f"static __forceinline void smuggle(void* p)\n{{\n{_FORCE}}}\n",
    "not static": f"void smuggle(void* p)\n{{\n{_FORCE}}}\n",
    "two calls away": f"void inner(void* p)\n{{\n{_FORCE}}}\nvoid smuggle(void* p) {{ inner(p); }}\n",
    "macro": "#define smuggle(p) __stvx(__vmsum4fp(__lvx(p, 0), __lvx(p, 0)), p, 0)\n",
}


def helper_faults(programs: Mapping[str, Program]) -> Iterator[Row]:
    request, opening = programs["C01"].request, "    int found = 0;\n"
    with staged(programs["C01"].compiler) as stage:
        for variant, helper in _HELPERS.items():
            source = request.source.replace("int Crowd::Count", f"{helper}int Crowd::Count")
            source = "#include <xtl.h>\n" + source.replace(opening, f"{opening}    smuggle(this);\n")
            found = check_source(stage, dataclasses.replace(request, source=source)).kinds
            yield "F20", variant, {FORCED}, found


REVIEW_GROUPS = (forged_faults, static_faults, name_faults, helper_faults)
