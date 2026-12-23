"""Lookalikes of library functions that `sdk_matcher` must refuse, on a program made for this."""
from __future__ import annotations

import random
import struct
from dataclasses import dataclass, field

from core.schema import RelocSite
from formats.base import BinaryImage, SectionView, SymbolDef
from formats.object_unit import ObjectUnit
from symbols.plant_report import PlantReport, judge_plants
from symbols.sdk_matcher import match_libraries
from symbols.sdk_signature import Library, add_units

_BASE = 0x401000
_CALL = b"\xe8\0\0\0\0"
_JUMP = b"\xe9\0\0\0\0"


def _body(seed: str, size: int, calls: int = 0) -> bytes:
    """`size` bytes of `mov eax,imm32` with random constants, ending in calls and `ret`."""
    noise, code = random.Random(seed), b""
    while len(code) < size - 1 - 5 * calls:
        code += b"\xb8" + noise.randbytes(4)
    return code[: size - 1 - 5 * calls] + _CALL * calls + b"\xc3"


def _first_call(code: bytes, calls: tuple[str, ...]) -> int:
    return 0 if code == _JUMP else len(code) - 1 - 5 * len(calls)


@dataclass
class _Program:
    """A library and a program that holds some of it. The base is five long functions."""

    functions: list[tuple[str, bytes, tuple[str, ...]]] = field(default_factory=list)
    code: bytearray = field(default_factory=lambda: bytearray(b"\xcc" * 16))
    places: dict[str, int] = field(default_factory=dict)
    fixes: list[tuple[int, str]] = field(default_factory=list)
    inline: set[str] = field(default_factory=set)  # the linker may keep another version of these

    def __post_init__(self) -> None:
        for index in range(5):
            self.both(f"_base{index}", _body(f"base{index}", 96))

    def library(self, name: str, code: bytes, *calls: str) -> None:
        self.functions.append((name, code, calls))

    def place(self, code: bytes, *calls: str, name: str = "") -> int:
        """Put code in the program, its calls going to the named places."""
        self.code += b"\xcc" * (-len(self.code) % 16)
        va = _BASE + len(self.code)
        first = _first_call(code, calls)
        self.fixes += [(va + first + 5 * i, callee) for i, callee in enumerate(calls)]
        self.code += code
        if name:
            self.places[name] = va
        return va

    def both(self, name: str, code: bytes, *calls: str) -> int:
        self.library(name, code, *calls)
        return self.place(code, *calls, name=name)

    def found(self) -> dict[int, str]:
        for at, callee in self.fixes:
            distance = self.places[callee] - (at + 5)
            struct.pack_into("<i", self.code, at - _BASE + 1, distance)
        text = SectionView(1, ".text", _BASE, len(self.code), 0, bytes(self.code), True, True)
        image = BinaryImage("pe", "x86_32", "little", (text,))
        units = [_unit(*function, function[0] in self.inline) for function in self.functions]
        report = match_libraries(image, [add_units(Library("planted.lib"), units)])
        return {match.va: match.signature.name for match in report.matches}


def _unit(name: str, code: bytes, calls: tuple[str, ...], inline: bool) -> ObjectUnit:
    text = SectionView(
        1, ".text", 0, len(code), 0, code, True, True, is_comdat=inline, is_replaceable=inline
    )
    symbols = [SymbolDef(name, ".text", 1, 0, 0, len(code), "external", True)]
    symbols += [SymbolDef(callee, None, None, 0, 0, 0, "undefined") for callee in calls]
    first = _first_call(code, calls)
    relocs = tuple(
        RelocSite(first + 5 * i + 1, "IMAGE_REL_I386_REL32", "extern", callee)
        for i, callee in enumerate(calls)
    )
    return ObjectUnit(
        "coff", "x86_32", "little", (text,), tuple(symbols), {1: relocs}, "", f"{name}.obj"
    )


def _simple(name: str, code: bytes) -> bool:
    """Whether a function that stands among those of its library is matched."""
    program = _Program()
    va = program.both(name, code)
    return va in program.found()


def _changed_byte() -> bool:
    program, code = _Program(), bytearray(_body("changed", 200))
    program.library("_changed", bytes(code))
    code[101] ^= 1
    return program.place(bytes(code)) in program.found()


def _twins(called: bool) -> bool:
    """Two library functions with the same code; only a call can say which one this is."""
    program, code = _Program(), _body("twin", 80)
    program.library("_twin_a", code)
    program.library("_twin_b", code)
    va = program.place(code, name="_twin_b")
    if called:
        program.both("_caller", _body("caller", 96, 1), "_twin_b")
    return program.found().get(va) == "_twin_b" if called else va in program.found()


def _two_places() -> bool:
    program, code = _Program(), _body("copy", 80)
    program.library("_copy", code)
    places = {program.place(code), program.place(code)}
    return bool(places & set(program.found()))


def _far_and_short() -> bool:
    program = _Program()
    program.code += b"\xcc" * 0x20000
    return program.both("_far", _body("far", 24)) in program.found()


def _wrong_callee() -> bool:
    """A long function that calls something else than the library's does."""
    program, code = _Program(), _body("wrong", 120, 1)
    program.library("_wrong", code, "_base0")
    return program.place(code, "_base1") in program.found()


def _lookalike(size: int, inner: int = 40) -> bool:
    """The code of `_outer` beside its library, calling a function that is not `_inner`, which the
    program does not have at all."""
    program, code = _Program(), _body("outer", size, 1)
    program.library("_inner", _body("inner", inner))
    program.library("_outer", code, "_inner")
    program.place(_body("not inner", 40), name="_inner")
    return program.place(code, "_inner") in program.found()


def _wrong_inline(*others: str, copies: int = 1) -> bool:
    """Copies of library functions that call `others`, which are right, and an inline function in
    whose place the program has code of its own."""
    program = _Program(inline={"_inline"})
    program.both("_ret", b"\xc3")
    program.library("_inline", _body("inline", 40))
    program.place(_body("not inline", 40), name="_inline")
    calls = (*others, "_inline")
    places = {
        program.both(f"_copy{index}", _body(f"copy{index}", 120, len(calls)), *calls)
        for index in range(copies)
    }
    return bool(places & set(program.found()))


def _library_jump(right: bool) -> bool:
    """`_outer` calls a library function that is only `jmp _real`."""
    program, code = _Program(), _body("outer", 120, 1)
    for name, body, calls in (
        ("_real", _body("real", 40), ()), ("_jump", _JUMP, ("_real",)), ("_outer", code, ("_jump",))
    ):  # fmt: skip
        program.library(name, body, *calls)
    program.place(_body("real" if right else "not real", 40), name="_real")
    program.place(_JUMP, "_real", name="_jump")
    return program.place(code, "_jump") in program.found()


def _through_a_jump() -> bool:
    """An incremental linker lets calls go through a table of jumps."""
    program = _Program()
    inner = program.both("_inner", _body("inner", 40))
    jump = program.place(b"\xe9" + bytes(4), name="_inner")
    struct.pack_into("<i", program.code, jump - _BASE + 1, inner - (jump + 5))
    return program.both("_outer", _body("outer", 24, 1), "_inner") in program.found()


def _not_the_one_called() -> bool:
    """The code of `_helper` somewhere, while its callers call another function."""
    program = _Program()
    va = program.both("_helper", _body("helper", 40))
    program.places["_helper"] = program.place(_body("another", 40))
    for index in range(2):
        program.both(f"_user{index}", _body(f"user{index}", 96, 1), "_helper")
    return va in program.found()


def _mostly_masked() -> bool:
    program = _Program()
    code = _body("masked", 36, 5)  # 10 bytes, 5 calls and a `ret`: 16 fixed only with opcodes
    return program.both("_masked", code[1:], *["_base0"] * 5) in program.found()


def run_plants() -> PlantReport:
    faults = {
        "15 fixed bytes": _simple("_short", _body("short", 15)),
        "a run of int3": _simple("_int3", b"\xcc" * 64),
        "a run of nop before ret": _simple("_nops", b"\x90" * 63 + b"\xc3"),
        "a jump thunk": _simple("_thunk", b"\xe9\x10\0\0\0" + _body("after", 40)),
        "one changed byte": _changed_byte(),
        "two names for the same code": _twins(called=False),
        "one name for two places": _two_places(),
        "short and far from its library": _far_and_short(),
        "calls another function": _wrong_callee(),
        "a copy that calls a function that is not the library's": _lookalike(120),
        "a short copy that does so beside its library": _lookalike(24),
        "a copy whose callee is too short to match alone": _lookalike(120, inner=12),
        "a wrong inline callee beside a right one that is only `ret`": _wrong_inline("_ret"),
        "copies that share a wrong inline callee": _wrong_inline(copies=2),
        "a callee that jumps to another function than the library's": _library_jump(right=False),
        "callers mean another address": _not_the_one_called(),
        "mostly filled in by the linker": _mostly_masked(),
    }
    controls = {
        "a long function": _simple("_long", _body("long", 120)),
        "a short function beside its library": _simple("_small", _body("small", 24)),
        "a call through a table of jumps": _through_a_jump(),
        "a twin that a matched function calls": _twins(called=True),
        "a callee that jumps to the library's function": _library_jump(right=True),
        "the program's own inline function beside a library callee": _wrong_inline("_base0"),
    }
    return judge_plants(faults, controls)
