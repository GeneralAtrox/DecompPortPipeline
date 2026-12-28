"""Planted faults for Mode C in machine code: the blocks behind jump tables, and the memory that a
callee finds. Each is judged with a real compiler's code, which is worked out and never run."""
from __future__ import annotations

import hashlib
import struct
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from core.stamp import short_temp_dir
from formats import FormatError, ObjectUnit, load_object
from formats.base import BinaryImage, SectionView
from matching.doctor.doctor_fixtures import ppc_compiler
from matching.multi_ver import CompileError
from modes.mode_c.oracle import CandidateError, OracleReport, judge_mode_c
from modes.mode_c.ppc import ARCH, PpcFunction, PpcOracleBackend
from modes.mode_c.vectors import Parameter, make_vectors
from modes.mode_c.zword import Callee, Code, ZwordEmulateBackend, visual_cpp
from symbols.plant_report import PlantReport, judge_plants

_VA, _TABLE, _HELPER = 0x80003100, 0x80004000, 0x80005000
_BCTR, _NOP, _CMPLWI, _BGT = 0x4E800420, 0x60000000, 10, 0x4181
_VALUES = ("b + 3", "b - 4", "b ^ 10", "b * 10", "b | 17", "b & 24", "b + 20", "b - 27", "b ^ 29", "b * 30",
           "b | 35", "b & 41")  # fmt: skip
_CASES = [f"    case {number}: return {value};\n" for number, value in enumerate(_VALUES)]


def _switch(cases: Sequence[str]) -> str:
    return "int work(int a, int b)\n{\n    switch (a) {\n" + "".join(cases) + "    }\n    return a;\n}\n"


SWITCH = _switch(_CASES)
_SWITCH_OTHERWISE = """int work(int a, int b)
{
    int r = a;
    switch (a) {
""" + "".join(f"    case {n}: r = {_VALUES[n]}; break;\n" for n in reversed(range(12))) + """    }
    return r;
}
"""


def _tested(count: int, index: str, missing: Sequence[int] = (), *, test: str = "b < 3", first: int = 0,
            otherwise: str = "") -> str:  # fmt: skip
    """A switch behind a compare that says nothing of its index, or not on the way to it."""
    cases = [f"    case {n}: return b * {7 * n + 3} + {n * n};\n"
             for n in range(first, first + count) if n not in missing]  # fmt: skip
    return (
        f"int work(unsigned a, unsigned b)\n{{\n    if ({test}) return 1000;\n    switch ({index}) {{\n"
        + "".join(cases) + otherwise + "    }\n    return 0;\n}\n"
    )  # fmt: skip


_LACKS_NINE = "mask of 16 with 9 cases missing, behind another compare"
_MASK_OF_16 = "mask of 16 behind another compare"
# The cases that no vector of two plain numbers comes to, of a switch on the low six bits of the first.
_UNREACHED = tuple(sorted(set(range(64)) - {
    one.arguments[0] & 63 for one in make_vectors((Parameter("int"), Parameter("int"))) if one.arguments[1] >= 3
}))  # fmt: skip
_NEVER = "    default: __assume(0);\n"
_WIDE, _MASKED = _tested(64, "a & 63"), _tested(16, "a & 15")
_ASSUMED = _tested(8, "a", otherwise=_NEVER)
_SAME = _tested(8, "a", test="a < 3", first=3, otherwise=_NEVER)
_DECLARED = "long _InterlockedCompareExchange(volatile long *, long, long);\n"


def _between(what: str, missing: Sequence[int] = ()) -> str:
    """`_SAME` with something between the compare and the switch that sets the flags anew."""
    text = _tested(8, "a", missing, test="a < 3", first=3, otherwise=_NEVER)
    text = text.replace("unsigned b)", "unsigned b, volatile long *p)")
    return _DECLARED + text.replace("return 1000;\n", f"return 1000;\n    {what}\n")


_TESTS_MEMORY = "if (*(unsigned char *)p & (unsigned char)b) return 2000;"
_EXCHANGES = "long o; do { o = *p; } while (_InterlockedCompareExchange(p, o + 1, o) != o);"
# Its last call is a jump, where the compiler knows how to make one of it.
_THROUGH_POINTER = "typedef int (*Fn)(int);\nint work(Fn *a, int b)\n{\n    return b > 100 ? a[1](b) : b + 2;\n}\n"
_LOCALS = """int helper(int *p, int n);
int work(int a, int b)
{
    int l[2];
    l[0] = a;
    l[1] = b;
    return helper(l, 2);
}
"""
_ORDER = """int helper(int *p, int n);
int work(int *p, int a)
{
    p[0] = a;
    return helper(p, 2);
}
"""
_TWO_LOCALS = """int helper(int *p, int n);
int work(int a, int b)
{
    int l[2], m[2];
    int r;
    l[0] = a;
    l[1] = b;
    m[0] = b;
    m[1] = a;
    r = helper(l, 2);
    return r + helper(m, 2);
}
"""
_KEEPS = """int helper(int *p, int n);
int work(int a, int b)
{
    int l[2];
    int r;
    l[0] = a;
    l[1] = b;
    r = helper(l, 2);
    l[0] = r;
    return helper(l, 2) + a * b;
}
"""
_INTS = (Parameter("int"), Parameter("int"))
_INDEX = (Parameter("int", low=0, high=13), Parameter("int"))
_FEW = Parameter("int", low=0, high=40)  # what else a switch of `_tested` is given
_BUFFER = (Parameter("buffer", size=8), Parameter("int"))


@dataclass(frozen=True)
class _Case:
    """An original, and one candidate for it."""

    original: str
    parameters: tuple[Parameter, ...]
    candidate: str
    needs: Callable[[OracleReport], bool] = lambda report: True


def _without(text: str, *parts: str) -> str:
    for part in parts:
        if part not in text:
            raise AssertionError(f"the function has no {part!r}")
        text = text.replace(part, "")
    return text


def _is_whole(report: OracleReport) -> bool:
    """Every block was counted: twelve cases and what stands before them."""
    return report.blocks_hit == report.blocks_total >= 13 and "survived" not in dict(report.mutants).values()


def _has_blocks(count: int) -> Callable[[OracleReport], bool]:
    """The blocks of a switch of `_tested`: its cases, the compare, what it guards and the jump.
    CodeWarrior also leaves one for no case, which a mask never comes to."""
    return lambda report: report.blocks_hit >= max(count + 3, report.blocks_total - 1) and _none_survived(report)


def _none_survived(report: OracleReport) -> bool:
    return bool(report.mutants) and "survived" not in dict(report.mutants).values()


FAULTS = {
    "switch with four of its twelve cases": _Case(SWITCH, _INDEX, _switch(_CASES[:4])),
    "switch with one case wrong": _Case(SWITCH, _INDEX, SWITCH.replace("b * 30", "b * 31")),
    "switch with two cases exchanged": _Case(
        SWITCH, _INDEX, SWITCH.replace("case 5:", "case 99:").replace("case 6:", "case 5:").replace("99", "6")
    ),
    "switch whose cases the vectors do not reach": _Case(
        SWITCH, (Parameter("int", low=0, high=3), Parameter("int")), SWITCH
    ),
    "local array that is never filled": _Case(
        _LOCALS, _INTS, _without(_LOCALS, "    l[0] = a;\n", "    l[1] = b;\n")
    ),
    "local array half filled": _Case(_LOCALS, _INTS, _without(_LOCALS, "    l[1] = b;\n")),
    "local array filled the wrong way round": _Case(
        _LOCALS, _INTS, _LOCALS.replace("= a", "= c").replace("= b", "= a").replace("= c", "= b")
    ),
    "store after the call that reads it": _Case(
        _ORDER, _BUFFER,
        _ORDER.replace(
            "    p[0] = a;\n    return helper(p, 2);", "    int r = helper(p, 2);\n    p[0] = a;\n    return r;"
        ),
    ),
    "the same local given twice": _Case(_TWO_LOCALS, _INTS, _TWO_LOCALS.replace("helper(m", "helper(l")),
    "local not changed between two calls": _Case(_KEEPS, _INTS, _without(_KEEPS, "    l[0] = r;\n")),
    "mask of 64 without the 25 cases that no vector reaches, behind another compare": _Case(
        _WIDE, (Parameter("int"), Parameter("int")), _tested(64, "a & 63", _UNREACHED)
    ),
    _LACKS_NINE: _Case(
        _MASKED, (Parameter("int", low=0, high=6), _FEW), _tested(16, "a & 15", range(7, 16))
    ),
    "mask of 16 with 9 cases missing, behind a compare of the same number": _Case(
        _tested(16, "a & 15", test="a < 3"), (Parameter("int", low=0, high=6), _FEW),
        _tested(16, "a & 15", range(7, 16), test="a < 3"),
    ),
}  # fmt: skip
_X64_UNBOUNDED = {
    "switch without a default that lacks four cases": _Case(
        _ASSUMED, (Parameter("int", low=0, high=3), _FEW), _tested(8, "a", range(4, 8), otherwise=_NEVER)
    ),
    "the same behind a compare of its own index": _Case(
        _SAME, (Parameter("int", low=0, high=5), _FEW),
        _tested(8, "a", range(6, 11), test="a < 3", first=3, otherwise=_NEVER),
    ),
} | {
    f"switch with one of its eight cases, behind a compare and {name}": _Case(
        _between(what), (Parameter("int", low=0, high=3), _FEW, Parameter("buffer", size=8)),
        _between(what, range(4, 11)),
    )
    for name, what in (("`test [mem], reg`", _TESTS_MEMORY), ("`lock cmpxchg`", _EXCHANGES))
}  # fmt: skip
CONTROLS = {
    "switch of twelve cases": _Case(SWITCH, _INDEX, SWITCH, _is_whole),
    "switch written otherwise": _Case(SWITCH, _INDEX, _SWITCH_OTHERWISE, _is_whole),
    "local array filled": _Case(_LOCALS, _INTS, _LOCALS, _none_survived),
    "store before the call": _Case(_ORDER, _BUFFER, _ORDER, _none_survived),
    "two locals": _Case(_TWO_LOCALS, _INTS, _TWO_LOCALS, _none_survived),
    "two locals laid out otherwise": _Case(
        _TWO_LOCALS, _INTS, _TWO_LOCALS.replace("l[2], m[2]", "m[2], l[2]"), _none_survived
    ),
    "local changed between two calls": _Case(_KEEPS, _INTS, _KEEPS, _none_survived),
    _MASK_OF_16: _Case(
        _MASKED, (Parameter("int", low=0, high=60), _FEW), _MASKED, _has_blocks(16)
    ),
}
Judge = Callable[[_Case], OracleReport]


def _judged(
    judge: Judge, faults: dict[str, _Case], controls: dict[str, _Case], others: dict[str, bool],
    sound: dict[str, bool], workers: int = 1,
) -> PlantReport:  # fmt: skip
    """`others` are faults that were judged already, and `sound` such controls. Cases with
    one original share its runs, so a worker takes all of them."""
    groups: dict[str, dict[str, _Case]] = {}
    for name, case in (faults | controls).items():
        groups.setdefault(case.original, {})[name] = case

    def judged(cases: dict[str, _Case]) -> dict[str, bool]:
        reports = {name: judge(case) for name, case in cases.items()}
        return {name: report.accepted and cases[name].needs(report) for name, report in reports.items()}

    with ThreadPoolExecutor(workers) as pool:
        found = {name: one for group in pool.map(judged, groups.values()) for name, one in group.items()}
    return judge_plants(
        others | {name: found[name] for name in faults},
        sound | {name: found[name] for name in controls},
    )


def _is_unread(report: OracleReport) -> bool:
    """Refused because of the jump, and not by chance for something else."""
    return not report.accepted and any("jump at" in reason for reason in report.reasons)


_READ_WHOLE = "mask of 64, of which every case is read"


def _reads_all(judge: Judge) -> bool:
    """96 vectors do not reach 64 cases, so the switch itself is refused, but for that alone."""
    report = judge(_Case(_WIDE, (Parameter("int", low=0, high=63), _FEW), _WIDE))
    return report.blocks_total >= 64 + 3 and all("the vectors reach" in reason for reason in report.reasons)


def _hide_a_block(backend: PpcOracleBackend | ZwordEmulateBackend) -> None:
    """As if a jump to its last case had been overlooked. What lies behind that is for no case."""
    last = sorted(set(backend._blocks.values()))[-2]
    backend.__dict__["_blocks"] = {at: block for at, block in backend._blocks.items() if block != last}


# --- PowerPC ------------------------------------------------------------------------------------


def _ppc_compiled(source: str) -> ObjectUnit:
    try:
        return ppc_compiler()[0].compile_one('extern "C" {\n' + source + "}\n")
    except (CompileError, FormatError) as error:
        raise CandidateError(str(error)) from error


def ppc_program(source: str, has_table: bool = True, is_checked: bool = True) -> PpcFunction:
    """The function as a linker puts it into a program, with its jump table and its callee. One that
    is not `is_checked` lacks the last compare before its jump, as code of a compiler that sees that
    a mask bounds the index."""
    record = _ppc_compiled(source).slice_symbol("work")
    code, table = bytearray(record.raw_bytes), b""
    for reloc in record.relocs:
        if reloc.kind == "R_PPC_REL24":
            word = struct.unpack_from(">I", code, reloc.offset)[0]
            struct.pack_into(">I", code, reloc.offset, word | _HELPER - _VA - reloc.offset & 0x03FFFFFC)
            continue
        table = struct.pack(f">{len(reloc.target_relocs)}I", *(_VA + one.addend for one in reloc.target_relocs))
        half = _TABLE >> 16 if reloc.kind == "R_PPC_ADDR16_HA" else _TABLE & 0xFFFF
        struct.pack_into(">H", code, reloc.offset, half)
    if not is_checked:
        words = [struct.unpack_from(">I", code, at)[0] for at in range(0, len(code), 4)]
        place = max(at for at, word in enumerate(words[: words.index(_BCTR)]) if word >> 26 == _CMPLWI)
        if words[place + 1] >> 16 != _BGT:
            raise AssertionError("the compare of the index has no branch behind it")
        struct.pack_into(">2I", code, 4 * place, _NOP, _NOP)
    sections = [SectionView(1, ".text", _VA, len(code), 0, bytes(code), executable=True)]
    if table and has_table:
        sections.append(SectionView(2, ".data", _TABLE, len(table), 0, table))
    image = BinaryImage("flat", ARCH, "big", tuple(sections), _VA, build_id="plants")
    return PpcFunction(image, _VA, len(code), {"helper": _HELPER})


def judge_ppc(case: _Case, has_table: bool = True, is_checked: bool = True, hides: bool = False) -> OracleReport:
    callees = {"helper": 2} if "helper" in case.original else {}
    original = ppc_program(case.original, has_table, is_checked)
    backend = PpcOracleBackend(original, "work", case.parameters, _ppc_compiled, callees)
    if hides:
        _hide_a_block(backend)
    return judge_mode_c(backend, case.candidate)


def run_ppc_code_plants() -> PlantReport:
    # No vector takes the jump, so that nothing but the look at the code can tell.
    beside = judge_ppc(_Case(SWITCH, (Parameter("int", low=12), Parameter("int")), SWITCH), has_table=False)
    lacking, sound = FAULTS[_LACKS_NINE], CONTROLS[_MASK_OF_16]
    hidden = {
        "jump whose table is nowhere": not _is_unread(beside),
        "mask of 16 with 9 cases missing, and no compare of its own": judge_ppc(lacking, is_checked=False).accepted,
        "run through a block that nobody saw": judge_ppc(sound, hides=True).accepted,
    }
    whole = judge_ppc(sound, is_checked=False)
    return _judged(judge_ppc, FAULTS, CONTROLS, hidden, {
        _READ_WHOLE: _reads_all(judge_ppc),
        "mask of 16 without a compare of its own": whole.accepted and sound.needs(whole),
    })


# --- x86-64 -------------------------------------------------------------------------------------

# Zword is a process for each run, so these are fewer.
_X64_FAULTS = (
    "switch with four of its twelve cases", "local array that is never filled", "local array half filled",
    "store after the call that reads it",
    "mask of 64 without the 25 cases that no vector reaches, behind another compare",
    "mask of 16 with 9 cases missing, behind a compare of the same number",
)  # fmt: skip
_X64_CONTROLS = (
    "switch of twelve cases", "local array filled", "store before the call", _MASK_OF_16,
)  # fmt: skip


def x64_judge(compiler: Path, home: Path) -> Judge:
    """Judges cases in folders below `home`. Those with one original share its runs."""

    @cache
    def backend(original: str, parameters: tuple[Parameter, ...]) -> ZwordEmulateBackend:
        folder = home / hashlib.sha256(repr((original, parameters)).encode()).hexdigest()[:8]
        (folder / "original").mkdir(parents=True)
        path = visual_cpp(compiler)(original, folder / "original")
        code = Code(path, "work", 0x10001000, load_object(path).slice_symbol("work").raw_bytes)
        callees = (Callee("helper", "helper", 2),) if "helper" in original else ()
        return ZwordEmulateBackend(
            code, "work", parameters, visual_cpp(compiler), folder / "candidates", callees
        )

    def judge(case: _Case, hides: bool = False) -> OracleReport:
        one = backend(case.original, case.parameters)
        if hides:
            _hide_a_block(one)
        return judge_mode_c(one, case.candidate, max_mutants=4)

    return judge


def run_x64_code_plants(compiler: Path) -> PlantReport:
    with short_temp_dir("modes plants x64") as folder:
        judge = x64_judge(compiler, Path(folder) / "x")
        never = Parameter("int", low=0, high=100)
        pointer = judge(_Case(_THROUGH_POINTER, (Parameter("buffer", size=16), never), _THROUGH_POINTER))
        unbounded = {name: not _is_unread(judge(case)) for name, case in _X64_UNBOUNDED.items()}
        hidden = _Case(SWITCH, (Parameter("int", low=0, high=12), _FEW), SWITCH)
        unbounded["run through a block that nobody saw"] = judge(hidden, hides=True).accepted
        return _judged(
            judge, {name: FAULTS[name] for name in _X64_FAULTS},
            {name: CONTROLS[name] for name in _X64_CONTROLS},
            {"jump through a pointer": not _is_unread(pointer)} | unbounded,
            {_READ_WHOLE: _reads_all(judge)}, workers=3,
        )  # fmt: skip
