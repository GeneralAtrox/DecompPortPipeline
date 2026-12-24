"""What a comparison and the jump behind it tell of the two sides."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from projects.msvc_values import Range, Ranges, Terms, Value, narrowed, start_of

OTHERWISE = {"jl": "jge", "jge": "jl", "jle": "jg", "jg": "jle", "jne": "je", "je": "jne",
              "jb": "jae", "jae": "jb", "jbe": "ja", "ja": "jbe"}  # fmt: skip
# How the first side stands to the second one where the jump is taken. Addresses of a program are the same
# to signed and unsigned jumps.
RELATION = {"jl": "<", "jb": "<", "jle": "<=", "jbe": "<=", "jg": ">", "ja": ">", "jge": ">=", "jae": ">=",
            "je": "=", "jne": "!="}  # fmt: skip
# {jump: the (least, most) of what is compared, less the number it is compared with, if it is taken}
_SIGNED: dict[str, Range] = {
    "jl": (None, -1), "jle": (None, 0), "jg": (1, None), "jge": (0, None), "je": (0, 0),
}  # fmt: skip
_UNSIGNED = {"jb": "jl", "jbe": "jle", "ja": "jg", "jae": "jge"}
# The only instructions that may stand between a comparison and its jump. All others change the flags, use
# them for something else, or are not known not to.
_KEEPS_FLAGS = frozenset("""
    mov movzx movsx lea push pop nop xchg cdq cwde fld fld1 fldz fst fstp fild fist fistp fxch fchs fabs
    fadd faddp fiadd fsub fsubp fsubr fsubrp fisub fmul fmulp fimul fdiv fdivp fdivr fdivrp fidiv
""".split())


def keeps_flags(mnemonic: str) -> bool:
    return mnemonic in _KEEPS_FLAGS


@dataclass(frozen=True, slots=True)
class Test:
    """The last comparison: of a value with a number, of a `place` with one in the same variable, where both
    are counted from its start, or whether a `result` was 0."""

    value: Value
    number: int
    kind: Literal["number", "place", "result"] = "number"


def counted_from(value: Value, name: str) -> Value | None:
    """An address, less that of a variable. It is a plain number for one that is known to be in it."""
    if value.base:
        return Value(value.const, value.terms) if value.base == name else None
    return value.plus(start_of(name).times(-1))


def test_of(first: Value | None, second: Value | None) -> Test | None:
    if first is None or second is None or second.terms:
        return None
    if not second.base:
        return Test(first, second.const)
    found = counted_from(first, second.base)
    return Test(found, second.const, "place") if found else None


def told(ranges: Ranges, test: Test | None, jump: str) -> dict[Terms, Range]:
    """What is known of the unknowns where a jump is taken."""
    signed = _UNSIGNED.get(jump, jump)
    if test is None or signed not in _SIGNED or test.kind == "result" and jump != "je":
        return dict(ranges)
    least, most = _SIGNED[signed]
    if jump in _UNSIGNED and test.kind == "number":
        if jump not in ("jb", "jbe") or test.number < 0:
            return dict(ranges)
        return narrowed(ranges, test.value, 0, test.number + most)
    ends = (None if end is None else test.number + end for end in (least, most))
    return narrowed(ranges, test.value, *ends)
