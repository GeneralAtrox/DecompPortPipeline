"""What a comparison and the jump behind it tell of the two sides."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Literal

from projects.msvc_values import START, Range, Ranges, Terms, Value, narrowed, start_of, unknown, without

OTHERWISE = {"jl": "jge", "jge": "jl", "jle": "jg", "jg": "jle", "jne": "je", "je": "jne",
              "jb": "jae", "jae": "jb", "jbe": "ja", "ja": "jbe", "js": "jns", "jns": "js"}  # fmt: skip
# How the first side stands to the second one where the jump is taken.
RELATION = {"jl": "<", "jb": "<", "jle": "<=", "jbe": "<=", "jg": ">", "ja": ">", "jge": ">=", "jae": ">=",
            "je": "=", "jne": "!="}  # fmt: skip
# {jump: the (least, most) of what is compared, less the number it is compared with, if it is taken}
_SIGNED = {
    "jl": Range(None, -1), "jle": Range(None, 0), "jg": Range(1, None), "jge": Range(0, None), "je": Range(0, 0),
}  # fmt: skip
_TURNED = {"jl": "jg", "jg": "jl", "jle": "jge", "jge": "jle", "jb": "ja", "ja": "jb", "jbe": "jae", "jae": "jbe"}
_UNSIGNED = {"jb": "jl", "jbe": "jle", "ja": "jg", "jae": "jge"}
_SIGNS = {"js": "jl", "jns": "jge"}  # only of what is compared with 0
# No variable of a program is in the first or the last 64 KB of the 2 GB that it has for itself. Only a place that is
# no further from one is known to be in them as well.
_KEPT_FREE = 1 << 16
_ANY, _NEVER = Range(), 1 << 32  # what is told of nothing, and what no number of 32 bits is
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
    are counted from its start, or whether a `result` was 0. `also` are values that are the same number. With `up_to` it
    was compared with any of the numbers from the one to the other, and that stood first if `is_turned`. `is_of_bits`:
    these are all that some lowest bits can be, and nothing else tells of them."""

    value: Value
    number: int
    kind: Literal["number", "place", "result"] = "number"
    also: tuple[Value, ...] = ()
    up_to: int | None = None
    is_turned: bool = False
    is_of_bits: bool = False

    def is_of_start(self) -> bool:
        """Whether it hangs on where a variable is, so that numbers tell nothing of it: what is no pointer less a
        variable's start."""
        return self.kind != "place" and any(symbol[0] == START for symbol, _ in self.value.terms)


def counted_from(value: Value, name: str) -> Value | None:
    """An address, less that of a variable. It is a plain number for one that is known to be in it. None if it
    is known to be no address in the variable, but twice that or counted from another one's, say."""
    found = value.minus(start_of(name))
    if found is None or found.base:
        return None
    starts = [one for one in found.terms if one[0][0] == START]
    return found if starts in ([], [((START, 0, name), -1)]) else None


def test_of(first: Value | None, second: Value | None) -> Test | None:
    if first is None or second is None or second.terms:
        return None
    if not second.base:
        return Test(first, second.const)
    found = counted_from(first, second.base)
    return Test(found, second.const, "place") if found else None


def told(ranges: Ranges, test: Test | None, jump: str) -> dict[Terms, Range] | None:
    """What is known of the unknowns where a jump is taken. None if it never is."""
    known: dict[Terms, Range] | None = dict(ranges)
    for value in (test.value, *test.also) if test else ():
        if known is not None:
            known = _told_of_one(known, replace(test, value=value), jump)
    return known


def left_loose(
    ranges: Ranges, loose: Mapping[Terms, int], test: Test | None, jump: str, known: Ranges
) -> dict[Terms, int]:  # fmt: skip
    """The `loose` ones of `State` where a jump is taken behind which this is `known`: each that is told by nothing but
    the bits of what is the same. A comparison that asks for the very same number makes it an end as any other."""
    is_new = test is not None and test.is_of_bits and jump == "je"
    if not loose and not is_new:
        return {}
    bare = {key: one._replace(most=None) if one.most == loose.get(key, _NEVER) else one for key, one in ranges.items()}
    sure = told(bare, replace(test, is_of_bits=False) if test else None, jump) or {}
    found = {} if is_new else {
        key: most for key, most in loose.items()
        if known.get(key, _ANY).most == most and sure.get(key, _ANY).most != most
    }  # fmt: skip
    for value in (test.value, *test.also) if is_new else ():
        was = bare.get(value.terms, _ANY).most
        if len(value.terms) == 1 and value == unknown(value.terms[0][0]) and (was is None or was > test.up_to):
            found |= {value.terms: test.up_to} if known.get(value.terms, _ANY).most == test.up_to else {}
    return found


def _told_of_one(ranges: Ranges, test: Test, jump: str) -> dict[Terms, Range] | None:
    value, number = test.value, test.number
    if test.is_of_start():
        return dict(ranges)
    if test.up_to is not None:
        return _told_by_ends(ranges, test, test.up_to, _TURNED.get(jump, jump) if test.is_turned else jump)
    if test.kind == "place" and jump not in ("je", "jne"):
        return _told_of_place(ranges, test, jump)
    if jump == "jne":
        return without(ranges, value, number, number)
    if jump in _SIGNS and not number:
        jump = _SIGNS[jump]
    elif test.kind == "result" and jump != "je":
        return dict(ranges)
    if jump in _UNSIGNED and test.kind == "number":
        return _told_unsigned(ranges, test, jump)
    known = _SIGNED.get(jump)
    if known is None:
        return dict(ranges)
    ends = (None if end is None else number + end for end in (known.least, known.most))
    return narrowed(ranges, value, *ends)


def _told_by_ends(ranges: Ranges, test: Test, most: int, jump: str) -> dict[Terms, Range] | None:
    """The same of a comparison with a number of which only the least and the most are known: what is the same as that
    has these ends as well."""
    if jump == "je":
        return narrowed(ranges, test.value, test.number, most)
    if test.number != most and jump not in _SIGNED and (jump not in _UNSIGNED or test.number < 0):
        return dict(ranges)
    number = most if jump in ("jl", "jle", "jb", "jbe") else test.number
    return _told_of_one(ranges, replace(test, number=number, up_to=None, is_turned=False, is_of_bits=False), jump)


def _told_unsigned(ranges: Ranges, test: Test, jump: str) -> dict[Terms, Range] | None:
    """The same where both sides are taken for numbers without a sign: those below 0 are then the greatest."""
    is_below = jump in ("jb", "jbe")
    first = test.number + (jump in ("jbe", "ja"))  # of the greater ones
    if test.number >= 0:
        return (narrowed if is_below else without)(ranges, test.value, 0, first - 1)
    return (without if is_below else narrowed)(ranges, test.value, first, -1)


def _told_of_place(ranges: Ranges, test: Test, jump: str) -> dict[Terms, Range] | None:
    """The same for how far something is from the start of a variable, once it was compared with a place there. It
    may be any number, and no pointer at all. The jumps compare whole addresses, and what is far enough on the other
    side of them all is less to one kind of jump and more to the other: two of the four then only tell that
    it is not close by on the wrong side. Whether it is a pointer that never gets further is told by `Spans`."""
    value, number = test.value, test.number + (jump in ("jbe", "ja", "jle", "jg"))
    if test.number < -_KEPT_FREE or number > _KEPT_FREE:
        return dict(ranges)
    if jump in ("jb", "jbe"):  # from address 0 on, which is no 2 GB ahead of any variable
        return narrowed(ranges, value, None, number - 1)
    if jump in ("jge", "jg"):  # up to the last address below 2 GB
        return narrowed(ranges, value, number, None)
    if jump in ("jae", "ja"):
        return without(ranges, value, -_KEPT_FREE, number - 1)
    if jump in ("jl", "jle"):
        return without(ranges, value, number, number + _KEPT_FREE - 1)
    return dict(ranges)
