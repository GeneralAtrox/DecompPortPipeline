"""Small wrong versions of a function. A judge that accepts one of them has not looked closely enough.

The nine operators are those of PortPipeline's mutation check. Each mutant differs in one place, has
an id that stays the same as long as the function does, and is drawn by a seed, so that a verdict can
be repeated. A mutant that behaves the same can be tagged as such, by name and with the reason.
"""
from __future__ import annotations

import hashlib
import random
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable, Iterator, Mapping, Sequence

from matching.cxx_source import ASSIGNMENTS, Edit, FunctionSource

OPERATORS = (
    "relop", "arith", "bitwise", "shift", "const", "negate", "delete", "swap_args", "return0",
)  # fmt: skip
SWAPS = {
    "relop": {"<": "<=", "<=": "<", ">": ">=", ">=": ">", "==": "!=", "!=": "=="},
    "arith": {"+": "-", "-": "+", "+=": "-=", "-=": "+=", "++": "--", "--": "++"},
    "bitwise": {"&": "|", "|": "&", "&=": "|=", "|=": "&="},
    "shift": {"<<": ">>", ">>": "<<", "<<=": ">>=", ">>=": "<<="},
}
_ALSO_UNARY = frozenset("+-&")
_INTEGER = re.compile(r"(0[xX][0-9a-fA-F]+|\d+)([uUlL]*)")
_FLOAT = re.compile(r"(\d+\.\d*|\.\d+)([fFlL]?)")
_ZERO = re.compile(r"(?:0[xX]0+|0+|0*\.0*[fF]?)[uUlL]*|false|FALSE|NULL")
_NO_OPERANDS = frozenset("return case else goto throw".split())


@dataclass(frozen=True)
class Mutant:
    """`change` is what was there and what stands there now."""

    operator: str
    line: int
    change: tuple[str, str]
    source: str
    number: int = 0  # among those with the same operator, line and change

    @property
    def id(self) -> str:
        text = "|".join((self.operator, *self.change, str(self.line), str(self.number)))
        return f"{self.operator}-{self.line}-{hashlib.sha256(text.encode()).hexdigest()[:8]}"


@dataclass(frozen=True)
class EquivalentTag:
    """A person's word that a mutant behaves as the function does: which one, why, and who says so."""

    mutant_id: str
    reason: str
    tagged_by: str


class _Mutator:
    def __init__(self, source: str, function: str) -> None:
        self.fn = FunctionSource(source, function)
        self.opener = {close: at for at, close in self.fn.close.items()}

    def all(self) -> Iterator[tuple[str, Edit]]:
        fn = self.fn
        skipped = set()
        for stmt in fn.statements():
            if stmt.kind == "label":
                skipped |= set(range(stmt.lo, stmt.hi))
        for at in range(fn.body_at + 1, fn.end_at - 1):
            if at not in skipped:
                yield from self._token(at)
        for stmt in fn.statements():
            if stmt.kind in ("if", "while", "do") and stmt.cond:
                yield "negate", fn.edit(*stmt.cond, f"!({fn.span(*stmt.cond)})")
            elif stmt.kind == "expr" and self._has_effect(stmt.lo, stmt.hi):
                yield "delete", fn.edit(stmt.lo, stmt.hi, ";")
            elif stmt.kind == "return" and stmt.hi - stmt.lo > 2:
                value = stmt.lo + 1, stmt.hi - 1
                if not _ZERO.fullmatch(fn.span(*value)):
                    yield "return0", fn.edit(*value, "0")

    def _token(self, at: int) -> Iterator[tuple[str, Edit]]:
        fn, token = self.fn, self.fn.toks[at]
        for operator, swap in SWAPS.items():
            if (new := swap.get(token.text)) and token.kind == "punct" and self._is_operator(at):
                yield operator, fn.edit(at, at + 1, new)
        if token.kind == "number" and not self._is_dimension(at):
            if found := _INTEGER.fullmatch(token.text):
                value = int(found[1], 16 if found[1][:2] in ("0x", "0X") else 10)
                step = -1 if value and hashlib.sha256(f"{at}{token.text}".encode()).digest()[0] % 2 else 1
                shown = hex(value + step) if found[1][:2] in ("0x", "0X") else str(value + step)
                yield "const", fn.edit(at, at + 1, shown + found[2])
            elif found := _FLOAT.fullmatch(token.text):
                yield "const", fn.edit(at, at + 1, f"{float(found[1]) + 1.0}{found[2]}")
        if token.text == "(" and fn.toks[at - 1].kind == "name" and fn.word(at - 1) not in _NO_OPERANDS:
            parts = fn.split(at + 1, fn.close[at], ",")
            for one, two in zip(parts, parts[1:]):
                if one[1] > one[0] and two[1] > two[0] and fn.span(*one) != fn.span(*two):
                    yield "swap_args", fn.edit(one[0], two[1], f"{fn.span(*two)}, {fn.span(*one)}")
                    break

    def _is_operator(self, at: int) -> bool:
        """False for the sign, the address and the like, which have no value before them."""
        if self.fn.word(at) not in _ALSO_UNARY:
            return True
        before = self.fn.toks[at - 1]
        if before.text == ")":
            return not self.fn.is_cast(self.opener[at - 1])
        return before.text == "]" or before.kind in ("name", "number") and before.text not in _NO_OPERANDS

    def _is_dimension(self, at: int) -> bool:
        """The size of a declared array."""
        fn = self.fn
        if fn.word(at - 1) != "[" or fn.word(at + 1) != "]":
            return False
        return any(stmt.kind == "decl" and stmt.lo <= at < stmt.hi and fn.word(at + 2) in (";", ",", "[")
                   for stmt in fn.statements())  # fmt: skip

    def _has_effect(self, lo: int, hi: int) -> bool:
        words = {self.fn.word(at) for at in range(lo, hi)}
        return bool(words & (ASSIGNMENTS | {"++", "--", "("}))


def numbered(found: Iterable[tuple[str, int, tuple[str, str], str]]) -> list[Mutant]:
    """Mutants from (operator, line, change, source); equal ones on a line are told apart."""
    seen: dict[tuple, int] = defaultdict(int)
    mutants = []
    for operator, line, change, source in found:
        key = operator, line, change
        mutants.append(Mutant(operator, line, change, source, seen[key]))
        seen[key] += 1
    return mutants


def c_mutants(source: str, function: str) -> list[Mutant]:
    """Every mutant of one function of a C or C++ source."""
    mutator = _Mutator(source, function)

    def one(operator: str, edit: Edit) -> tuple[str, int, tuple[str, str], str] | None:
        text = mutator.fn.with_edits([edit])
        if text is None:
            return None
        line = source.count("\n", 0, edit[0]) + 1
        return operator, line, (source[edit[0] : edit[1]], edit[2]), text

    return numbered(filter(None, (one(*found) for found in mutator.all())))


def draw(mutants: Sequence[Mutant], seed: int = 1) -> list[Mutant]:
    """All mutants in the order they are tried: one of each operator in turn, chosen by the seed."""
    groups = {name: [m for m in mutants if m.operator == name] for name in OPERATORS}
    chance = random.Random(seed)
    for group in groups.values():
        chance.shuffle(group)
    longest = max(map(len, groups.values()), default=0)
    return [group[turn] for turn in range(longest) for group in groups.values() if turn < len(group)]


def tag_problems(tags: Sequence[EquivalentTag], verdicts: Mapping[str, str]) -> list[str]:
    """Tags that say nothing, or are wrong. `verdicts` maps the mutants that ran to how they ended."""
    found = []
    for tag in tags:
        if not tag.reason.strip() or not tag.tagged_by.strip():
            found.append(f"the tag of {tag.mutant_id} lacks a reason or a name")
        elif (verdict := verdicts.get(tag.mutant_id)) is None:
            found.append(f"{tag.mutant_id} is tagged, but no such mutant ran")
        elif verdict == "killed":
            found.append(f"{tag.mutant_id} is tagged as equivalent, but it behaves differently")
    return found
