"""Which branches of a candidate its vectors come to.

Mutants are drawn, sixteen of them, so one may miss the branch that no vector opens. A probe does not:
it is the candidate with a note at the start of each of its branches, in every function that the routine
can call. Built and run beside the candidate, it tells which notes were never reached. What stands there
was never compared with anything.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, replace
from functools import cached_property
from typing import Iterable, Iterator

from matching.cxx_source import Edit, FunctionSource, SourceError, Stmt
from modes.lint_text import blanked, functions, joined, line_of
from modes.mode_c_mutants import Mutant, c_mutants, numbered
from projects.m68k_macros import expanded, uncommented

REACH = "dp_reach"  # of the harness. No candidate can name it
MOST_PLACES = 256  # in one probe
_CHARACTER = re.compile(r"'(\\?)([^\\\n])([^'\n]*)'")
_ESCAPED = {"n": 10, "t": 9, "r": 13, "a": 7, "b": 8, "f": 12, "v": 11}
_LEAVES = frozenset({"return", "break", "continue", "goto"})
_ENDS = {"&&": frozenset({"&&", "||", "?", ":", ","}), "||": frozenset({"||", "?", ":", ","})}


@dataclass(frozen=True)
class Place:
    """The start of a branch, and the tokens that only run when it does. `ending` closes what the note
    opens, where the branch is an expression or a statement without braces."""

    lo: int
    hi: int
    opening: str = ""
    ending: str = ""
    function: str = ""
    offset: int = 0


@dataclass(frozen=True)
class Probe:
    source: str
    places: tuple[Place, ...]


def live_functions(code: str, symbol: str) -> list[str]:
    """The routine, and what it can come to of the functions in the text."""
    found = {one.name: one for one in functions(code)}
    pending, live = [symbol], []
    while pending:
        if (name := pending.pop()) in found and name not in live:
            live.append(name)
            pending += [word.text for word in found[name].words]
    return live


def _number(match: re.Match[str]) -> str:
    """A character as the number that it is, so that nothing is lost with the text of literals."""
    escape, first, rest = match.groups()
    if escape and first == "x":
        value = int(rest or "0", 16)
    elif escape and first.isdigit():
        value = int(first + rest, 8)
    else:
        value = _ESCAPED.get(first, ord(first)) if escape else ord(first)
    return str(value - 256 if 128 <= value < 256 else value)


def plain(source: str) -> str:
    """The source as the compiler reads it: without comments, directives and macros."""
    return expanded(blanked(_CHARACTER.sub(_number, uncommented(joined(source)))))[0]


class _Branches(FunctionSource):
    """One function, and the places in it that a condition or a jump may keep a run from."""

    @cached_property
    def unread(self) -> set[int]:
        """The tokens of expressions that are no code: sizes, labels, and what the compiler works out."""
        found: set[int] = set()
        for stmt in self.statements():
            if stmt.kind == "decl" and {"static", "enum"} & {self.word(at) for at in range(stmt.lo, stmt.hi)}:
                found |= set(range(stmt.lo, stmt.hi))
            elif stmt.kind == "decl":
                for at in range(stmt.lo, stmt.hi):
                    if self.word(at) == "[" and "=" not in map(self.word, range(stmt.lo, at)):
                        found |= set(range(at, self.close[at]))
        for at in range(self.body_at, self.end_at):
            if self.word(at) == "sizeof" and self.word(at + 1) == "(":
                found |= set(range(at, self.close[at + 1]))
            elif self.word(at) == "case":
                end = next((one for one in range(at, self.end_at) if self.word(one) == ":"), at)
                found |= set(range(at, end))
        return found

    def places(self) -> Iterator[Place]:
        yield from self._of_statement(self.body)
        for at in range(self.body_at, self.end_at):
            if self.word(at) in ("?", "&&", "||") and at not in self.unread:
                yield from self._of_operator(at)

    def _of_statement(self, stmt: Stmt) -> Iterator[Place]:
        for kid in stmt.kids:
            yield from self._of_statement(kid)
        if stmt.kind == "block":
            yield from self._behind_jumps(stmt)
        elif stmt.kind in ("if", "for", "while"):
            for kid in stmt.kids:
                if kid.kind != "block" and self.word(kid.lo) != ";":
                    yield Place(kid.lo, kid.hi, "{", "}")
                elif kid.kind == "block" and kid.kids:
                    yield Place(kid.lo + 1, kid.hi - 1)

    def _behind_jumps(self, block: Stmt) -> Iterator[Place]:
        """In a block, what follows a label or a statement that may leave it."""
        is_behind, end = False, block.hi - 1
        for number, kid in enumerate(block.kids):
            if kid.kind == "label":
                is_behind = True
                continue
            if is_behind:
                rest = (one.lo for one in block.kids[number:] if one.kind == "label")
                yield Place(kid.lo, next(rest, end))
            is_behind = any(self.word(at) in _LEAVES for at in range(kid.lo, kid.hi))

    def _of_operator(self, at: int) -> Iterator[Place]:
        if self.word(at) == "?":
            colon = next(self._colons(at + 1, self.end_at), None)
            if colon is None:
                raise SourceError(f"no colon for the ? at {self.toks[at].start}")
            yield Place(at + 1, colon, "(", ")")
            yield Place(colon + 1, self._operand_end(colon + 1, frozenset({":", ","})), "(", ")")
        else:
            yield Place(at + 1, self._operand_end(at + 1, _ENDS[self.word(at)]), "(", ")")

    def _operand_end(self, at: int, ends: frozenset[str]) -> int:
        """Where the operand that starts at `at` ends. A `?` in one takes the next colon with it."""
        pending = 0
        while self.word(at) not in (";", ")", "]", "}", ""):
            word = self.word(at)
            if word in ends and not (pending and word == ":"):
                break
            pending += (word == "?") - (word == ":")
            at = self.step(at)
        return at


def probes(source: str, symbol: str) -> list[Probe]:
    """Raises SourceError for a text that cannot be read."""
    text = plain(source)
    marked: list[tuple[_Branches, Place]] = []
    for name in live_functions(text, symbol):
        one = _Branches(text, name)
        found = sorted(set(one.places()), key=lambda place: (place.lo, -place.hi))
        marked += [(one, replace(place, function=name, offset=one.toks[place.lo].start)) for place in found]
    return [_probe(text, marked[at : at + MOST_PLACES]) for at in range(0, len(marked), MOST_PLACES)]


def _probe(text: str, marked: list[tuple[_Branches, Place]]) -> Probe:
    before, behind = defaultdict(str), defaultdict(str)
    for number, (one, place) in enumerate(marked):
        note = f"{REACH}({number}u)" + ("," if place.opening == "(" else ";")
        before[one.toks[place.lo].start] += f"{place.opening}{note} "
        if place.ending:
            behind[one.toks[place.hi - 1].end] += place.ending
    edits: list[Edit] = [(at, at, new) for at, new in (*before.items(), *behind.items())]
    changed = marked[0][0].with_edits(edits)
    head = f'#include "gen_native.h"\nvoid {REACH}(u32 place);\n'
    return Probe(head + changed, tuple(place for _, place in marked))


def unreached(source: str, probe: Probe, reached: Iterable[int]) -> list[str]:
    """What to say of each branch that no run came to. One inside of another is not told."""
    known = 0
    for bits in reached:
        known |= bits
    missed = [place for number, place in enumerate(probe.places) if not known >> number & 1]
    text = plain(source)
    return [
        f"line {line_of(text, one.offset)}: no vector comes to this branch of {one.function},"
        " so nothing shows that it is right"
        for one in missed
        if not any(
            other is not one and other.function == one.function and other.lo <= one.lo and one.hi <= other.hi
            for other in missed
        )
    ]  # fmt: skip


def routine_mutants(source: str, symbol: str) -> list[Mutant]:
    """The mutants of the routine and of all functions of the text that it can call. Raises SourceError."""
    found = c_mutants(source, symbol)
    code = blanked(uncommented(joined(source)))
    written = {one.name for one in functions(code)}
    for name in live_functions(plain(source), symbol):
        if name != symbol and name in written:
            found += c_mutants(source, name)
    return numbered((one.operator, one.line, one.change, one.source) for one in found)
