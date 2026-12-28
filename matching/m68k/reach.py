"""Which branches of a candidate its vectors come to.

Mutants are drawn, sixteen of them, so one may miss the branch that no vector opens. A probe does not:
it is the candidate with a note at the start of each of its branches, in every function that the routine
can call. Built and run beside the candidate, it tells which notes were never reached. What stands there
was never compared with anything.
"""
from __future__ import annotations

import functools
import re
from collections import defaultdict
from dataclasses import dataclass, replace
from typing import Generator, Iterable, Iterator

from matching.cxx_source import Edit, Range, SourceError, Stmt
from matching.m68k.names import CHANGES, NamedSource
from modes.mode_a.lint_text import blanked, functions, joined, line_of
from modes.mode_c.mutants import Mutant, c_mutants, numbered
from projects.m68k.macros import expanded, uncommented

REACH = "dp_reach"  # of the harness. No candidate can name it
MOST_PLACES = 256  # in one probe
_CHARACTER = re.compile(r"((?<!\w)(?:u8|[LuU]))?'((?:\\.|[^'\\\n])+)'")
_ONE_CHARACTER = re.compile(r"\\(?:x([0-9a-fA-F]+)|([0-7]{1,3})|(.))|(.)")
_ESCAPED = {"n": 10, "t": 9, "r": 13, "a": 7, "b": 8, "f": 12, "v": 11}
_HOLDERS = frozenset({"if", "for", "while", "switch", "do"})
_LEAVES = frozenset({"return", "break", "continue", "goto"})
_ENDS = {"&&": frozenset({"&&", "||", "?", ":", ","}), "||": frozenset({"||", "?", ":", ","})}
# What is known of a place in the text, once every note before it was reached:
_SURE = "a run comes to it"
_LED = "only a label or a condition leads to it"
_OPEN = "nothing, as there was a jump before it, or a label that leads past what stands there"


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
    behind: int = -1  # where the place starts without which this one is not come to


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
    """A character as the number that it is, so that nothing is lost with the text of literals. Of
    several the first is the highest byte, and a plain one has a sign."""
    values = []
    for number, octal, escaped, plain_one in _ONE_CHARACTER.findall(match[2]):
        if number or octal:
            values.append(int(number, 16) if number else int(octal, 8))
        else:
            values.append(ord(plain_one) if plain_one else _ESCAPED.get(escaped, ord(escaped)))
    value = functools.reduce(lambda high, low: high << 8 | low, values)
    sign = 0 if match[1] or len(values) in (2, 3) else 0x80000000 if len(values) > 3 else 0x80
    return f" {value - 2 * sign if value & sign else value} "


def plain(source: str) -> str:
    """The source as the compiler reads it: without comments, directives and macros."""
    return expanded(blanked(_CHARACTER.sub(_number, uncommented(joined(source)))))[0]


class _Branches(NamedSource):
    """One function, and the places in it that a condition or a jump may keep a run from."""

    def places(self) -> Iterator[Place]:
        yield from self._of_statement(self.body, _SURE)
        for at in range(self.body_at, self.end_at):
            if self.word(at) in ("?", "&&", "||") and at not in self.unread:
                yield from self._of_operator(at)

    def _of_statement(self, stmt: Stmt, known: str, end: int = 0) -> Generator[Place, None, str]:
        """The places in a statement of whose start `known` is known. What is known behind it comes back.
        In a block a place goes on to `end`; elsewhere it needs braces.

        A note is only ever missed where no run comes, so one too many does no harm to right C. One is
        left out just where the notes before it tell the same."""
        if stmt.kind == "label":
            return _LED
        if known == _OPEN:
            if self._is_idle(stmt):
                return _OPEN
            if self._is_led_into(stmt) and self._starts_with_nothing(stmt):
                yield from self._of_parts(stmt, _OPEN)
                return _OPEN
        if known != _SURE:
            yield Place(stmt.lo, end) if end else Place(stmt.lo, stmt.hi, "{", "}")
        yield from self._of_parts(stmt, _SURE)
        return _OPEN if any(self.word(at) in _LEAVES for at in range(stmt.lo, stmt.hi)) else _SURE

    def _of_parts(self, stmt: Stmt, known: str) -> Generator[Place, None, str]:
        """The places inside of a statement. What is known behind its last part comes back."""
        if stmt.kind == "block":
            for number, kid in enumerate(stmt.kids):
                rest = (one.lo for one in stmt.kids[number:] if one.kind == "label")
                known = yield from self._of_statement(kid, known, next(rest, stmt.hi - 1))
            return known
        if stmt.kind not in _HOLDERS:
            return known
        is_open = stmt.kind != "switch" and not self._is_fixed(stmt)
        step = self.split(*stmt.cond, ";")[-1] if stmt.kind == "for" else (0, 0)
        if stmt.kind in ("while", "for") and is_open and known != _SURE:  # a label leads past its first test
            yield Place(*self._tested(stmt), "(", ")", behind=step[0] or -1)
        for kid in stmt.kids:
            if self.word(kid.lo - 1) == ":":
                start = _LED
            elif stmt.kind == "do":
                start = known
            elif not is_open and (stmt.kind == "switch" or self._is_led_into(kid)):
                start = _OPEN  # into a `switch`, or by a condition that is always the same, only a label leads
            elif self.word(kid.lo) == ";" or kid.kind == "block" and not kid.kids:
                continue
            else:
                start = _LED
            known = yield from self._of_statement(kid, start)
        if stmt.kind == "do" and is_open and known != _SURE:
            yield Place(*self._tested(stmt), "(", ")")
        if step[0] < step[1]:
            yield Place(*step, "(", ")", behind=stmt.kids[0].lo)
        return known

    def _tested(self, stmt: Stmt) -> Range:
        """The condition of an `if` or of a loop."""
        return self.split(*stmt.cond, ";")[1] if stmt.kind == "for" else stmt.cond

    def _is_fixed(self, stmt: Stmt) -> bool:
        """Whether that condition is none, as the compiler knows its value."""
        return self.is_constant(*self._tested(stmt), self.unread)

    def _starts_with_nothing(self, stmt: Stmt) -> bool:
        """Whether nothing has to run at the start of a statement before what is inside of it. The test
        of a `while` or a `for` has a place of its own."""
        if stmt.kind == "for":
            return self.word(stmt.cond[0]) == ";"
        return stmt.kind in ("block", "do", "while") or stmt.kind == "if" and self._is_fixed(stmt)

    def _is_led_into(self, stmt: Stmt) -> bool:
        """Whether there is a label somewhere inside of a statement."""
        return any(one.kind == "label" or one is not stmt and self.word(one.lo - 1) == ":" for one in stmt.walk())

    def _is_idle(self, stmt: Stmt) -> bool:
        """Whether a statement does nothing in a run, such as a declaration without a value."""
        if stmt.kind == "block":
            return all(map(self._is_idle, stmt.kids))
        words = {self.word(at) for at in range(stmt.lo, stmt.hi) if at not in self.unread}
        if stmt.kind not in ("decl", "expr") or "=" in words:
            return False
        return self.declares(stmt.lo) or not words & (CHANGES | {"("})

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
        for number, one in enumerate(missed)
        if not any(_tells(other, one, at < number) for at, other in enumerate(missed) if at != number)
    ]


def _tells(other: Place, one: Place, is_first: bool) -> bool:
    """Whether what is said of `other` holds for `one` too. Of two with the same range the first is told."""
    if other.function != one.function:
        return False
    is_same = (other.lo, other.hi) == (one.lo, one.hi)
    return other.lo == one.behind or other.lo <= one.lo and one.hi <= other.hi and (is_first or not is_same)


def routine_mutants(source: str, symbol: str) -> list[Mutant]:
    """The mutants of the routine and of all functions of the text that it can call. Raises SourceError."""
    found = c_mutants(source, symbol)
    code = blanked(uncommented(joined(source)))
    written = {one.name for one in functions(code)}
    for name in live_functions(plain(source), symbol):
        if name != symbol and name in written:
            found += c_mutants(source, name)
    return numbered((one.operator, one.line, one.change, one.source) for one in found)
