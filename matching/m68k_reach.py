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
from functools import cached_property
from typing import Iterable, Iterator

from matching.cxx_source import ASSIGNMENTS, BUILTIN, Edit, FunctionSource, Range, SourceError, Stmt
from matching.m68k_header import HEADER
from modes.lint_text import blanked, functions, joined, line_of, words_of
from modes.mode_c_mutants import Mutant, c_mutants, numbered
from projects.m68k_macros import expanded, uncommented
from projects.m68k_words import constants_of, declarations_of, names_declared, parts_of, types_of

REACH = "dp_reach"  # of the harness. No candidate can name it
MOST_PLACES = 256  # in one probe
_CHARACTER = re.compile(r"((?<!\w)(?:u8|[LuU]))?'((?:\\.|[^'\\\n])+)'")
_ONE_CHARACTER = re.compile(r"\\(?:x([0-9a-fA-F]+)|([0-7]{1,3})|(.))|(.)")
_ESCAPED = {"n": 10, "t": 9, "r": 13, "a": 7, "b": 8, "f": 12, "v": 11}
_TAGS = frozenset({"enum", "struct", "union"})
_SIZES = frozenset({"sizeof", "_Alignof"})
_BEFORE_CASTS = frozenset("! ~ - + * &".split())  # behind these a cast may stand, unlike behind ++, -- and sizeof
_CHANGES = ASSIGNMENTS | {"++", "--"}
_KIT = "\n".join(line for line in HEADER.splitlines() if not line.startswith("#"))
_CONDITIONS = frozenset({"if", "for", "while", "switch"})
_HOLDERS = _CONDITIONS | {"do"}
_DECLARE = BUILTIN | {"static", "typedef", "register", "auto"}
_NO_TYPES = frozenset("return goto case default break continue sizeof if else for while do switch".split())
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


class _Branches(FunctionSource):
    """One function, and the places in it that a condition or a jump may keep a run from."""

    @cached_property
    def unread(self) -> set[int]:
        """The tokens that are no code of a run: sizes, labels, and what the compiler has to work out."""
        found: set[int] = set()
        for lo, hi in self._fixed():
            found |= set(range(lo, hi))
        for lo, hi in self._bounds():  # what looks like one may be the index of a product, as in `a * b[c]`
            if self._is_constant(lo + 1, hi, found):
                found |= set(range(lo, hi))
        return found

    def _is_constant(self, lo: int, hi: int, unread: set[int]) -> bool:
        """Whether a compiler can work a value out, which then calls, reads and changes nothing."""
        known = self.types | self.constants
        for at in set(range(lo, hi)) - unread:
            word = self.word(at)
            if word in _CHANGES or word == ",":
                return False
            if self.toks[at].kind == "name" and (
                word not in known or self.word(at + 1) in ("(", "[", ".", "->")
            ):
                return False
        return True

    def _fixed(self) -> Iterator[Range]:
        """What a word or a bracket tells to be none, wherever it stands."""
        for at in range(self.body_at, self.end_at):
            word, after = self.word(at), self.word(at + 1)
            if word in _TAGS:
                opener = at + 1 if after == "{" else at + 2
                if self.word(opener) == "{":  # its members, not what is declared with it
                    yield opener, self.close[opener]
            elif word == "static":
                end = at
                while self.word(end) not in (";", ""):
                    end = self.step(end)
                yield at, end
            elif word in _SIZES:
                yield at, self._operand_of_size(at)
            elif word == "case":
                yield at, next(self._colons(at + 1, self.end_at), at)
            elif word == "(" and self.word(self.close[at] + 1) == "{" and self.word(at - 1) not in _CONDITIONS:
                yield at, self.close[at]  # the type of a literal
            elif word in ("{", ",") and after in (".", "["):
                end = at + 1  # where in a list a value goes
                while self.word(end) in (".", "["):
                    end = self.step(end) if self.word(end) == "[" else end + 2
                yield at, end

    def _bounds(self) -> Iterator[Range]:
        """The sizes of arrays, in each part of a declaration."""
        for lo, hi in self._heads():
            if not self._declares(lo):
                continue
            is_value = False
            while lo < hi:
                word = self.word(lo)
                is_value = word == "=" or is_value and word != ","
                if word == "[" and not is_value:
                    yield lo, self.close[lo]
                lo = lo + 1 if word == "(" and not is_value else self.step(lo)

    def _heads(self) -> Iterator[Range]:
        """The statements that may declare something, and the first part of a loop's header."""
        for stmt in self.statements():
            if stmt.kind in ("decl", "expr"):
                lo, hi = stmt.lo, stmt.hi - 1
            elif stmt.kind == "for":
                lo, hi = self.split(*stmt.cond, ";")[0]
            else:
                continue
            if lo < hi:
                yield lo, hi

    def _declares(self, at: int) -> bool:
        return self.word(at) not in self._values and self._may_declare(at)

    def _may_declare(self, at: int) -> bool:
        """The same, where it is not yet known which names stand for a value."""
        first, after = self.toks[at], self.toks[at + 1]
        if first.kind != "name" or first.text in _NO_TYPES:
            return False
        return first.text in _DECLARE or after.kind == "name" or first.text in self._written and after.text in ("*", "(")

    def _texts(self, lo: int, hi: int) -> list[str]:
        return [one.text for one in self.toks[lo:hi]]

    @cached_property
    def _outside(self) -> list[list[str]]:
        """What stands outside of functions, for all to see. What another function declares is no matter here."""
        return [texts for _, texts, _ in declarations_of(words_of(f"{_KIT}\n{self.text}"))]

    @cached_property
    def _written(self) -> frozenset[str]:
        """The names of types, in the function or outside. One may stand for a value as well."""
        here = words_of(self.text, self.toks[self.name_at].start, self.toks[self.end_at - 1].end)
        return types_of(here).union(*(names_declared(one) for one in self._outside if "typedef" in one))

    @cached_property
    def _values(self) -> set[str]:
        """The names of variables, of parameters and of functions."""
        found = [one for one in self._outside if "typedef" not in one]
        found += parts_of(self._texts(self.params_at + 1, self.close[self.params_at]))
        heads = [self._texts(*one) for one in self._heads() if self._may_declare(one[0])]
        return set().union(*map(names_declared, found + [one for one in heads if "typedef" not in one]))

    @cached_property
    def constants(self) -> frozenset[str]:
        """The names from an `enum`. As with a type, one that means a value too, wherever that is, is none."""
        here = self._texts(self.params_at, self.end_at)
        return frozenset(set().union(*map(constants_of, [*self._outside, here])) - self._values)

    @cached_property
    def types(self) -> frozenset[str]:
        return (self._written | BUILTIN) - self._values - self.constants

    def _is_type(self, at: int) -> bool:
        """Whether the parenthesis at `at` holds a type. A value cannot start with the name of one."""
        return self.word(at) == "(" and self.word(at + 1) in self.types | _TAGS

    def _operand_of_size(self, at: int) -> int:
        """Where the operand of the `sizeof` at `at` ends. It may be a type or a value, and need no parentheses."""
        may_cast = False
        while True:
            word = self.word(at)
            if word in _BEFORE_CASTS or word in ("++", "--") or word in _SIZES:
                may_cast = word in _BEFORE_CASTS
                at += 1
            elif may_cast and self._is_type(at) and self.word(self.close[at] + 1) != "{":
                at = self.step(at)
            else:
                break
        is_size = self._is_type(at) and self.word(self.close[at] + 1) != "{"  # of a type, and so it ends here
        at = self.step(at)
        while not is_size and (word := self.word(at)) in ("[", "(", "{", ".", "->", "++", "--"):
            at = at + 2 if word in (".", "->") else self.step(at)
        return at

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
        if stmt.kind == "switch" and self.word(stmt.kids[0].lo - 1) != ":":
            yield from self._before_labels(stmt.kids[0])
        if stmt.kind == "do" and not self._is_constant(*stmt.cond, self.unread):
            if any(self.word(at) in _LEAVES for at in range(stmt.kids[0].lo, stmt.kids[0].hi)):
                yield Place(*stmt.cond, "(", ")")
        for kid in stmt.kids if stmt.kind in _HOLDERS else ():
            # Into a `switch` only a label leads, and a `do` runs at least once where it is come to.
            if stmt.kind not in ("switch", "do") or self.word(kid.lo - 1) == ":":
                if kid.kind != "block" and self.word(kid.lo) != ";":
                    yield Place(kid.lo, kid.hi, "{", "}")
                elif kid.kind == "block" and kid.kids:
                    yield Place(kid.lo + 1, kid.hi - 1)
        if stmt.kind == "for":
            lo, hi = self.split(*stmt.cond, ";")[-1]
            if hi > lo:
                body = stmt.kids[0]
                yield Place(lo, hi, "(", ")", behind=body.lo + (body.kind == "block"))

    def _before_labels(self, stmt: Stmt, end: int = 0) -> Iterator[Place]:
        """What of the body of a `switch` stands before the first label that leads into it, in a loop as
        well. In a block it goes on to `end`. The rest of a `while` runs behind the label."""
        if stmt.kind == "block":
            for number, kid in enumerate(stmt.kids):
                if kid.kind == "label":
                    break
                if not self._is_idle(kid):
                    rest = (one.lo for one in stmt.kids[number:] if one.kind == "label")
                    yield from self._before_labels(kid, next(rest, stmt.hi - 1))
                    break
        elif stmt.kind == "do" and self._is_led_into(stmt):
            if self.word(stmt.kids[0].lo - 1) != ":":
                yield from self._before_labels(stmt.kids[0])
        elif stmt.kind == "while" and self._is_led_into(stmt):
            return
        elif stmt.kind == "for" and self._is_led_into(stmt) and self.word(stmt.cond[0]) == ";":
            return
        elif not self._is_idle(stmt):
            yield Place(stmt.lo, end) if end else Place(stmt.lo, stmt.hi, "{", "}")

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
        return self._declares(stmt.lo) or not words & (_CHANGES | {"("})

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
            other is not one and other.function == one.function
            and (other.lo == one.behind or other.lo <= one.lo and one.hi <= other.hi)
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
