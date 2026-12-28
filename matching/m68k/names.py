"""What the names in a function of a candidate mean, at each place where they stand.

A name may be a type outside of a function, a variable in one of its blocks, and a type again behind that
block. Whether a line declares something, and what the compiler works out by itself, hangs on which of
them it is at that place. So each name is kept with the part of the text that knows it.
"""
from __future__ import annotations

from collections import defaultdict
from functools import cached_property, partial
from typing import Callable, Iterator, Mapping, Sequence

from matching.cxx_source import ASSIGNMENTS, BUILTIN, FunctionSource, Range
from matching.m68k.header import HEADER
from modes.mode_a.lint_text import words_of
from projects.m68k.words import BESIDE, constants_of, declarations_of, names_declared, types_of

TYPE, CONSTANT, VALUE = "type", "constant", "value"  # a constant is a name from an `enum`
CHANGES = ASSIGNMENTS | {"++", "--"}
_TAGS = frozenset({"enum", "struct", "union"})
_KEYWORDS = BUILTIN - {"bool", "class"}  # those two are names like any other in C
_SIZES = frozenset({"sizeof", "_Alignof"})
_BEFORE_CASTS = frozenset("! ~ - + * &".split())  # behind these a cast may stand, unlike behind ++, -- and sizeof
_KIT = "\n".join(line for line in HEADER.splitlines() if not line.startswith("#"))
_CONDITIONS = frozenset({"if", "for", "while", "switch"})
_NO_TYPES = frozenset("return goto case default break continue sizeof if else for while do switch".split())
Known = Mapping[str, Sequence[tuple[int, int, str]]]  # for each name where it starts and ends to mean what


class NamedSource(FunctionSource):
    """One function, with the meaning of its names, and what of it is no code of a run."""

    def kind_of(self, at: int) -> str | None:
        """What the name at `at` means there. None for one that nothing in the text declares."""
        return self._look(self._inside, at)

    def _look(self, known: Known, at: int) -> str | None:
        name = self.word(at)
        if name in _KEYWORDS:
            return TYPE
        visible = [one for one in known.get(name, ()) if one[0] <= at < one[1]]
        return max(visible)[2] if visible else self._outside.get(name)  # the innermost starts last

    @cached_property
    def _outside(self) -> dict[str, str]:
        """What stands outside of functions, for all to see. What another function declares is no matter here."""
        parts = [texts for _, texts, _ in declarations_of(words_of(f"{_KIT}\n{self.text}"))]
        types = [names_declared(one) for one in parts if "typedef" in one]
        values = [names_declared(one) for one in parts if "typedef" not in one]
        found = dict.fromkeys(types_of([]).union(*types), TYPE)
        found |= dict.fromkeys(set().union(*map(constants_of, parts)), CONSTANT)
        return found | dict.fromkeys(set().union(*values), VALUE)

    @cached_property
    def _inside(self) -> Known:
        """What the function declares itself. Its lines are read in order, as each may name a type for the next."""
        found: dict[str, list[tuple[int, int, str]]] = defaultdict(list)
        look = partial(self._look, found)
        for name, start, end in self._enumerators():
            found[name].append((start, end, CONSTANT))
        for part in self.split(self.params_at + 1, self.close[self.params_at], ","):
            for name, start, kind in self._declared(*part, look):
                found[name].append((start, self.end_at, kind))
        for lo, hi in self._heads():
            if self._is_declaration(lo, look):
                for name, start, kind in self._declared(lo, hi, look):
                    found[name].append((start, self._scope_end(lo), kind))
        return dict(found)

    @cached_property
    def _scopes(self) -> list[Range]:
        """Blocks, and also conditions and loops with all that belongs to them, and each part of those."""
        found = []
        for stmt in self.statements():
            if stmt.kids or stmt.kind == "block":
                found += [(one.lo, one.hi) for one in (stmt, *(stmt.kids if stmt.kind != "block" else ()))]
        return found

    def _scope_end(self, at: int) -> int:
        return min((hi for lo, hi in self._scopes if lo <= at < hi), default=self.end_at)

    def _enumerators(self) -> Iterator[tuple[str, int, int]]:
        """Each name from an `enum { ... }`, wherever that stands, and from where to where it is known."""
        for at in range(self.params_at, self.end_at):
            opener = at + 1 + (self.word(at + 1) != "{")
            if self.word(at) == "enum" and self.word(opener) == "{":
                for lo, hi in self.split(opener + 1, self.close[opener], ","):
                    if lo < hi:
                        yield self.word(lo), hi, self._scope_end(at)

    def _declared(self, lo: int, hi: int, look: Callable[[int], str | None]) -> Iterator[tuple[str, int, str]]:
        """The names that a declaration gives, each with the place from which on it is known. That is
        before its value and behind its sizes."""
        at, has_type, kind = lo, False, VALUE
        while at < hi:
            word = self.word(at)
            if word in _TAGS:
                at += self.word(at + 1) != "{"
                at += self.word(at + 1) == "{" and self.close[at + 1] - at
                has_type = True
            elif word not in BESIDE:
                is_type = word in _KEYWORDS or not has_type and self.toks[at].kind == "name"
                if not is_type or look(at) in (CONSTANT, VALUE):  # without a type it is an `int`
                    break
                has_type = True
            elif word == "typedef":
                kind = TYPE
            at += 1
        for first, end in self.split(at, hi, ","):
            name = first
            while name < end and (self.word(name) in ("*", "(") or self.word(name) in BESIDE):
                name += 1
            if name < end and self.toks[name].kind == "name":
                yield self.word(name), next((at for at in self._outer(first, end) if self.word(at) == "="), end), kind

    def _outer(self, lo: int, hi: int) -> Iterator[int]:
        """The tokens that stand in no bracket."""
        while lo < hi:
            yield lo
            lo = self.step(lo)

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

    def declares(self, at: int) -> bool:
        """Whether the statement that starts at `at` is a declaration."""
        return self._is_declaration(at, self.kind_of)

    def _is_declaration(self, at: int, look: Callable[[int], str | None]) -> bool:
        first = self.toks[at]
        if first.kind != "name" or first.text in _NO_TYPES:
            return False
        kind = TYPE if first.text in BESIDE else look(at)
        return kind == TYPE or kind is None and self.toks[at + 1].kind == "name"

    # --- what is no code of a run -------------------------------------------------------------

    @cached_property
    def unread(self) -> set[int]:
        """The tokens that are no code of a run: sizes, labels, and what the compiler has to work out."""
        found: set[int] = set()
        for lo, hi in self._fixed():
            found |= set(range(lo, hi))
        for lo, hi in self._bounds():
            if self.is_constant(lo + 1, hi, found):
                found |= set(range(lo, hi))
        return found

    def is_constant(self, lo: int, hi: int, unread: set[int]) -> bool:
        """Whether a compiler can work a value out, which then calls, reads and changes nothing."""
        for at in set(range(lo, hi)) - unread:
            word = self.word(at)
            if word in CHANGES or word == ",":
                return False
            if self.toks[at].kind != "name" or self.word(at - 1) in _TAGS:
                continue
            if self.kind_of(at) not in (TYPE, CONSTANT) or self.word(at + 1) in ("(", "[", ".", "->"):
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
            if not self.declares(lo):
                continue
            is_value = False
            while lo < hi:
                word = self.word(lo)
                is_value = word == "=" or is_value and word != ","
                if word == "[" and not is_value:
                    yield lo, self.close[lo]
                lo = lo + 1 if word == "(" and not is_value else self.step(lo)

    def _is_type(self, at: int) -> bool:
        """Whether the parenthesis at `at` holds a type. A value cannot start with the name of one."""
        return self.word(at) == "(" and self.kind_of(at + 1) == TYPE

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
