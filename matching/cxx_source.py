"""A small, tolerant reader of C and C++ text: tokens, one function's statements, and expressions.

It serves source rewriting, not compiling. What it does not understand it leaves alone: a rewrite
that would touch a preprocessor line, or that needs a type which the text does not show, is not
made. Whether a rewrite is right is decided by the compiled bytes, never here.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cached_property
from typing import Iterable, Iterator, NamedTuple

_TOKEN = re.compile(
    r"(?P<space>\s+)|(?P<comment>//[^\n]*|/\*.*?\*/)|(?P<directive>\#(?:\\\r?\n|[^\n])*)"
    r"|(?P<string>L?\"(?:\\.|[^\"\\\n])*\"|L?'(?:\\.|[^'\\\n])*')"
    r"|(?P<number>\.?\d(?:[eE][+-]|[\w.])*)|(?P<name>[A-Za-z_$][\w$]*)"
    r"|(?P<punct>->\*|\.\.\.|<<=|>>=|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^]=|::|[^\w\s])",
    re.DOTALL,
)
_CLOSERS = {")": "(", "]": "[", "}": "{"}
PRECEDENCE = {
    op: level
    for level, ops in enumerate(
        ("||", "&&", "|", "^", "&", "== !=", "< > <= >=", "<< >>", "+ -", "* / %"), 1
    )
    for op in ops.split()
}
ASSIGNMENTS = frozenset("= += -= *= /= %= &= |= ^= <<= >>=".split())
BUILTIN = frozenset(
    "void bool char short int long float double signed unsigned __int8 __int16 __int32 __int64 "
    "const volatile struct class enum union".split()
)
_NOT_TYPES = frozenset(
    "return goto delete throw new else case default break continue sizeof if for while do switch "
    "this true false using operator".split()
)
Range = tuple[int, int]
Edit = tuple[int, int, str]  # start and end in the text, and what replaces it


class SourceError(ValueError):
    """The text has no such function, or cannot be read."""


class Token(NamedTuple):
    kind: str
    text: str
    start: int
    end: int


@dataclass(frozen=True)
class Stmt:
    """Token range `lo` to `hi`. `cond` is what stands in the parentheses of an `if` or a loop."""

    kind: str  # block if for while do switch return decl expr label other
    lo: int
    hi: int
    cond: Range | None = None
    kids: tuple["Stmt", ...] = ()  # of an `if`: the arms

    def walk(self) -> Iterator[Stmt]:
        yield self
        for kid in self.kids:
            yield from kid.walk()


class Node(NamedTuple):
    """`parts` are the operands; `op` is the operator's token, or -1."""

    kind: str  # binary ternary cast not chain
    lo: int
    hi: int
    op: int
    parts: tuple[Range, ...]


class SourceText:
    """The tokens of a text, without blanks, comments and preprocessor lines."""

    def __init__(self, text: str) -> None:
        self.text, self.toks, self.directives = text, [], []
        at = 0
        while at < len(text):
            found = _TOKEN.match(text, at)
            if not found:
                raise SourceError(f"unreadable text at {at}: {text[at : at + 20]!r}")
            token = Token(found.lastgroup, found[0], at, found.end())
            if token.kind == "directive":
                self.directives.append(token)
            elif token.kind not in ("space", "comment"):
                self.toks.append(token)
            at = found.end()
        self.close: dict[int, int] = {}
        pending: list[int] = []
        for index, token in enumerate(self.toks):
            if token.kind != "punct":
                continue
            if token.text in "([{":
                pending.append(index)
            elif opener := _CLOSERS.get(token.text):
                if not pending or self.toks[pending[-1]].text != opener:
                    raise SourceError(f"unbalanced {token.text!r} at {token.start}")
                self.close[pending.pop()] = index
        if pending:
            raise SourceError(f"nothing closes the bracket at {self.toks[pending[-1]].start}")

    def word(self, index: int) -> str:
        return self.toks[index].text if 0 <= index < len(self.toks) else ""

    def span(self, lo: int, hi: int) -> str:
        """The text of a token range, as written."""
        return self.text[self.toks[lo].start : self.toks[hi - 1].end] if hi > lo else ""

    def edit(self, lo: int, hi: int, new: str) -> Edit:
        return self.toks[lo].start, self.toks[hi - 1].end, new

    def before(self, index: int, new: str) -> Edit:
        return self.toks[index].start, self.toks[index].start, new

    def with_edits(self, edits: Iterable[Edit]) -> str | None:
        """The text with all edits made, or None if they overlap or touch a preprocessor line."""
        text, last = self.text, len(self.text) + 1
        # From the end backwards, so that of two insertions at one place the first stands first.
        for start, end, new in reversed(sorted(edits, key=lambda e: (e[0], e[1]))):
            crosses = any(start < d.end and d.start < end for d in self.directives)
            if end > last or crosses:
                return None
            text, last = text[:start] + new + text[end:], start
        return text

    def step(self, index: int) -> int:
        """The token after this one, or after its bracket."""
        return self.close.get(index, index) + 1

    def split(self, lo: int, hi: int, separator: str) -> list[Range]:
        parts, start, at = [], lo, lo
        while at < hi:
            if self.word(at) == separator:
                parts.append((start, at))
                start = at + 1
            at = self.step(at)
        return [*parts, (start, hi)] if hi > start or parts else []


class FunctionSource(SourceText):
    """A text and the one definition in it of `function`, written `f` or `T::f`."""

    def __init__(self, text: str, function: str) -> None:
        super().__init__(text)
        *scope, self.name = function.split("::")
        self.scope = tuple(scope)
        found = [at for at in range(len(self.toks)) if self._is_definition(at)]
        if len(found) != 1:
            raise SourceError(f"{len(found)} definitions of {function}, not one")
        self.name_at = found[0]
        self.params_at = self.name_at + 1
        self.body_at = next(
            at for at in range(self.close[self.params_at], len(self.toks)) if self.word(at) == "{"
        )
        self.end_at = self.close[self.body_at] + 1
        first = self.name_at - 2 * len(self.scope)
        while first and self.word(first - 1) not in (";", "}", "{"):
            first -= 1
        self.first = first

    def _is_definition(self, at: int) -> bool:
        if self.word(at) != self.name or self.word(at + 1) != "(":
            return False
        for back, name in enumerate(reversed(self.scope)):
            place = at - 2 * back
            if self.word(place - 1) != "::" or self.word(place - 2) != name:
                return False
        if not self.scope and self.word(at - 1) in ("::", ".", "->"):
            return False
        after = self.close[at + 1] + 1
        if self.word(after) == ":":  # what a constructor initialises
            while self.word(after) not in ("{", ";", ""):
                after = self.step(after)
        while self.word(after) == "const":
            after += 1
        return self.word(after) == "{"

    # --- statements ---------------------------------------------------------------------------

    @cached_property
    def body(self) -> Stmt:
        return self._statement(self.body_at)

    def _statement(self, at: int) -> Stmt:
        word = self.word(at)
        if word == "{":
            kids, inner, end = [], at + 1, self.close[at]
            while inner < end:
                kids.append(self._statement(inner))
                inner = kids[-1].hi
            return Stmt("block", at, end + 1, kids=tuple(kids))
        if word in ("if", "for", "while", "switch") and self.word(at + 1) == "(":
            cond = at + 2, self.close[at + 1]
            kids = [self._controlled(cond[1] + 1)]
            if word == "if" and self.word(kids[0].hi) == "else":
                kids.append(self._controlled(kids[0].hi + 1))
            return Stmt(word, at, kids[-1].hi, cond, tuple(kids))
        if word == "do":
            kid = self._controlled(at + 1)
            cond = kid.hi + 2, self.close[kid.hi + 1]
            return Stmt("do", at, cond[1] + 2, cond, (kid,))
        if word in ("case", "default") or self.word(at + 1) == ":" and self.word(at + 2) != ":":
            colon = next(self._colons(at, len(self.toks)), None)  # behind those of any `?`
            if colon is None:
                raise SourceError("a label without a colon")
            return Stmt("label", colon, colon + 1)
        end = at
        while self.word(end) != ";":
            end = self.step(end)
            if end >= len(self.toks):
                raise SourceError(f"nothing ends the statement at {self.toks[at].start}")
        kind = "return" if word == "return" else "decl" if self._declarators(at, end) else "expr"
        return Stmt(kind if word not in ("break", "continue", "goto") else "other", at, end + 1)

    def _controlled(self, at: int) -> Stmt:
        """The statement of an `if`, an `else` or a loop at `at`, without the labels before it."""
        stmt = self._statement(at)
        while stmt.kind == "label":
            stmt = self._statement(stmt.hi)
        return stmt

    def _declarators(self, lo: int, hi: int) -> list[tuple[str, str, Range]]:
        """(name, type, initialiser) of each declared variable; empty if this declares nothing."""
        at = lo
        while at < hi and (self.toks[at].kind == "name" or self.word(at) == "::"):
            if self.word(at) in _NOT_TYPES:
                return []
            at += 1
        words = [self.word(i) for i in range(lo, at)]
        has_pointer = self.word(at) in ("*", "&")
        base_end = at if has_pointer else at - 1
        skipped = ("extern", "static", "const", "register", "mutable", "struct", "class", "enum")
        base = " ".join(w for w in words[: base_end - lo] if w not in skipped)
        if not base:
            return []
        found = []
        for start, end in self.split(base_end, hi, ","):
            stars = ""
            while self.word(start) in ("*", "&", "const", "volatile"):
                qualifier = self.word(start)
                if qualifier != "const":
                    stars += " volatile" if qualifier == "volatile" else qualifier
                start += 1
            if start >= end or self.toks[start].kind != "name":
                return []
            name, after = self.word(start), start + 1
            while after < end and self.word(after) == "[":
                stars += "[]"
                after = self.close[after] + 1
            if self.body_at < lo < self.end_at and after < end and self.word(after) == "(" and self.close[after] == end - 1:
                # A direct initializer occupies the inside of the pair. Exclude calls like ns::f(x)
                # and empty parameter lists, which always declare functions.
                if self.word(start - 1) == "::" or after + 2 == end:
                    return []
                found.append((name, base + stars, (after + 1, end - 1)))
                continue
            if after < end and self.word(after) not in ("=", ":"):
                return []
            found.append((name, base + stars, (min(after + 1, end), end)))
        return found

    def declared(self, stmt: Stmt) -> list[tuple[str, str, Range]]:
        return self._declarators(stmt.lo, stmt.hi - 1) if stmt.kind == "decl" else []

    def statements(self) -> Iterator[Stmt]:
        return self.body.walk()

    def blocks(self) -> Iterator[Stmt]:
        return (stmt for stmt in self.statements() if stmt.kind == "block")

    def inner(self, stmt: Stmt) -> str:
        """The text of a statement, without the braces of a block."""
        return self.span(stmt.lo + 1, stmt.hi - 1) if stmt.kind == "block" else self.span(
            stmt.lo, stmt.hi
        )

    def expressions(self) -> Iterator[tuple[Stmt, Range]]:
        """Every whole expression, with the statement that holds it."""
        for stmt in self.statements():
            if stmt.cond and stmt.kind != "for":
                yield stmt, stmt.cond
            elif stmt.kind == "for":
                yield from ((stmt, part) for part in self.split(*stmt.cond, ";") if part[1] > part[0])
            elif stmt.kind == "return" and stmt.hi - stmt.lo > 2:
                yield stmt, (stmt.lo + 1, stmt.hi - 1)
            elif stmt.kind == "expr" and stmt.hi - stmt.lo > 1:
                yield stmt, (stmt.lo, stmt.hi - 1)
            else:
                yield from ((stmt, value) for *_, value in self.declared(stmt) if value[1] > value[0])

    # --- expressions --------------------------------------------------------------------------

    def is_cast(self, at: int) -> bool:
        """Whether the parenthesis at `at` holds a type and stands before a value."""
        if self.word(at) != "(" or at not in self.close or self.word(at - 1) == "sizeof":
            return False
        end = self.close[at]
        inside, after = self.toks[at + 1 : end], self.toks[end + 1 : end + 2]
        if not inside or not after or inside[0].kind != "name" or inside[0].text in _NOT_TYPES:
            return False
        if any(t.kind != "name" and t.text not in ("*", "&", "::") for t in inside):
            return False
        if inside[0].text in BUILTIN or inside[-1].text in ("*", "&"):
            return after[0].kind in ("name", "number", "string") or after[0].text in "(-*&!~+"
        return after[0].kind in ("name", "number")

    def _operator(self, lo: int, hi: int, wanted: Iterable[str]) -> list[int]:
        """The binary operators among `wanted` that stand outside any bracket."""
        found, at, had_value = [], lo, False
        while at < hi:
            token = self.toks[at]
            if token.kind == "punct" and token.text not in "([{":
                if had_value and token.text in wanted:
                    found.append(at)
                had_value = had_value and token.text in ("++", "--")
            else:
                had_value = not (not had_value and self.is_cast(at))
            at = self.step(at)
        return found

    def nodes(self, lo: int, hi: int) -> Iterator[Node]:
        """Every operation in an expression, the outermost first."""
        while hi - lo > 1 and self.close.get(lo) == hi - 1 and self.word(lo) == "(":
            lo, hi = lo + 1, hi - 1
        if hi <= lo:
            return
        parts = self.split(lo, hi, ",")
        if len(parts) == 1 and (at := self._operator(lo, hi, ASSIGNMENTS)):
            parts = [(lo, at[0]), (at[0] + 1, hi)]
        elif len(parts) == 1 and (at := self._operator(lo, hi, ("?",))):
            colon = next(iter(self._colons(at[0] + 1, hi)), None)
            if colon is None:
                return
            parts = [(lo, at[0]), (at[0] + 1, colon), (colon + 1, hi)]
            yield Node("ternary", lo, hi, at[0], tuple(parts))
        elif len(parts) == 1 and (found := self._operator(lo, hi, PRECEDENCE)):
            lowest = min(PRECEDENCE[self.word(i)] for i in found)
            op = next(i for i in reversed(found) if PRECEDENCE[self.word(i)] == lowest)
            parts = [(lo, op), (op + 1, hi)]
            yield Node("binary", lo, hi, op, tuple(parts))
        elif len(parts) == 1:
            yield from self._unary(lo, hi)
            return
        for part in parts:
            yield from self.nodes(*part)

    def _colons(self, lo: int, hi: int) -> Iterator[int]:
        depth, at = 0, lo
        while at < hi:
            depth += (self.word(at) == "?") - (self.word(at) == ":")
            if depth < 0:
                yield at
                return
            at = self.step(at)

    def _unary(self, lo: int, hi: int) -> Iterator[Node]:
        if self.is_cast(lo):
            inner = self.close[lo] + 1, hi
            yield Node("cast", lo, hi, -1, (inner,))
            yield from self.nodes(*inner)
        elif self.word(lo) in ("!", "-", "+", "*", "&", "~", "++", "--"):
            if self.word(lo) == "!":
                yield Node("not", lo, hi, lo, ((lo + 1, hi),))
            yield from self.nodes(lo + 1, hi)
        elif self.toks[lo].kind == "name" or self.word(lo) == "(":
            if self.toks[lo].kind == "name" and self.word(lo) not in _NOT_TYPES - {"this"}:
                yield Node("chain", lo, hi, -1, ())
            elif self.word(lo) == "(":
                yield from self.nodes(lo + 1, self.close[lo])
            for at in range(lo + 1, hi):
                if self.word(at) in "([" and at in self.close:
                    if not any(o < at < self.close.get(o, 0) for o in range(lo, at)):
                        yield from self.nodes(at + 1, self.close[at])

    def all_nodes(self) -> Iterator[tuple[Stmt, Node]]:
        for stmt, (lo, hi) in self.expressions():
            for node in self.nodes(lo, hi):
                yield stmt, node

    def atom(self, lo: int, hi: int) -> str:
        """The text of an expression, in parentheses if an operator beside it could split it."""
        text = self.span(lo, hi)
        whole = self.close.get(lo) == hi - 1 and self.word(lo) == "("
        loose = ("?", *ASSIGNMENTS, *PRECEDENCE)
        return f"({text})" if not whole and self._operator(lo, hi, loose) else text
