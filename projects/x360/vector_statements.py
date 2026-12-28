"""The brackets and statements in the words of a C++ text, for what is asked about the vectors in it: where a
statement begins, whether it is in a function or between declarations, and what a `name(...)` in it is part of.
"""
from __future__ import annotations

from collections.abc import Sequence

from modes.mode_a.lint_text import Word
from projects.x360.used import NAME, angle

CONTROL = frozenset({"if", "while", "for", "switch", "catch", "__except"})
CLASS = frozenset({"class", "struct", "union", "enum", "typename", "__interface"})
SPECIFIERS = frozenset(
    "const volatile static register extern inline __inline _inline __forceinline virtual explicit friend mutable".split()
)
CV = frozenset({"const", "volatile"})
# Only what both compilers know: to them `__attribute__`, `restrict`, `and` or `not` is a name like any other, which
# a class can have. Where `<iso646.h>` gives the last ones another meaning, that is what stands in the text.
BESIDE = frozenset({"__declspec", "_declspec", "__pragma", "__based", "_based"})  # with `(...)`
CALLS = frozenset("__cdecl __stdcall __fastcall __thiscall __clrcall _cdecl _stdcall _fastcall cdecl".split())
QUALIFIERS = frozenset(  # in a declarator, as in `(& __restrict (own))`
    "__restrict _restrict __unaligned _unaligned __ptr32 _ptr32 __ptr64 _ptr64 __w64 _w64".split()
)
IN_EXPRESSION = frozenset("return else case goto throw delete sizeof do".split())  # no type stands so before a name
DECLARATIONS, STATEMENTS, VALUES = "declarations", "statements", "values"  # what can stand in a bracket
_STORE = "__stvx"  # a macro with a `;` at its end, so a name can follow it
ONLY_IF = frozenset({"__if_exists", "__if_not_exists"})
_PAIRS = {")": "(", "]": "[", "}": "{"}


class Statements:
    def __init__(self, words: Sequence[Word]) -> None:
        self.words = words
        self.texts = [word.text for word in words]
        self.partner: dict[int, int] = {}  # of each bracket the other one
        self.outer: list[int] = []  # the innermost bracket that is open around each word, or -1
        self._places: dict[str, list[int]] = {}
        self._read_brackets()

    def text(self, at: int) -> str:
        return self.texts[at] if 0 <= at < len(self.texts) else ""

    def is_name(self, at: int) -> bool:
        return bool(NAME.fullmatch(self.text(at)))

    def _read_brackets(self) -> None:
        stack: list[int] = []
        for at, text in enumerate(self.texts):
            if text in _PAIRS and stack and self.texts[stack[-1]] == _PAIRS[text]:
                begin = stack.pop()
                self.partner[begin], self.partner[at] = at, begin
            self.outer.append(stack[-1] if stack else -1)
            if text in ("(", "[", "{"):
                stack.append(at)
            if NAME.fullmatch(text):
                self._places.setdefault(text, []).append(at)

    def start(self, at: int) -> int:
        """Where the statement begins that the word at `at` is in, at its own depth."""
        at -= 1
        while at >= 0 and self.texts[at] not in (";", "{", "(", "["):
            if self.texts[at] in _PAIRS:
                begin = self.partner.get(at)
                if begin is None or self.texts[at] == "}" and self.text(begin - 1) != "=":  # `= { ... }` is a value
                    break
                at = begin
            at -= 1
        return at + 1

    def is_behind_class(self, at: int) -> bool:
        """Whether the `}` before `at` ends a class, so that what follows declares variables of it."""
        if self.text(at - 1) != "}" or (begin := self.partner.get(at - 1)) is None:
            return self.text(at - 1) == "}"
        return any(self.texts[own] in CLASS for own in self.top(self.start(begin), begin))

    def top(self, at: int, end: int) -> list[int]:
        """The words from `at` to `end` that are in no bracket there; of each bracket only the opening one."""
        found = []
        while at < end:
            found.append(at)
            at = self.partner.get(at, at) + 1 if self.texts[at] in ("(", "[", "{") else at + 1
        return found

    def unlabelled(self, own: list[int]) -> list[int]:
        """Without what can stand before a statement or a declaration: `else`, `if (...)`, `case 1:`, `public:`."""
        while own:
            text, behind = self.texts[own[0]], self.text(own[1]) if len(own) > 1 else ""
            if text in ("else", "do"):
                own = own[1:]
            elif text in CONTROL and behind == "(" or NAME.fullmatch(text) and text not in CLASS | {"case"} and behind == ":":
                own = own[2:]
            elif text == "case":
                colon = next((at for at, one in enumerate(own) if self.texts[one] == ":"), len(own))
                own = own[colon + 1 :]
            elif text == "template" and behind == "<":
                end = angle(self.words, own[1], len(self.words))
                own = [one for one in own if one >= end]
            else:
                break
        return own

    def unspecified(self, own: list[int]) -> list[int]:
        """Without `static`, `const`, `__declspec(...)` and the like in front."""
        while own:
            if self.texts[own[0]] in BESIDE and len(own) > 1 and self.texts[own[1]] == "(":
                own = own[2:]
            elif self.texts[own[0]] in SPECIFIERS or self.texts[own[0]] == '"':  # `extern "C"`
                own = own[1:]
            else:
                break
        return own

    def without_directions(self, own: list[int]) -> list[int]:
        """Without any `__declspec(...)` and calling convention, wherever they stand."""
        behind = {two for one, two in zip(own, own[1:]) if self.texts[one] in BESIDE and self.texts[two] == "("}
        return [at for at in own if at not in behind and self.texts[at] not in BESIDE | CALLS]

    def without_arguments(self, own: list[int], end: int) -> list[int]:
        """Without the `<...>` behind each name, as in `struct Pair<int(int)>`. `end` is where they have to be closed."""
        found, behind = [], 0
        for at in own:
            if at < behind:
                continue
            behind = angle(self.words, at, end) if self.texts[at] == "<" and self.is_name(at - 1) else 0
            if behind <= at + 1 or self.texts[at - 1] == "operator":
                found.append(at)
                behind = 0
        return found

    def pieces(self, own: list[int], sign: str) -> list[list[int]]:
        found: list[list[int]] = [[]]
        for at in own:
            if self.texts[at] == sign:
                found.append([])
            else:
                found[-1].append(at)
        return found

    # --- where something stands -----------------------------------------------------------------------

    def scope(self, at: int) -> str:
        """What the innermost bracket around the word at `at` has in it."""
        brace = self.outer[at]
        if brace < 0:
            return DECLARATIONS
        if self.texts[brace] != "{":
            return VALUES
        own = self.top(self.start(brace), brace)
        texts = [self.texts[one] for one in own]
        if texts[:1] and texts[0] in ONLY_IF:
            return self.scope(brace)
        if texts[-1:] == ["="] or texts[-1:] == [","] or not texts and self.scope(brace) == VALUES:  # `= { { ... }, { ... } }`
            return VALUES
        if "extern" in texts and texts[-1] == '"':
            return DECLARATIONS
        own = self.without_arguments(self.without_directions(self.unlabelled(own)), brace)
        head = [self.texts[one] for one in own]
        head = head[: head.index(":")] if ":" in head else head
        if "enum" in head and "(" not in head:
            return VALUES
        # A function has its parameters outside of any `<...>`. With a `>>` in one nobody knows where that ends.
        is_plain = "=" not in head and ("(" not in head or head[-1] == ">")
        return DECLARATIONS if is_plain and not (CLASS | {"namespace"}).isdisjoint(head) else STATEMENTS

    def outermost(self, sign: int) -> int:
        """The first of all parentheses of a declarator that has the one at `sign`: of `(& __restrict (own))` the outer
        one. Between them are only signs, qualifiers and the class of a member."""
        while True:
            at, begin = sign - 1, self.outer[sign]
            while at > begin and (
                self.texts[at] in {"*", "&", "(", "::"} | CV | QUALIFIERS | CALLS or self.is_name(at) and self.text(at + 1) == "::"
            ):
                at -= 1
            if at != begin or begin < 0 or self.texts[begin] != "(":
                return sign
            sign = begin

    def is_initializer(self, at: int) -> bool:
        """Whether the name at `at` is a member in `Own(...) : one(...), two(...) {`, the head of a constructor."""
        return self.constructor(at) >= 0

    def constructor(self, at: int) -> int:
        """Where the constructor has its name that sets the member at `at` in its head, or -1."""
        end, before = self._behind_member(at), at - 1
        while self.text(end) == ",":
            end = self._behind_member(end + 1)
        while self.text(before) == "," and self.text(before - 1) == ")":
            before = self._path_start(self.partner.get(before - 1, 1) - 1) - 1
        if self.text(end) != "{" or self.text(before) != ":" or self.scope(at) != DECLARATIONS:
            return -1
        before -= 2 if self.text(before - 1) == "try" else 1
        while self.text(before) == ")" and self.text(self.partner.get(before, 1) - 1) == "throw":
            before = self.partner[before] - 2
        own = self.partner.get(before, 0) - 1 if self.text(before) == ")" else -1
        return own if self.is_name(own) and self.texts[own] not in CONTROL | IN_EXPRESSION | BESIDE else -1

    def member_scope(self, at: int) -> int:
        """The enclosing bracket, skipping Microsoft's conditional declaration blocks."""
        brace = self.outer[at]
        while self.text(brace) == "{" and self.text(brace - 1) == ")":
            if self.text(self.partner.get(brace - 1, 0) - 1) not in ONLY_IF:
                break
            brace = self.outer[brace]
        return brace

    def _scope_path(self, brace: int) -> tuple[str, ...]:
        """The namespace and class names up to and including this brace."""
        path = ()
        while brace >= 0:
            head = self.unlabelled(self.top(self.start(brace), brace))
            head = self.without_arguments(self.without_directions(head), brace)
            words = [self.texts[at] for at in head]
            words = words[: words.index(":")] if ":" in words else words
            key = next((i for i, word in enumerate(words) if word in CLASS or word == "namespace"), None)
            if key is not None:
                names = tuple(name for name in words[key + 1 :] if name != "::")
                path = (names or ("",)) + path
            brace = self.member_scope(brace)
        return path

    def constructor_bodies(self, own: int) -> list[int]:
        """The class declaring this constructor, including an out-of-class definition's path."""
        if own < 0:
            return []
        around = self.member_scope(own)
        if self.text(own - 1) != "::":
            return [around] if around >= 0 else []
        head = self.unlabelled(self.top(self.start(own), own))
        head = self.unspecified(self.without_arguments(self.without_directions(head), own))
        path = tuple(self.texts[at] for at in head if self.texts[at] != "::")
        if head and self.texts[head[0]] != "::":
            path = self._scope_path(around) + path
        return [brace for brace in self.bodies(self.text(own)) if self._scope_path(brace) == path]

    def bodies(self, name: str) -> list[int]:
        """The `{` of each class with this name."""
        found = []
        for at in self._places.get(name, ()):
            if CLASS.isdisjoint(self.texts[one] for one in self.top(self.start(at), at)):
                continue
            while at < len(self.texts) and self.texts[at] not in ("{", ";", ")", "}"):
                at = self.partner.get(at, at) + 1 if self.texts[at] in ("(", "[") else at + 1
            if self.text(at) == "{" and at in self.partner and self.scope(at) == self.scope(at + 1) == DECLARATIONS:
                found.append(at)
        return found

    def _behind_member(self, at: int) -> int:
        """What follows `one(...)` or `::own::Base<int>(...)` that begins at `at`, or -1."""
        at += self.text(at) == "::"
        while self.is_name(at):
            at = angle(self.words, at + 1, len(self.words)) if self.text(at + 1) == "<" else at + 1
            if self.text(at) != "::":
                break
            at += 1
        return self.partner.get(at, -2) + 1 if self.text(at) == "(" else -1

    def _path_start(self, at: int) -> int:
        """Where `own::Base<int>` begins, which ends at `at`."""
        while True:
            depth = 0
            while at > 0 and (depth or self.texts[at] == ">"):
                depth += (self.texts[at] == ">") - (self.texts[at] == "<")
                at -= 1
            if self.text(at - 1) != "::":
                return at
            at -= 2

    def has_body(self, at: int) -> bool:
        """Whether the function at `at` is defined here, as in `int (own(int n)) const {` or `own(n) int n; {`."""
        if self.text(at + 1) != "(" or self.is_initializer(at):
            return False
        end = self.partner.get(at + 1, len(self.texts)) + 1
        while (text := self.text(end)) in CV or text in (")", "(", "[") or text == "throw" and self.text(end + 1) == "(":
            if text == ")":  # what is around the name belongs to no `if` and to no member that is set
                owner = self.partner.get(end, 0) - 1
                if self.text(owner) in CONTROL | BESIDE or self.is_name(owner) and self.is_initializer(owner):
                    return False
            end = (self.partner.get(end, end) if text in ("(", "[") else end) + 1
        is_name = self.is_name(end) and text not in IN_EXPRESSION | CONTROL and self.texts[at] != _STORE
        return is_name or text in ("{", "try")
