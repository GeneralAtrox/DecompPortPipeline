"""What the names in the text of an Xbox 360 project stand for, as far as a vector is concerned: which are
types of a whole vector, which are variables or members of such a type, and which are functions of the kit.

Each answer needs proof. A name is a vector only if every declaration of it in the text is a plain one, with
no `&`, no `*` and no parentheses around it. Whatever could be another kind of declaration counts as one.
"""
from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from functools import cached_property

from modes.lint_text import Word
from projects.x360_used import NAME, angle

VECTORS = frozenset({"__vector4", "XMVECTOR", "D3DVECTOR4"})  # in the kit of 14.00
# Of the kit's own, those that work on whole vectors. `XMVectorGetX` and `XMStoreFloat` take a part of one.
_KIT_FUNCTION = re.compile(r"__(?:v(?!a_|ector)|st)\w+|XM(?!VectorGet|Store)[A-Z]\w+")
_KIT_MEMBER = "r"  # the vectors of an `XMMATRIX`
CONTROL = frozenset({"if", "while", "for", "switch", "catch", "__except"})
CLASS = frozenset({"class", "struct", "union", "enum", "typename", "__interface"})
SPECIFIERS = frozenset(
    "const volatile static register extern inline __inline _inline __forceinline virtual explicit friend mutable".split()
)
_CV = frozenset({"const", "volatile"})
BESIDE = frozenset({"__declspec", "_declspec", "__attribute__", "__attribute"})  # with `(...)`
CALLS = frozenset("__cdecl __stdcall __fastcall __thiscall __clrcall _cdecl _stdcall _fastcall".split())
_BASIC = frozenset(
    "void bool char short int long float double signed unsigned wchar_t auto __int8 __int16 __int32 __int64 __wchar_t".split()
)
_IN_EXPRESSION = frozenset("return else case goto throw delete sizeof do and or not".split())  # no type stands so before a name
_PAIRS = {")": "(", "]": "[", "}": "{"}


class Names:
    def __init__(self, words: Sequence[Word]) -> None:
        self.words = words
        self.texts = [word.text for word in words]
        self.partner: dict[int, int] = {}  # of each bracket the other one
        self.outer: list[int] = []  # the innermost bracket that is open around each word, or -1
        self._places: dict[str, list[int]] = {}
        self._read_brackets()
        self.types = set(VECTORS)
        self.is_open = True  # whether the names of the vector types stand for nothing else
        self._read_types()
        self._known: dict[tuple[str, str], bool] = {}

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

    # --- types ----------------------------------------------------------------------------------------

    def _typedef(self, at: int) -> list[str]:
        """What stands behind the `typedef` or `using` at `at`, without `const`."""
        end = at + 1
        while end < len(self.texts) and self.texts[end] != ";":
            end = self.partner.get(end, end) + 1 if self.texts[end] in ("(", "[", "{") else end + 1
        return [text for text in self.texts[at + 1 : end] if text not in _CV]

    def _read_types(self) -> None:
        """`typedef __vector4 Vec;` gives one more. No typedef with a `*` or a `&` in it does."""
        typedefs = [(at, self._typedef(at)) for text in ("typedef", "using") for at in self._places.get(text, ())]
        is_more = True
        while is_more:
            more = {
                own[1] for at, own in typedefs
                if self.texts[at] == "typedef" and len(own) == 2 and own[0] in self.types and NAME.fullmatch(own[1])
            }  # fmt: skip
            is_more = not more <= self.types
            self.types |= more
        for at, own in typedefs:
            # And not `Other typedef Vec;` or `struct { ... } typedef Vec;`, which are the same as `typedef Other Vec;`.
            is_first = self.text(at - 1) in ("", ";", "{", "}", ":") and not self.is_behind_class(at)
            is_plain = len(own) == 2 and self.types.issuperset(own) and self.texts[at] == "typedef"
            if not is_first or not is_plain and not self.types.isdisjoint(own):
                if not is_first or self.texts[at] == "using" or own[0] not in self.types or "&" in own or self.types & set(own[1:]):
                    self.is_open = False
        for name in self.types:
            for at in self._places.get(name, ()):
                before = at - 1
                while self.text(before) == ")" and self.text(self.partner.get(before, 0) - 1) in BESIDE:
                    before = self.partner[before] - 2
                if self.text(before) in CLASS or self.text(at + 1) in ("{", ":") and self.text(before) != "case":
                    self.is_open = False

    @cached_property
    def _others(self) -> frozenset[str]:
        """The names of other types: classes, parameters of templates, and all names in a typedef."""
        found = set(_BASIC)
        for word in CLASS:
            for at in self._places.get(word, ()):
                at += 1
                while self.is_name(at) or self.text(at) in ("(", "::"):  # `struct __declspec(...) Own`
                    found |= {self.text(at)} - BESIDE
                    at = self.partner.get(at, at) + 1
        for at in self._places.get("typedef", ()):
            found |= {text for text in self._typedef(at) if NAME.fullmatch(text)}
        return frozenset(found - self.types)

    # --- statements -----------------------------------------------------------------------------------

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
            elif text in CONTROL and behind == "(" or NAME.fullmatch(text) and text != "case" and behind == ":":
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

    def pieces(self, own: list[int], sign: str) -> list[list[int]]:
        found: list[list[int]] = [[]]
        for at in own:
            if self.texts[at] == sign:
                found.append([])
            else:
                found[-1].append(at)
        return found

    def is_expression(self, own: list[int]) -> bool:
        """Whether a statement that begins like this is surely no declaration."""
        while own and self.texts[own[0]] in ("*", "&", "++", "--", "return", "throw"):
            own = own[1:]
        if not own or not self.is_name(own[0]):
            return bool(own)
        first = self.texts[own[0]]
        if first in self._others | self.types | SPECIFIERS | CLASS | BESIDE | {"typedef", "using", "friend", "namespace"}:
            return False
        at = 1
        while at < len(own) and self.texts[own[at]] in (".", "->", "::", "(", "["):
            at += 1 if self.texts[own[at]] in ("(", "[") else 2
        return at >= len(own) or not self.is_name(own[at]) and self.texts[own[at]] not in ("*", "&", "<", ">")

    # --- variables ------------------------------------------------------------------------------------

    def is_vector(self, name: str) -> bool:
        """Whether all that the text declares by this name are whole vectors, or arrays of them."""
        if ("vector", name) not in self._known:
            said = {self._declares(at) for at in self._places.get(name, ())} - {None}
            self._known["vector", name] = said == {True}
        return self.is_open and self._known["vector", name]

    def is_member_of_kit(self, name: str) -> bool:
        return self.is_open and name == _KIT_MEMBER and all(self.text(at - 1) in (".", "->") for at in self._places[name])

    def _declares(self, at: int) -> bool | None:
        """True where the name at `at` is declared as a plain vector, False where it is or may be declared
        as something else, None where it is only used."""
        before, behind = self.text(at - 1), self.text(at + 1)
        if before in (".", "->", "::"):  # a static member is declared in its class as well
            return None
        kind = at - 1
        while self.text(kind) in _CV:
            kind -= 1
        if self.is_name(kind) and self.texts[kind] not in _IN_EXPRESSION:
            return self.texts[kind] in self.types and behind in (";", ",", "=", "[", ")")
        if kind != at - 1:
            return False
        if before not in ("*", "&"):
            return self._declares_behind(at - 1, behind != "(", behind == "(")
        first = self.text(at - 2)
        if self.is_name(at - 2) and first not in _IN_EXPRESSION or first in ("*", "&", ">", "]"):
            return False
        return self._declares_behind(at - 2, False, False)

    def _declares_behind(self, sign: int, is_plain: bool, is_called: bool) -> bool | None:
        """The same for a name, or one with a `*` or a `&`, that stands behind the sign at `sign`."""
        text = self.text(sign)
        if text == ",":
            return self._declares_in_list(sign, is_plain, is_called)
        if text == "}":
            return False if self.is_behind_class(sign + 1) else None
        if text == ")":  # behind a cast or `if (...)`, but not `__declspec(...)`
            owner = self.partner.get(sign, 0) - 1
            return False if self.is_name(owner) and self.texts[owner] not in CONTROL | _IN_EXPRESSION else None
        if text != "(":
            return False if text in (">", "]") else None
        while self.text(sign - 1) == "(":
            sign -= 1
        owner, further = self.text(sign - 1), self.text(sign - 2)
        if not self.is_name(sign - 1):
            return False if owner in ("*", "&") else self._declares_behind(sign - 1, False, False)
        if owner in self.types:  # a cast, or a plain vector in parentheses
            return None if is_plain else False
        if owner in CONTROL | _IN_EXPRESSION:
            return None
        is_type = owner in self._others | SPECIFIERS or further in ("::", ">")
        return False if is_type or self.is_name(sign - 2) and further not in _IN_EXPRESSION else None

    def _declares_in_list(self, comma: int, is_plain: bool, is_called: bool) -> bool | None:
        around = self.outer[comma]
        if around >= 0 and (self.texts[around] == "[" or self.texts[around] == "(" and self.text(around - 1) != "for"):
            return None  # an argument: a parameter has its type before it
        start = self.start(comma)
        if self.is_behind_class(start):
            return False
        first = self.unspecified(self.unlabelled(self.pieces(self.unlabelled(self.top(start, comma)), ",")[0]))
        if is_called and any(self.texts[one] == "(" and self.text(self.partner.get(one, one) + 1) == ":" for one in first):
            return None  # `Own(int n) : one(n), name(n)`
        if first and self.texts[first[0]] in self.types:
            return is_plain
        return None if self.is_expression(first) else False

    # --- functions ------------------------------------------------------------------------------------

    def is_kit_call(self, at: int) -> bool:
        """Whether the name at `at`, with a `(` behind it, is a function of the kit that takes whole vectors."""
        name = self.text(at)
        if not self.is_open or not _KIT_FUNCTION.fullmatch(name) or name in self.types:
            return False
        if ("function", name) not in self._known:
            self._known["function", name] = not any(self._is_own(one) for one in self._places[name])
        return self._known["function", name]

    def _is_own(self, at: int) -> bool:
        """Whether the project declares the name here, or may do so. What it calls so need not do what the kit's does."""
        before = self.text(at - 1)
        if self.text(at + 1) != "(" or before in ("*", "&", ">", "::", "~", ".", "->", "]"):
            return True
        if self.is_name(at - 1) and before not in _IN_EXPRESSION or any(self._parameters(at + 1)):
            return True
        return before in (",", ")", "}") and self._declares_behind(at - 1, True, True) is not None

    def _parameters(self, opening: int) -> Iterator[bool]:
        """Whether each word directly in these parentheses can only be there in a declaration."""
        inside = self.top(opening + 1, self.partner.get(opening, opening))
        for at, following in zip(inside, [*inside[1:], -1]):
            text = self.texts[at]
            is_type = text in self.types or text in self._others or text in _CV
            yield is_type and self.text(following) != "(" or text == "." and self.text(following) == "."
