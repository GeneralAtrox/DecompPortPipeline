"""Which `<` and `>` in the head of a declaration in C++ are brackets, and which compare, for
`head_tokens`. No name is looked up: a sign is what it can be where it stands. Ahead of a list of
arguments there is a name; a number that is compared stands between two operands; and in a list a `>`
that is in no parentheses always closes it. What a declaration says ahead of a `=` compares nothing.

All readings of a head are looked at together. If they differ within the arguments of a template alone,
these stand as one token until `written_types` looks the names up, and if they differ in more, none is
taken. Each place is read once, from the last bracket back, so that the time grows with the length.
"""
from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from typing import NamedTuple

_TYPE_OF = frozenset("decltype typeof __typeof __typeof__".split())  # these give a type
_WITH_GROUP = frozenset(
    "__declspec _declspec __attribute__ __attribute throw noexcept alignas __pragma".split()
) | _TYPE_OF
_CLASS = frozenset("class struct union".split())
_TAGS = _CLASS | {"enum"}
_CONTROL = frozenset("if for while switch catch return else do try case default goto".split())
_SPECIFIERS = frozenset(
    "inline __inline _inline __inline__ __forceinline static extern virtual explicit friend typename "
    "const volatile mutable register constexpr auto __cdecl _cdecl __stdcall _stdcall __fastcall "
    "_fastcall __thiscall asm __asm".split()
)
_BASIC = frozenset(
    "void bool char short int long float double signed unsigned wchar_t __int8 __int16 __int32 "
    "__int64 _Bool".split()
)
_KEYWORDS = _CONTROL | _SPECIFIERS | _WITH_GROUP | _BASIC | frozenset(
    "class struct union enum template using namespace typedef sizeof new delete "
    "__except __finally __try final override public private protected".split()
)  # fmt: skip
Tokens = list[str]
LESS, MORE = "<?", ">?"  # a `<` and a `>` that compare: no text has one of these as a token
_DOUBTFUL = "<>"  # begins the token for arguments that can be read in several ways, which are behind it

_WORD = re.compile(r"[^\W\d]")
_OF_VALUES = frozenset("+ - / % | ^ ! ~ ? == != <= >= <<".split())  # no type has one of these
_OF_TYPES = _SPECIFIERS | _TAGS
_CASTS = frozenset("static_cast dynamic_cast reinterpret_cast const_cast".split())
_NOT_GIVEN = _SPECIFIERS - frozenset(  # what no argument of a template has
    "const volatile typename __cdecl _cdecl __stdcall _stdcall __fastcall _fastcall __thiscall".split()
) | frozenset("public private protected".split())
_BEGINS_VALUE = frozenset("( - + ~ ! :: \" ' sizeof typename new".split())
_NONE = frozenset()
_MOST_ENDS = 32  # where one bracket may close: each more makes all around it longer to read

# What a sign stands in: a whole declaration, the bases of a class or what a constructor sets, the parameters
# of a function, parentheses that may hold some too, those with a value or the type of a cast, an index, the
# arguments of a template, or what is behind a `template`.
_ALL, _BEHIND, _TAKEN, _GROUP = "all behind taken group".split()
_CAST, _INDEX, _GIVEN, _LIST = "cast index given list".split()
_CLOSERS = {_ALL: "", _BEHIND: "", _TAKEN: ")", _GROUP: ")", _CAST: ")", _INDEX: "]", _GIVEN: ">", _LIST: ">"}
# What the part that it stands in is, as far as it is read: a type or a declarator, a parameter of a
# template that stands for a type, its default, which declares nothing, a value, or as yet either. Behind the
# type of an argument stands no name, but for the owner of what a pointer to a member means.
_TYPE, _NAMED, _ALONE, _VALUE, _EITHER, _OWNER = "type named alone value either owner".split()


class _Step(NamedTuple):
    at: int
    state: str
    kind: str  # of what is around


# Where a reading goes on, and what the bracket is that it passes over, if it does.
_Way = tuple[_Step, "str | None"]


class _Part(NamedTuple):
    """What stands in a bracket up to its `end`. `begun` is where it begins, which may be read as more than one
    kind, and `around` are the ends of the innermost arguments of a template that it is in."""

    begun: frozenset[_Step]
    end: int
    is_value: bool = False
    around: tuple[int, int] | None = None


def _is_name(token: str) -> bool:
    return token not in _KEYWORDS and _WORD.match(token) is not None


def doubtful(token: str) -> Tokens | None:
    """The arguments that a token stands for as they can be read in several ways, or None if it is another."""
    return token.split()[1:] if token.startswith(_DOUBTFUL) else None


class Angles:
    """The brackets of a head, or of what is `given` to a template. A `>>` in the tokens is a shift: two that
    close are two tokens. A variable may have values in the parentheses behind it, if the head `has_values`
    there: `X<int> v(1 < 2)`. `known` says of some `<` whether the name ahead is that of a template. If a
    bracket may close at too many places all `is_lost`, and nothing is told."""

    def __init__(self, tokens: Tokens, has_values: bool = False, given: bool = False,
                 known: Mapping[int, bool] | None = None) -> None:  # fmt: skip
        self.tokens = [*tokens, *([">"] if given else []), ""]  # nothing is behind the last
        self.has_values, self.known, self.end = has_values, known or {}, len(tokens)
        self.kind, self.is_lost = _GIVEN if given else _ALL, False
        self.types = {
            name for key, name, sign in zip(tokens, tokens[1:], tokens[2:])
            if key in ("class", "typename") and sign in (",", ">", "=") and _is_name(name)
        }  # fmt: skip
        self.ends: dict[tuple[int, str], tuple[int, ...]] = {}  # where a bracket of some kind may close
        self.told: dict[_Step, tuple[int, ...]] = {}
        for at in range(len(tokens) - 1, -1, -1):
            for kind in {"(": (_TAKEN, _GROUP, _CAST), "[": (_INDEX,), "<": (self._list_kind(at),)}.get(tokens[at], ()):
                self.ends[at, kind] = self._walk(self._begun(at + 1, kind))

    def is_whole(self) -> bool:
        """Whether all of it can be read as declarations, with no `>>` that closes."""
        return self.end in self._walk(self._begun(0, self.kind))

    def _list_kind(self, at: int) -> str:
        return _LIST if self.tokens[max(at - 1, 0)] == "template" else _GIVEN

    def _group_kind(self, at: int, state: str) -> str:
        """Of a `(` with no parameters for sure. There is a type or a name ahead of some that may be."""
        before = self.tokens[at - 1] if at else ""
        is_behind = _WORD.match(before) or before in ("", ">", ")", "]", "*", "&")
        return _GROUP if is_behind and state != _VALUE else _CAST

    # --- the reading --------------------------------------------------------------------------

    def reading(self) -> Tokens | None:
        """The tokens, with `LESS` and `MORE` for the signs that compare; None if nothing can be told, or if
        it can be read in several ways and that matters. In a value it does not: `int a = b<c>(d)`."""
        if not self.is_whole():
            return None
        told, pending = self.tokens[: self.end], [_Part(frozenset({self._begun(0, self.kind)}), self.end)]
        unread: dict[int, int] = {}  # arguments with several readings
        while pending:
            part = pending.pop()
            if (inner := self._read(part, told)) is not None:
                pending += inner
            elif part.around is None or not _TAGS.isdisjoint(self.tokens[slice(*part.around)]):
                return None
            else:
                unread[part.around[0]] = part.around[1]
        kept, at = [], 0
        while unread and at < self.end:
            if at in unread:
                kept.append(" ".join([_DOUBTFUL, *self.tokens[at : unread[at]]]))
                at = unread[at]
            else:
                kept.append(told[at])
                at += 1
        return kept or told

    def _read(self, part: _Part, told: Tokens) -> list[_Part] | None:
        """Mark what compares in a part, and give what the brackets in it hold. Of the ways to go on one is
        taken, but the others are followed too: None if they part over what is no value, or over a comma."""
        inner, taken = [], {one for one in part.begun if part.end in self.told.get(one, ())}
        reached = {one.at: {one} for one in taken}
        while reached:
            at = min(reached)
            steps, token = reached.pop(at), self.tokens[at]
            if at == part.end:
                break
            if reached and token in (",", "=", ":") and not part.is_value:
                return None
            ways = [(one, *way) for one in steps for way in self._ways(one) if part.end in self.told[way[0]]]
            in_value = part.is_value or all(one.state == _VALUE for one in steps)
            if len({later.at for _, later, _ in ways}) > 1 and not in_value:
                return None
            own = [(later, kind) for one, later, kind in ways if one in taken]
            place = max((later.at for later, _ in own), default=0)  # rather a bracket than one that compares
            for later in {later for _, later, _ in ways if not part.is_value or later.at == place}:
                reached.setdefault(later.at, set()).add(later)
            if not own:  # the reading that is taken goes on elsewhere
                continue
            taken = {later for later, _ in own if later.at == place}
            if kinds := {kind for later, kind in own if later.at == place and kind}:
                begun = frozenset(self._begun(at + 1, kind) for kind in kinds)
                is_group = kinds == {_GROUP} and self._holds_values(at, own) or kinds <= {_CAST, _INDEX}
                around = (at + 1, place - 1) if _GIVEN in kinds else part.around
                inner.append(_Part(begun, place - 1, in_value or is_group, around))
            elif token in ("<", ">"):
                told[at] = LESS if token == "<" else MORE
        return inner

    def _holds_values(self, at: int, ways: list[_Way]) -> bool:
        """Whether a `(` surely holds no parameters: in `X<int(A a)>` it may. Where a declaration would have some,
        they were looked for first."""
        before = self.tokens[at - 1] if at else ""
        is_behind_type = before in _BASIC or before in (">", ")", "*", "&") or _is_name(before)
        return not is_behind_type or all(later.state != _EITHER for later, _ in ways)

    # --- one bracket --------------------------------------------------------------------------

    def _walk(self, first: _Step) -> tuple[int, ...]:
        """The places where what begins at a place may end: at its closer, or if there is none at the end of
        all. What is in brackets of its own is passed over at once. Two brackets that lead to the same place
        in the same state go on alike, so that is read only once."""
        pending: list[tuple[_Step, list[_Step]]] = [] if first in self.told else [(first, self._behind(first))]
        while pending:
            step, behind = pending[-1]
            if later := next((one for one in behind if one not in self.told), None):
                pending.append((later, self._behind(later)))
                continue
            ends = self.told.get(step, ()) or sorted({end for one in behind for end in self.told[one]})
            self.is_lost |= len(ends) > _MOST_ENDS
            self.told[pending.pop()[0]] = () if self.is_lost else tuple(ends)
        return self.told[first]

    def _behind(self, step: _Step) -> list[_Step]:
        """With what the reading goes on. Where the bracket closes, that is all there is to tell."""
        token, closer = self.tokens[step.at], _CLOSERS[step.kind]
        if token == closer and (closer != ">" or self._may_close(step)):
            self.told[step] = (step.at,)
            return []
        return [*dict.fromkeys(later for later, _ in self._ways(step))]

    def _begun(self, at: int, kind: str) -> _Step:
        """What is known of a part of a list that begins at a place."""
        state = _VALUE if kind == _INDEX else _EITHER if kind in (_GROUP, _CAST, _GIVEN) else _TYPE
        if kind == _LIST:
            words = self.tokens[at : at + 3]
            is_type = words[0] in ("class", "typename") and (
                words[1] in (",", ">", "=", ".") or words[2:] in ([","], [">"], ["="])
            )
            state = _NAMED if is_type or words[0] == "template" else _TYPE
        return _Step(at, state, kind)

    def _may_close(self, step: _Step) -> bool:
        if step.state in (_VALUE, _OWNER):
            return step.state == _VALUE and self._ends_value(step.at - 1)
        return self.tokens[step.at - 1] not in _OF_VALUES | {",", "="}

    def _is_operand(self, at: int) -> bool:
        """Whether a value may end with the token at a place, but for the `>` of a template."""
        token, before = (self.tokens[one] if one >= 0 else "" for one in (at, at - 1))
        if token == ".":
            return before[:1].isdigit()
        if token in self.types and before not in ("::", ".", "->"):
            return False
        return token in (")", "]", '"', "'") or token[:1].isdigit() or _is_name(token) and token != "operator"

    def _ends_value(self, at: int) -> bool:
        """The same with that. A `>` that a reading of a value has behind it has closed something."""
        is_new = self.tokens[at] in _BASIC or self.tokens[at] == "*" and self.tokens[at - 1] in _BASIC | {"*"}
        return is_new or self.tokens[at] == ">" or self._is_operand(at)  # `new int*` too

    def _begins_operand(self, at: int, kind: str) -> bool:
        """Whether a value may begin there. In a list of a template nothing is read through a pointer."""
        token, behind = self.tokens[at], self.tokens[min(at + 1, len(self.tokens) - 1)]
        if token in _BASIC or token in self.types:
            return behind in ("(", "::")
        if token in ("*", "&"):
            return _CLOSERS[kind] != ">"
        if token == ".":
            return behind[:1].isdigit()
        return token in _BEGINS_VALUE or token[:1].isdigit() or _is_name(token)

    # --- one token ----------------------------------------------------------------------------

    def _ways(self, step: _Step) -> Iterator[_Way]:
        """Where to go on behind the token at a place, and what is known there."""
        at, state, kind = step
        token, closer = self.tokens[at], _CLOSERS[kind]
        is_owned = state != _OWNER or token in ("::", "*", "<") or _is_name(token)
        if token in ("", ")", "]") or not is_owned:
            return
        if token == "<":
            yield from self._opened(step)
        if token in ("<", ">", ">>"):  # as a sign between two values
            is_free = (token, closer) != (">", ">") and state in (_VALUE, _EITHER)
            if is_free and self._is_compared(at) and self._begins_operand(at + 1, kind):
                yield _Step(at + 1, _VALUE, kind), None
        elif token == "[":
            yield from ((_Step(end + 1, state, kind), _INDEX) for end in self.ends[at, _INDEX])
        elif token == "(" and state == _VALUE and self.tokens[at + 1 : at + 3] in (["*", ")"], ["&", ")"]):
            return
        elif token == "(":  # behind a type or a declarator are no values, but in a `throw(...)`
            is_taken = state not in (_VALUE, _EITHER) and kind != _BEHIND and self.tokens[at - 1] not in _WITH_GROUP
            is_taken = is_taken and (self.ends[at, _TAKEN] or not self.has_values)
            inner = _TAKEN if is_taken else self._group_kind(at, state)
            yield from ((_Step(end + 1, state, kind), inner) for end in self.ends[at, inner])
        elif token == ",":
            if kind == _INDEX or kind == _ALL and not self._parts_declarators(at, state):
                return
            if state != _VALUE or self._ends_value(at - 1):
                yield self._begun(at + 1, kind), None
        elif token == "=":
            # a value is set to another only as in `a = b = 0`; `a = b < c, d<e>* f = 0` are two parameters
            if (kind == _LIST or closer != ">") and (state != _VALUE or self._ahead_of_name(at - 1) == "="):
                is_type = kind == _ALL and self.tokens[0] in ("using", "namespace")
                yield _Step(at + 1, _ALONE if state == _NAMED else _TYPE if is_type else _VALUE, kind), None
        elif token == ":" and kind == _ALL and state != _VALUE:
            before = self.tokens[at - 1] if at else ""
            if before in _BASIC or _is_name(before):  # the width of a member
                yield _Step(at + 1, _VALUE, kind), None
            if before in (")", "try") or not _TAGS.isdisjoint(self.tokens[:at]):
                yield self._begun(at + 1, _BEHIND), None
        elif token == ";":
            yield _Step(at + 1, _EITHER, kind), None
        elif later := self._after(at, state, kind in (_GIVEN, _CAST) or kind == _LIST and state == _ALONE):
            yield _Step(at + 1, later, kind), None

    def _is_compared(self, at: int) -> bool:
        """Whether the value ahead of a sign at a place may be compared: `X<int>` can't, and what is behind a
        `::template`, a `new` or a `typename` has a list, as a `static_cast` has."""
        before = self.tokens[at - 1] if at else ""
        if self.known.get(at) or before in _CASTS or self.tokens[max(at - 2, 0)] == "template":
            return False
        if self.tokens[at] == "<" and self._ahead_of_name(at - 1) in ("new", "typename"):
            return False
        return self._ends_value(at - 1) and before not in _BASIC | {"*"} and (before, self.tokens[at]) != (">", "<")

    def _opened(self, step: _Step) -> Iterator[_Way]:
        """Behind the list that a `<` opens, if it does."""
        at, state, kind = step
        inner = self._list_kind(at)
        if inner == _GIVEN and not (self.known.get(at, True) and _is_name(self.tokens[at - 1] if at else "")):
            return
        declared = _TYPE if state == _EITHER else state
        for end in self.ends[at, inner]:
            behind = self.tokens[end + 1]
            begins_value = _is_name(behind) or behind[:1].isdigit() or behind in ("<", "!", "~", '"', "'", "sizeof")
            if inner == _LIST:  # a declaration follows
                if self._begins_declaration(end + 1):
                    yield _Step(end + 1, declared, kind), inner
            elif behind in ("::", "("):
                yield _Step(end + 1, state, kind), inner
            elif state == _VALUE:
                # `h<int>` is a function here, which no `<` compares
                if not begins_value and self._ahead_of_name(at - 1) not in ("<", ">", ">>"):
                    yield _Step(end + 1, state, kind), inner
            elif behind in _OF_VALUES:  # `h<int> == 0`
                if state == _EITHER and not begins_value:
                    yield _Step(end + 1, _VALUE, kind), inner
            elif not behind[:1].isdigit() and behind != "<":
                yield _Step(end + 1, declared, kind), inner

    def _ahead_of_name(self, at: int) -> str:
        """What stands ahead of the name that ends at a place, with its scopes."""
        while at > 1 and self.tokens[at - 1] == "::" and _is_name(self.tokens[at - 2]):
            at -= 2
        return self.tokens[max(at - 1 - (self.tokens[max(at - 1, 0)] == "::"), 0)] if at else ""

    def _begins_declaration(self, at: int) -> bool:
        """Whether the declaration of a template may begin there. `S::*` has no type ahead of it."""
        behind = at
        while _is_name(self.tokens[behind]):
            behind += 1
            if self.tokens[behind] == "<" and (ends := self.ends.get((behind, _GIVEN))):
                behind = ends[0] + 1
            if self.tokens[behind] != "::":
                break
            behind += 1
            if self.tokens[behind] == "*":
                return False
        return _WORD.match(self.tokens[at]) is not None or self.tokens[at] in ("::", "~", "")

    def _parts_declarators(self, at: int, state: str) -> bool:
        """Whether a comma in no brackets may stand between what a declaration declares: there each has a name."""
        behind, second = (self.tokens[min(one, len(self.tokens) - 1)] for one in (at + 1, at + 2))
        is_type = behind in _KEYWORDS or _is_name(behind) and (_WORD.match(second) or second in ("*", "&"))
        return not is_type and (state == _VALUE or self._is_operand(at - 1))

    def _after(self, at: int, state: str, is_argument: bool) -> str | None:
        """What is known behind a word, a number or an operator, or None if it can't stand there."""
        token, before, behind = self.tokens[at], self.tokens[at - 1] if at else "", self.tokens[at + 1]
        is_second = self._is_operand(at - 1) and before != ")"
        if token == "*" and (state == _OWNER or before == "::" and state == _EITHER and is_argument):
            return _TYPE if state == _OWNER and before == "::" else None
        if is_argument and token in _NOT_GIVEN:
            return None
        if _is_name(token) and token not in _CASTS:
            ahead = _BASIC | self.types | ({"*", "&"} if state in (_TYPE, _ALONE) else _NONE)
            if is_argument and (before, state) != (">", _VALUE):
                last = next((k for k in range(at - 1, 0, -1) if self.tokens[k] not in ("const", "volatile")), 0)
                is_behind = self.tokens[last] in ahead | {"*", "&"} or self._is_operand(last)
                is_second |= before in ahead | {">"} or last < at - 1 and is_behind
            if not is_second or token[0] == "_":
                return state
            if is_argument and state != _VALUE and behind in ("::", "<"):
                return _OWNER
            return None if state == _VALUE or is_argument else _TYPE if state == _EITHER else state
        is_made = token in _BASIC - {"void"} and behind == "(" and state != _TYPE  # `int(4)`
        if token[:1].isdigit() or token == "sizeof" or token in _CASTS or is_made:
            if state in (_VALUE, _EITHER):
                return None if is_second else _EITHER if token in _BASIC and state == _EITHER else _VALUE
            return None if is_argument and token not in _BASIC else state
        if token in _BASIC or token in _OF_TYPES:
            if token in _TAGS and is_argument and not _WORD.match(behind):
                return None
            if state == _VALUE:  # `new unsigned int`, `typename T::V()`
                is_new = before in ("new", "operator", "::") or before in _BASIC or before in _OF_TYPES
                return state if is_new or token == "typename" and not is_second else None
            return _TYPE if state == _EITHER and token != "typename" else state
        if token in _OF_VALUES:
            if state in (_VALUE, _EITHER):
                return _VALUE
            return None if is_argument else state
        return state
