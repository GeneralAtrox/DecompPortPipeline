"""What the head of one declaration in C++ says, for `written_scopes`: where the type ends and which
names the declarators behind it give, what each parameter of a template takes, and which classes a
`struct V*` in it names.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import NamedTuple

from core.cxx.declarators import _parameter_name, _to_member
from core.cxx.head_tokens import (
    _SPECIFIERS, _TAGS, _TOKEN, _TYPE_OF, _WITH_GROUP, Angles, Tokens, _close, _cut, _is_instance_head,
    _is_name, _is_unclear, _outside, _template_lists, _tokens, doubtful,
)  # fmt: skip

BASIC = frozenset(
    "void bool char short int long float double signed unsigned wchar_t __int8 __int16 __int32 "
    "__int64".split()
)
CV = ("const", "volatile")
SKIPPED = (_SPECIFIERS - {*CV}) | {"template", '"', "typedef"}
_WIDTHS = {"__int8": "char", "__int16": "short", "__int32": "int", "__int64": "long long"}
LATE = ("bool", "wchar_t")  # these were no words of the language yet
BRACKETS = re.compile(r"[;{}]")
_NARROW = {"bool": "bool", "char": "char", "__int8": "char", "short": "short", "__int16": "short",
           "wchar_t": "short"}  # fmt: skip
_NO_NUMBERS = frozenset("void float double".split())
_SIGN = re.compile(r"\w+|\S")
_GROUPS = _WITH_GROUP - _TYPE_OF
_ANGLES = frozenset("<>")
_TAG = re.compile(r"\b(?:class|struct|union|enum)\b")


def head_key(head: str) -> str:
    """A head without its blanks, of which `unit_text` leaves some out of the text that it gives."""
    return " ".join(_SIGN.findall(head))


def split(tokens: Tokens) -> list[Tokens]:
    """What stands between the commas."""
    commas = [at for at in _outside(tokens) if tokens[at] == ","]
    return [tokens[start + 1 : end] for start, end in zip([-1, *commas], [*commas, len(tokens)])]


def basic(words: list[str]) -> str:
    """`unsigned short int` as `unsigned short`."""
    kept = [_WIDTHS.get(word, word) for word in words]
    longs = " ".join(kept).split().count("long")
    base = next((one for one in ("void", "bool", "wchar_t", "float", "char", "short") if one in kept), "")
    if "double" in kept:
        return "long double" if longs else "double"
    base = base or " ".join(["long"] * longs) or "int"
    if "unsigned" in kept or base == "char" and "signed" in kept:
        return f"{'unsigned' if 'unsigned' in kept else 'signed'} {base}"
    return base


def name_end(tokens: Tokens, at: int) -> int:
    """What stands behind the name with its scopes that begins at a place."""
    while at < len(tokens) and _is_name(tokens[at]):
        at += 1
        if tokens[at : at + 1] == ["<"] and (end := _close(tokens, at)):
            at = end + 1
        if tokens[at : at + 1] != ["::"] or tokens[at + 1 : at + 2] == ["*"]:
            break
        at += 1 + (tokens[at + 1 : at + 2] == ["template"])
    return at


def base_end(tokens: Tokens) -> int:
    """Where the declarator behind a type begins."""
    at, has_type, has_words = 0, False, False
    while at < len(tokens):
        token = tokens[at]
        if token in BASIC and not has_type:
            has_words = True
        elif _is_name(token) and not has_type and not has_words:
            at, has_type = name_end(tokens, at), True
            continue
        elif token not in CV and token not in _TAGS and token not in SKIPPED and token != "::":
            break
        at += 1
    return at


def own_name(tokens: Tokens) -> str | None:
    """The name that a declarator gives, which `Box<char>` is not in `(Box<char>::*PM)(int)`."""
    at = own_place(tokens)
    return None if at is None else tokens[at]


def own_place(tokens: Tokens, is_near: bool = False) -> int | None:
    """Where that name stands. If it `is_near`, it is one of the scope around: `V::f` and `~V` are none."""
    at = 0
    while at < len(tokens):
        if (member := _to_member(tokens, at)) is not None:
            at = member
        elif _is_name(tokens[at]) and tokens[at + 1 : at + 2] != ["::"]:
            is_far = tokens[max(at - 1, 0)] in ("::", "~") or tokens[at + 1 : at + 2] == ["<"]
            return None if is_near and is_far else at
        at += 1
    return None


def parameters(head: str) -> set[tuple[str, int | None]]:
    """The parameters that a head names behind a `template`, each with the number of its argument. Of
    two such lists, of a head that is unclear, or of a number that is no `int`, it is not told which value
    a name has. What stands behind a `=` is no parameter, nor is one of a parameter that is a template. If a
    head is unclear each name may be one."""
    if _is_unclear(head):
        return {(name, None) for tokens in _template_lists(head) for name in filter(_is_name, tokens)}
    lists, found = list(_template_lists(head, False)), set()
    for index, one in ((at, _cut(one, "=")) for tokens in lists for at, one in _listed(tokens)):
        is_told = len(lists) == 1 and len(one) == 2 and one[0] in ("class", "typename", "int")
        if name := _listed_name([token for token in one if token != "."]):
            found.add((name, index if is_told else None))
    return found


def _listed_name(tokens: Tokens) -> str | None:
    """The name of a parameter of a template, if it has one. In `template<K>` it has none, but a type."""
    if tokens[:1] == ["template"] or len(tokens) == 2 and tokens[0] in ("class", "typename"):
        return tokens[-1] if _is_name(tokens[-1]) else None
    return _parameter_name(tokens[base_end(tokens) :])


def lists_ahead(head: str) -> list[Tokens]:
    """What each `template` ahead of a function has between its brackets. That of one that is written out has
    none, as if it were empty."""
    return [*_template_lists(head, False)] or [[]] * _is_instance_head(head)


def listed_places(tokens: Tokens) -> dict[str | None, int | None]:
    """The names of the parameters in one such list, each with the number of its argument if that is told."""
    return {_listed_name([token for token in _cut(one, "=") if token != "."]): at for at, one in _listed(tokens)}


def _listed(tokens: Tokens) -> Iterator[tuple[int | None, Tokens]]:
    """The parameters of a template, each with its number. Behind a `>` without its `<`, as the second in
    `class T = X<1 < 2, int>, int N` has, some comma may be that of the arguments, so none is told."""
    is_told = True
    for index, one in enumerate(split(tokens)):
        is_told = is_told and not any(one[at] == ">" for at in _outside(one))
        yield index if is_told else None, one


def typedef_text(code: str, start: int) -> tuple[str, str | None, int] | None:
    """The text of the `typedef` that ends at a place: up to its `;`, or to the braces of the type
    in it and from behind them. Then where it ends."""
    depth, opened, closed = 0, None, start
    for found in BRACKETS.finditer(code, start):
        if found[0] == ";" and not depth:
            head = code[start : found.start()] if opened is None else code[start:opened]
            return head, None if opened is None else code[closed : found.start()], found.start()
        depth += (found[0] == "{") - (found[0] == "}")
        if depth < 0:
            return None
        if found[0] == "{" and opened is None:
            opened = found.start()
        closed = found.end()
    return None


def value_names(tokens: Tokens, is_behind: bool) -> Iterator[tuple[str, bool]]:
    """The functions and variables that a statement declares in the scope that it stands in. `is_behind`
    says that its type ends ahead of the tokens, as in `struct S {} s;`. With each comes whether it surely
    is one, which the `K` in `V(K);` and `WORD K f();` is not. The tokens are those of a head that is not
    unclear, so that each `<` in them is a bracket: no comma of `Pair<int, S>::* h` parts anything."""
    tokens = ["int", *tokens] if is_behind else tokens
    for one in split(tokens[base_end(tokens) :]):
        if (at := own_place(one, True)) is not None:
            is_clear = all(one[place] != "(" for place in _outside(one) if place < at)
            yield one[at], is_clear and one[at + 1 : at + 2] in ([], ["("], ["["], ["="], [":"])


def _parted(tokens: Tokens) -> list[Tokens]:
    """What stands between the commas that are in no parentheses, where it can't be told which `<` are
    brackets. One in the arguments of a template, as in `X<1, K>::V`, parts these as well."""
    parts, depth = [[]], 0
    for token in tokens:
        depth += (token in ("(", "[")) - (token in (")", "]"))
        if token == "," and not depth:
            parts.append([])
        else:
            parts[-1].append(token)
    return parts


def _outer_signs(tokens: Tokens) -> set[str]:
    """What stands in no parentheses."""
    found, depth = set(), 0
    for token in tokens:
        depth += (token in ("(", "[")) - (token in (")", "]"))
        if not depth:
            found.add(token)
    return found


def _apart(parts: list[Tokens], is_set: list[bool]) -> list[bool]:
    """Whether the comma ahead of each part surely is one of the whole list. It is if a name `is_set` to
    something there, as no argument of a template is. Else it may stand behind a `<` that a part has since
    the last such name, if a `>` comes ahead of the next one."""
    found, is_open, doubtful = [True] * len(parts), False, []
    for at, part in enumerate(parts):
        if is_set[at]:
            is_open, doubtful = False, []
        elif is_open:
            doubtful.append(at)
        signs = _outer_signs(part)
        if not signs.isdisjoint((">", ">>")):
            for one in doubtful:
                found[one] = False
            doubtful = []
        is_open |= "<" in signs
    return found


def loose_names(tokens: Tokens) -> Iterator[str]:
    """What a statement may declare whose `<` and `>` can't be paired."""
    behind = zip(tokens, [*tokens[1:], ""])
    return (name for name, sign in behind if _is_name(name) and sign not in ("<", "::"))


class Enumerator(NamedTuple):
    """`is_sure` says that its name surely is one, and `end` where it ends in the braces. It is `more` than the
    `value`, which is 0 if it is empty; None if this isn't told."""

    name: str
    is_sure: bool
    end: int
    value: tuple[str, ...]
    more: int | None


def enumerators(body: str) -> Iterator[Enumerator]:
    """What stands behind the `{` and each `,` of an enumeration that is in no brackets. If it can't be told
    which `<` are some, a `,` may stand in a value too if there is one ahead of it."""
    places = [*_TOKEN.finditer(body)]
    parts, is_read = _enumerated([one[0] for one in places])
    is_apart_from = [True] * len(parts) if is_read else _apart(parts, [one[1:2] == ["="] for one in parts])
    value, more, at = (), -1, 0
    for one, is_apart in zip(parts, is_apart_from):
        at += len(one) + 1
        if not one or not _is_name(one[0]):
            more = None if one else more
            continue
        is_sure = is_apart and (len(one) == 1 or one[1] == "=")
        if len(one) > 1:
            value, more = tuple(one[2:]), 0
        elif more is not None:
            more += 1
        more = more if is_sure and (is_read or _ANGLES.isdisjoint(value)) else None
        end = places[at - 1].start() if at <= len(places) else len(body)
        yield Enumerator(one[0], is_sure, end, value if more is not None else (), more)


def _enumerated(tokens: Tokens) -> tuple[list[Tokens], bool]:
    """What stands between the commas of an enumeration, and whether it was told of each `<` and `>` in it
    if it is a bracket. Its names with their values are read as those of variables are."""
    if _ANGLES.isdisjoint(tokens):
        return _parted(tokens), True
    told = Angles(["int", *(tokens[:-1] if tokens[-1:] == [","] else tokens)]).reading()
    if told is None or any(map(doubtful, told)):
        return _parted(tokens), False
    return split(told[1:]), True


def tagged(tokens: Tokens) -> Iterator[str]:
    """The names of the classes that `struct V` stands for, with nothing around it. The `class T` of a
    `template<class T>` is none."""
    if _TAGS.isdisjoint(tokens):
        return
    lists = [
        (at, _close(tokens, at + 1) or len(tokens))
        for at, pair in enumerate(zip(tokens, tokens[1:])) if pair == ("template", "<")
    ]  # fmt: skip
    for at, token in enumerate(tokens):
        if any(start < at < end for start, end in lists):
            continue
        if token in _TAGS and tokens[at + 1 : at + 2] and _is_name(tokens[at + 1]):
            if tokens[at + 2 : at + 3] not in (["::"], ["<"]):
                yield tokens[at + 1]


def tagged_apart(head: str) -> Iterator[tuple[str, bool]]:
    """The same of what `_read` leaves out of a head: what a parameter of a template is if no argument is
    given for it, and what a function throws. The type of such a parameter comes too, and is said to
    be one: of `template<struct V* P>`, MSVC 6.5 has the class in no namespace."""
    if not _TAG.search(head):
        return
    for one in (one for tokens in _template_lists(head) for one in split(tokens)):
        ahead = _cut(one, "=")
        yield from ((name, False) for name in tagged(one[len(ahead) :]))
        yield from ((name, True) for name in tagged(ahead[:-2] if ahead[-2:-1] == ["class"] else ahead))
    tokens = _tokens(head)
    for at, pair in enumerate(zip(tokens, tokens[1:])):
        if pair[0] in _GROUPS and pair[1] == "(":
            yield from ((name, False) for name in tagged(tokens[at + 2 : _close(tokens, at + 1)]))


def tagged_values(body: str) -> Iterator[str]:
    """The same of what stands in the braces of an enumeration, or of a variable."""
    return tagged(_TOKEN.findall(body)) if _TAG.search(body) else iter(())


def taken(head: str) -> tuple[str, ...]:
    """What each parameter takes of the template that a head declares: a "type", a "template" or a number
    as one of `KEEPS`, or nothing if that can't be told. Only the last of two lists is that of the
    name itself."""
    lists = [] if _is_instance_head(head) or _is_unclear(head) else [*_template_lists(head, False)]
    return tuple("" if at is None else _kind(one) for at, one in _listed(lists[-1])) if lists else ()


def _kind(tokens: Tokens) -> str:
    tokens = _cut(tokens, "=")
    if "." in tokens or not tokens:
        return ""
    if tokens[0] == "template":
        return "template"
    if tokens[0] in ("class", "typename") and len(tokens) <= 2:
        return "type"
    words = [token for token in tokens if token not in CV]
    words = words[:-1] if len(words) > 1 and _is_name(words[-1]) else words
    if len(words) == 1 and _is_name(words[0]):  # by a typedef, or the type that another parameter takes
        return "bool"
    if not BASIC.issuperset(words) or not _NO_NUMBERS.isdisjoint(words):
        return "value"
    narrow = next((_NARROW[word] for word in words if word in _NARROW), "")
    return narrow or ("int" if {*words} <= {"int", "signed"} else "wide")
