"""What the head of one declaration in C++ says, for `written_scopes`: where the type ends and which
names the declarators behind it give, what each parameter of a template takes, and which classes a
`struct V*` in it names.
"""
from __future__ import annotations

import re
from collections.abc import Iterator

from core.definition_scan import _is_instance_head, _is_name, _to_member
from core.head_tokens import (
    _MARKS, _SPECIFIERS, _TAGS, _TOKEN, _TYPE_OF, _WITH_GROUP, Tokens, _close, _cut, _outside,
    _template_end, _template_lists,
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
_NUMBER = re.compile(r"(0[xX][\da-fA-F]+|0[0-7]*|[1-9][0-9]*)[uUlL]*", re.ASCII)
_MOST_INT = 0x7FFFFFFF
# The greatest number that each kind of a template's parameter surely keeps as it is. An `int` keeps one
# below 0 too. What has another type may be a `bool`, or a pointer, whose 0 MSVC 6.5 writes otherwise.
KEEPS = {"int": _MOST_INT, "wide": _MOST_INT, "short": 0x7FFF, "char": 0x7F, "bool": 1, "value": -1}
_NARROW = {"bool": "bool", "char": "char", "__int8": "char", "short": "short", "__int16": "short",
           "wchar_t": "short"}  # fmt: skip
_NO_NUMBERS = frozenset("void float double".split())
_GROUPS = _WITH_GROUP - _TYPE_OF
_TAG = re.compile(r"\b(?:class|struct|union|enum)\b")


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


def number(tokens: Tokens) -> int | None:
    """The value of a whole number, or of one that is shifted; None for all else, and for what is no
    `int` any more, or was none."""
    while tokens[:1] == ["("] and _close(tokens, 0) == len(tokens) - 1:
        tokens = tokens[1:-1]
    if shifts := [at for at in _outside(tokens) if tokens[at] in ("<<", ">>")]:
        value, places = number(tokens[: shifts[-1]]), number(tokens[shifts[-1] + 1 :])
        if value is None or places is None or not (0 <= value <= _MOST_INT and 0 <= places < 32):
            return None
        value = value << places if tokens[shifts[-1]] == "<<" else value >> places
        return value if value <= _MOST_INT else None
    sign = -1 if tokens[:1] == ["-"] else 1
    found = _NUMBER.fullmatch("".join(tokens[sign < 0 :]))
    if not found:
        return None
    value = int(found[1], 16 if "x" in found[1].lower() else 8 if found[1][0] == "0" else 10)
    return sign * value if value <= _MOST_INT else None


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


def own_name(tokens: Tokens, is_near: bool = False) -> str | None:
    """The name that a declarator gives, which `Box<char>` is not in `(Box<char>::*PM)(int)`. If it
    `is_near`, it is one of the scope around: `V::f` and `~V` are none."""
    at = 0
    while at < len(tokens):
        if (member := _to_member(tokens, at)) is not None:
            at = member
        elif _is_name(tokens[at]) and tokens[at + 1 : at + 2] != ["::"]:
            is_far = tokens[max(at - 1, 0)] in ("::", "~") or tokens[at + 1 : at + 2] == ["<"]
            return None if is_near and is_far else tokens[at]
        at += 1
    return None


def parameters(head: str) -> set[tuple[str, int | None]]:
    """The parameters that a head names behind a `template`, each with the number of its argument. Of
    two such lists, or of a number that is no `int`, it is not told which value a name has. What
    stands behind a `=` is no parameter."""
    lists, found = list(_template_lists(head)), set()
    for index, one in ((at, _cut(one, "=")) for tokens in lists for at, one in _listed(tokens)):
        names = [token for token in one if _is_name(token)]
        is_told = len(lists) == 1 and len(one) == 2 and one[0] in ("class", "typename", "int")
        # `int (*F)(X x)`: which of the names it is, is not told.
        found |= {(name, index if is_told else None) for name in (names if "(" in one else names[-1:])}
    return found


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
    says that its type ends ahead of the tokens, as in `struct S {} s;`. More names than these may
    come, as no `<` is read as a bracket: in `int a = b < c, d = e > f` it is none. With each comes
    whether it surely is one, which the `K` in `V(K);` and `WORD K f();` is not."""
    tokens = ["int", *tokens] if is_behind else tokens
    names, places = [], []
    for one in (parts := _parted(tokens[base_end(tokens) :])):
        names.append(own_name(one, True))
        places.append(one.index(names[-1]) + 1 if names[-1] else 0)
    is_set = [bool(at) and one[at : at + 1] == ["="] for one, at in zip(parts, places)]
    for one, name, at, is_apart in zip(parts, names, places, _apart(parts, is_set)):
        if name:
            is_clear = is_apart and "(" not in one[:at]
            yield name, is_clear and one[at : at + 1] in ([], ["("], ["["], ["="], [":"])


def _parted(tokens: Tokens) -> list[Tokens]:
    """What stands between the commas that are in no parentheses. One in the arguments of a template, as in
    `X<1, K>::V`, parts these as well, as in `a < b, c > d` it is none of such a list."""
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


def enumerators(body: str) -> Iterator[tuple[str, bool]]:
    """What stands behind the `{` and each `,` of an enumeration that is in no parentheses, and whether that
    `,` surely is none in a value."""
    parts = _parted(_TOKEN.findall(body))
    is_set = [one[1:2] == ["="] for one in parts]
    for one, is_apart in zip(parts, _apart(parts, is_set)):
        if one and _is_name(one[0]):
            yield one[0], is_apart and (len(one) == 1 or one[1] == "=")


def tagged(tokens: Tokens) -> Iterator[str]:
    """The names of the classes that `struct V` stands for, with nothing around it. The `class T` of a
    `template<class T>` is none."""
    if _TAGS.isdisjoint(tokens):
        return
    lists = [
        (at, _template_end(tokens, at + 1) or len(tokens))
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
    tokens = _TOKEN.findall(_MARKS.sub(" ", head))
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
    lists = [] if _is_instance_head(head) else [*_template_lists(head, False)]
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


def keeps(kinds: set[str], value: int | None) -> bool:
    """Whether a number stays what it is as the argument of a parameter that is one of these kinds."""
    if value is None or "" in kinds or not (most := [KEEPS[kind] for kind in kinds if kind in KEEPS]):
        return False
    return value <= min(most) and (value >= 0 or kinds & KEEPS.keys() == {"int"})
