"""What the head of one declaration in C++ says, for `written_scopes`: where the type ends and which
names the declarators behind it give, what each parameter of a template takes, and which classes a
`struct V*` in it names.
"""
from __future__ import annotations

import re
from collections.abc import Iterator

from core.definition_scan import _is_instance_head, _is_name, _to_member
from core.head_tokens import _SPECIFIERS, _TAGS, _TOKEN, Tokens, _close, _cut, _outside, _template_lists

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
    for index, one in ((at, _cut(one, "=")) for tokens in lists for at, one in enumerate(split(tokens))):
        names = [token for token in one if _is_name(token)]
        is_told = len(lists) == 1 and one[:1] in (["class"], ["typename"], ["int"]) and len(one) == 2
        # `int (*F)(X x)`: which of the names it is, is not told.
        found |= {(name, index if is_told else None) for name in (names if "(" in one else names[-1:])}
    return found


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


def value_names(tokens: Tokens, is_behind: bool) -> Iterator[str]:
    """The functions and variables that a statement declares in the scope that it stands in. `is_behind`
    says that its type ends ahead of the tokens, as in `struct S {} s;`. More names than these may
    come, as no `<` is read as a bracket: in `int a = b < c, d = e > f` it is none."""
    tokens = ["int", *tokens] if is_behind else tokens
    rest, depth, start = tokens[base_end(tokens) :], 0, 0
    for at, token in enumerate([*rest, ","]):
        depth += (token in ("(", "[")) - (token in (")", "]"))
        if token == "," and not depth:
            name, start = own_name(rest[start:at], True), at + 1
            if name:
                yield name


def loose_names(tokens: Tokens) -> Iterator[str]:
    """What a statement may declare whose `<` and `>` can't be paired."""
    behind = zip(tokens, [*tokens[1:], ""])
    return (name for name, sign in behind if _is_name(name) and sign not in ("<", "::"))


def enumerators(body: str) -> Iterator[str]:
    """What stands behind the `{` and each `,` of an enumeration."""
    tokens = [",", *_TOKEN.findall(body)]
    return (name for before, name in zip(tokens, tokens[1:]) if before == "," and _is_name(name))


def tagged(tokens: Tokens) -> Iterator[str]:
    """The names of the classes that `struct V` stands for, with nothing around it. The `class T` of a
    `template<class T>` is none."""
    lists = [(at, _close(tokens, at + 1) or len(tokens)) for at, pair in enumerate(zip(tokens, tokens[1:]))
             if pair == ("template", "<")]  # fmt: skip
    for at, token in enumerate(tokens):
        if any(start < at < end for start, end in lists):
            continue
        if token in _TAGS and tokens[at + 1 : at + 2] and _is_name(tokens[at + 1]):
            if tokens[at + 2 : at + 3] not in (["::"], ["<"]):
                yield tokens[at + 1]


def taken(head: str) -> tuple[str, ...]:
    """What each parameter takes of the template that a head declares: "type", "template" or "value", or
    nothing if that can't be told. Only the last of two lists is that of the name itself."""
    lists = [] if _is_instance_head(head) else [*_template_lists(head)]
    if any("template" in tokens for tokens in lists):
        return ()
    return tuple(map(_kind, split(lists[-1]))) if lists else ()


def _kind(tokens: Tokens) -> str:
    tokens = _cut(tokens, "=")
    if "." in tokens or not tokens:
        return ""
    return "type" if tokens[0] in ("class", "typename") and len(tokens) <= 2 else "value"
