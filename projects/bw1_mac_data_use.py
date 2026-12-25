"""Whether a name in a function body is a use of one global or class `static`: not a member of an object, a type,
a declaration, or a parameter or local variable that hides it. By its text alone, without a compiler.

Where that can't be told, it is no use: `Corpus.live_user` of `bw1_mac_null.py` only reports what has to be one.
"""
from __future__ import annotations

import re

from projects.bw1_mac_source import Decl, Source, match_close
from projects.bw1_mac_types import split_args

_MEMBER = re.compile(r"(\w*)\s*(?:\.|->)\s*$")
_SIZEOF = re.compile(r"\bsizeof\s*\(?\s*$")
_KEYWORDS = r"(?:return|else|if|while|for|do|switch|case|goto|new|delete|throw|sizeof|not|and|or|operator)"
_WORD = r"[A-Za-z_][\w:]*(?:<[^;{}()]*>)?"
_TYPE = rf"(?!{_KEYWORDS}\b){_WORD}(?: {_WORD})*(?: ?[*&](?!&) ?(?:const\b)?)*"
_DECLARES = re.compile(rf"{_TYPE}|{_TYPE} ?\b[A-Za-z_]\w*\b(?! ?::).*, ?(?:[*&] ?)*")  # `int NAME`, `int a = 1, *NAME`
_LABEL = re.compile(r"(?:case\b.*?(?<!:)|\w+ ?):(?!:) ?")
_PREFIX = re.compile(r"(?:(?:const|volatile|static|register|extern|mutable|typedef|struct|class|union|enum)\b ?)+")
_AFTER_PREFIX = re.compile(r"\s*(?:::|[*&])|\s+[A-Za-z_]")  # `const NAME* p` names a type, and `const NAME = 1` a variable
_AS_TYPE = re.compile(r"\s*(?:::|[*&]+\s*[)>,])|\s+[A-Za-z_]")  # `NAME::x`, `(NAME*)`, `NAME x`
_POINTER = r"\s*(?:(?:\*|&(?!&))\s*)+[A-Za-z_]\w*\s*"
_POINTER_TO = re.compile(rf"{_POINTER}(?:[;,(]|=(?!=))")  # `NAME* x;`, where a statement starts
_POINTER_IF = re.compile(rf"{_POINTER}=(?!=)")  # `if (NAME* x = y)`: a condition declares nothing without a value
_LAST_WORD = re.compile(r"\b[A-Za-z_]\w*$")
_NO_ARGUMENTS = re.compile(  # `a < b && c > ::NAME` and `a ? b < c : d > ::NAME` compare
    r"[;{}?]|(?<![=!<>])=(?!=)|(?<!:):(?!:)|\|\||&&(?!\s*(?:[>,]|$))")
_BRACKET = re.compile(r"<<|<=|>=|->|>>(?=\s*[\w(])|[()\[\]<>]")  # `>>` closes two lists, unless a number follows it
_GROUP = re.compile(r"\([^()]*\)|\[[^\[\]]*\]|\{[^{}]*\}")
_MARKERS = re.compile("[\x01-\x03]")


def _parameters(caller: Decl) -> tuple[str, int]:
    """(the parameter list of a function, where it ends in its head)"""
    head = re.sub(r"__declspec\s*\([^)]*\)", lambda m: " " * len(m[0]), caller.head)
    plain = caller.scope[-1].split("<")[0] if caller.name in ("__ct", "__dt") and caller.scope else caller.name
    found = re.search(rf"\b{re.escape(plain)}\s*\(", head) or re.search(r"\(", head)
    if not found:
        return "", len(head)
    close = match_close(head, found.end() - 1, "(", ")")
    return head[found.end():close], close + 1


def _is_parameter(caller: Decl, name: str) -> bool:
    word = re.compile(rf"\b{name}\b")
    return any(word.search(re.sub(r"\[[^\]]*\]", " ", one.split("=")[0])) for one in split_args(_parameters(caller)[0]))


def _opening(text: str) -> int:
    """Where the `>` or `)` at the end of a text was opened, or -1. In round brackets, `<` and `>` only compare.

    So does a `<` after anything but a name: `A<1 < 2>` is opened after the `A`."""
    open_ = {")": "(", "]": "[", ">": "<"}
    closers: list[str] = []
    for found in reversed(list(_BRACKET.finditer(text))):
        token, at = found[0], found.start()
        if token in (")", "]") or token == ">" and closers[-1:] in ([], [">"]):
            closers.append(token)
        elif not closers:
            return -1
        elif token in ("(", "[") or token == "<" and closers[-1] == ">" and _LAST_WORD.search(text[max(0, at - 200):at].rstrip()):
            if open_[closers.pop()] != token:
                return -1
            if not closers:
                return at
    return -1


def _qualifier(text: str) -> tuple[str, ...] | None:
    """The scopes named by the `A::B<C<D> >::` that a text ends with: () for the global `::`, None if they can't be read."""
    names: tuple[str, ...] = ()
    while (text := text.rstrip()).endswith("::"):
        text = text[:-2].rstrip()
        closer, at = text[-1:], _opening(text) if text.endswith((">", ")")) else len(text)
        if closer == ">" and (at < 0 or _NO_ARGUMENTS.search(_outside(text[at + 1:-1]))):
            return names  # `a > ::NAME`
        word = _LAST_WORD.search(text[:max(at, 0)].rstrip())
        if closer == ")":  # `(float)::NAME` and `if (a) ::NAME = b`, or else a macro
            return names if at >= 0 and (not word or re.fullmatch(_KEYWORDS, word[0])) else None
        if not word or re.fullmatch(_KEYWORDS, word[0]):
            return names
        names, text = (word[0], *names), text[:word.start()]
    return names


def _outside(text: str) -> str:
    """A text on one line, without what stands in brackets."""
    text = " ".join(_MARKERS.sub(" ", text).split())
    while (shorter := _GROUP.sub("", text)) != text:
        text = shorter
    return text


def _statement(text: str) -> str:
    """The start of a statement on one line: without labels, and without what stands in brackets."""
    text = _outside(text)
    while label := _LABEL.match(text):
        text = text[label.end():]
    return text.strip()


class _Block:
    """An open bracket: where its current statement starts, and whether that can declare something."""

    def __init__(self, bracket: str, start: int, before: str = "", plain: bool = True):
        self.bracket, self.start, self.hides = bracket, start, False
        self.keyword = m[1] if bracket == "(" and (m := re.search(r"\b(for|catch|if|while|switch)\s*$", before)) else ""
        self.declares = plain and not re.search(r"[=,(]\s*$", before) if bracket == "{" else bool(self.keyword)


def _is_variable(body: str, at: int, name: str) -> bool:
    """Whether the name at an offset of a body is an expression that no local variable of that name is meant by."""
    blocks = [_Block("{", 1)]
    for m in re.compile(rf"[{{}}()\[\];]|\b{name}\b").finditer(body, 1, at + len(name)):
        token, top = m[0], blocks[-1]
        if token in "{([":
            blocks.append(_Block(token, m.end(), body[max(0, m.start() - 40):m.start()], top.declares or top.bracket != "{"))
        elif token in "})]":
            if len(blocks) > 1:
                blocks.pop()
            if token == "}" and top.declares:
                blocks[-1].start = m.end()
        elif token == ";":
            top.start = m.end()
            top.declares = top.declares and top.bracket == "{"  # only the first part of a `for` declares
        else:
            after = body[m.end():m.end() + 80]
            before = _statement(body[top.start:m.start()])
            condition = top.keyword in ("if", "while", "switch")
            assigns = not condition or re.match(r"\s*=(?!=)", after)
            prefixed = _PREFIX.fullmatch(before)
            if top.declares and assigns and _DECLARES.fullmatch(before) and not (prefixed and _AFTER_PREFIX.match(after)):
                if m.start() == at:
                    return False
                if not re.match(r"extern\b", before):
                    next(one for one in reversed(blocks) if one.bracket == "{").hides = True
            elif m.start() == at:
                pointer = _POINTER_IF if condition else _POINTER_TO
                kind = prefixed or _AS_TYPE.match(after) or top.declares and not before and pointer.match(after)
                return not kind and not any(one.hides for one in blocks)
    return False


def is_data_use(source: Source, at: int, caller: Decl, name: str, own: tuple[str, ...], inside: tuple[str, ...],
                scopes: set[tuple[str, ...]], same_file: bool) -> bool:
    """Whether the name at an offset inside `caller` is the data `own::name`.

    `inside` is the scope of the caller, `scopes` those of everything known that has this name."""
    if not source.text.startswith(name, at):
        return False  # in a #define
    start = caller.offset
    before = source.text[max(start, at - 200):at]
    if (found := _MEMBER.search(before)) and not (own and found[1] == "this" and inside == own):
        return False
    if at < start + _parameters(caller)[1] or _SIZEOF.search(before):
        return False
    if found:
        return True
    if before.rstrip().endswith("::"):
        given = _qualifier(source.text[start:at])
        return given is not None and (own[len(own) - len(given):] == given if given else not own)
    nearest = max((one for one in scopes if inside[:len(one)] == one), key=len, default=None)
    if nearest != own or not own and inside and not same_file and len(scopes) > 1:
        return False  # a member of the caller's class, or perhaps one that it inherits
    if _is_parameter(caller, name):
        return False
    body = start + len(caller.head)
    return at < body or _is_variable(caller.body, at - body, name)
