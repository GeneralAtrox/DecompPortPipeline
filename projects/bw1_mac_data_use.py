"""Whether a name in a function body is a use of one global or class `static`: not a member of an object, a type,
a declaration, or a parameter or local variable that hides it. By its text alone, without a compiler.

Where that can't be told, it is no use: `Corpus.live_user` of `bw1_mac_null.py` only reports what has to be one.
"""
from __future__ import annotations

import re

from projects.bw1_mac_source import Decl, Source, match_close
from projects.bw1_mac_types import split_args

_QUALIFIER = re.compile(r"((?:[A-Za-z_]\w*\s*(?:<[^<>;(){}]*>\s*)?::\s*)+|::\s*)$")
_MEMBER = re.compile(r"(\w*)\s*(?:\.|->)\s*$")
_SIZEOF = re.compile(r"\bsizeof\s*\(?\s*$")
_KEYWORDS = r"(?:return|else|if|while|for|do|switch|case|goto|new|delete|throw|sizeof|not|and|or|operator)"
_WORD = r"[A-Za-z_][\w:]*(?:<[^;{}()]*>)?"
_TYPE = rf"(?!{_KEYWORDS}\b){_WORD}(?: {_WORD})*(?: ?[*&](?!&) ?(?:const\b)?)*"
_DECLARES = re.compile(rf"{_TYPE}|{_TYPE} ?\b[A-Za-z_]\w*\b(?! ?::).*, ?(?:[*&] ?)*")  # `int NAME`, `int a = 1, *NAME`
_LABEL = re.compile(r"(?:case\b.*?(?<!:)|\w+ ?):(?!:) ?")
_AS_TYPE = re.compile(r"\s*(?:::|[*&]+\s*[)>,])|\s+[A-Za-z_]")  # `NAME::x`, `(NAME*)`, `NAME x`
_POINTER_TO = re.compile(r"\s*[*&]+\s*\w+\s*[;=,(]")  # `NAME* x;`, where a statement starts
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


def _statement(text: str) -> str:
    """The start of a statement on one line: without labels, and without what stands in brackets."""
    text = " ".join(_MARKERS.sub(" ", text).split())
    while (shorter := _GROUP.sub("", text)) != text:
        text = shorter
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
            assigns = top.keyword not in ("if", "while", "switch") or re.match(r"\s*=(?!=)", after)
            if top.declares and assigns and _DECLARES.fullmatch(before):
                if m.start() == at:
                    return False
                if not re.match(r"extern\b", before):
                    next(one for one in reversed(blocks) if one.bracket == "{").hides = True
            elif m.start() == at:
                kind = _AS_TYPE.match(after) or top.declares and not before and _POINTER_TO.match(after)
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
    if found := _QUALIFIER.search(before):
        given = tuple(one for one in re.findall(r"\w+", re.sub(r"<[^<>]*>", "", found[1])) if not re.fullmatch(_KEYWORDS, one))
        return own[len(own) - len(given):] == given if given else not own
    nearest = max((one for one in scopes if inside[:len(one)] == one), key=len, default=None)
    if nearest != own or not own and inside and not same_file and len(scopes) > 1:
        return False  # a member of the caller's class, or perhaps one that it inherits
    if _is_parameter(caller, name):
        return False
    body = start + len(caller.head)
    return at < body or _is_variable(caller.body, at - body, name)
