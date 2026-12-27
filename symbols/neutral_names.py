"""`Class::Method` from Visual C++ and CodeWarrior names, so that two systems can be compared.

Parameters are left out: the two spell them too differently. Templates give None. An operator is only
its sign or word here, such as `+` or `new[]`; `written_name` has it as C++ does.
"""
from __future__ import annotations

import re

CONVERSION = "{conversion}"  # to which type is not said: `operator int` and `operator bool` have the same
_MSVC_OPERATORS = {
    "0": "{ctor}", "1": "{dtor}", "2": "new", "3": "delete", "4": "=", "5": ">>", "6": "<<",
    "7": "!", "8": "==", "9": "!=", "A": "[]", "B": CONVERSION, "C": "->", "D": "*", "E": "++",
    "F": "--", "G": "-", "H": "+", "I": "&", "J": "->*", "K": "/", "L": "%", "M": "<", "N": "<=",
    "O": ">", "P": ">=", "Q": ",", "R": "()", "S": "~", "T": "^", "U": "|", "V": "&&",
    "W": "||", "X": "*=", "Y": "+=", "Z": "-=", "_0": "/=", "_1": "%=", "_2": ">>=",
    "_3": "<<=", "_4": "&=", "_5": "|=", "_6": "^=", "_G": "{dtor}", "_E": "{dtor}",
    "_U": "new[]", "_V": "delete[]",
}  # fmt: skip
_CW_OPERATORS = {
    "__ct": "{ctor}", "__dt": "{dtor}", "__nw": "new", "__dl": "delete", "__nwa": "new[]",
    "__dla": "delete[]", "__as": "=", "__rs": ">>", "__ls": "<<", "__nt": "!", "__eq": "==",
    "__ne": "!=", "__vc": "[]", "__cl": "()", "__rf": "->", "__ml": "*", "__pp": "++",
    "__mm": "--", "__mi": "-", "__pl": "+", "__ad": "&", "__dv": "/", "__md": "%", "__lt": "<",
    "__le": "<=", "__gt": ">", "__ge": ">=", "__co": "~", "__er": "^", "__or": "|", "__aa": "&&",
    "__oo": "||", "__amu": "*=", "__apl": "+=", "__ami": "-=", "__adv": "/=", "__amd": "%=",
    "__ars": ">>=", "__als": "<<=", "__aad": "&=", "__aor": "|=", "__aer": "^=", "__rm": "->*",
    "__cm": ",",
}  # fmt: skip
_CW_CONVERSION = re.compile(r"__op[CVPR]*(?:[US]?[a-z]|\d+\D.*|[QFAM]\d?.*)")
_CW_SCOPE = re.compile(r"(?:Q(\d))?(\d+)")


def neutral_name(name: str) -> str | None:
    """None for a name that says no function, or one that can't be read."""
    if name.startswith("?"):
        return _msvc(name)
    name = name.removeprefix(".")
    if found := _codewarrior(name):
        return found
    if re.fullmatch(r"_?[A-Za-z]\w*(@\d+)?", name) and "__" not in name.lstrip("_"):
        return name.partition("@")[0].removeprefix("_")
    return None


def _msvc(name: str) -> str | None:
    text = name[1:]
    if text.startswith("?"):
        code = text[1:3] if text[1:2] == "_" else text[1:2]
        method = _MSVC_OPERATORS.get(code)
        text = text[1 + len(code) :]
        if method is None:
            return None
    else:
        method, _, text = text.partition("@")
    scope, end, _ = text.partition("@@") if not text.startswith("@") else ("", "@", "")
    if not end or "?" in scope or "?" in method or "$" in scope + method:
        return None
    parts = [part for part in reversed(scope.split("@")) if part]
    return "::".join([*parts, method])


def _codewarrior(name: str) -> str | None:
    for match in re.finditer(r"__(?=[FQ\d])", name):
        method, rest = name[: match.start()], name[match.end() :]
        if not method or "<" in name:
            continue
        parts = []
        if rest[0] != "F":
            scope = _CW_SCOPE.match(rest)
            if not scope:
                continue
            at, count = 2 if scope[1] else 0, int(scope[1] or 1)
            for _ in range(count):
                length = re.match(r"\d+", rest[at:])
                if not length:
                    break
                at += length.end()
                parts.append(rest[at : at + int(length[0])])
                at += int(length[0])
            if len(parts) != count or not re.match(r"C?F|$", rest[at:]):
                continue
        if parts and _CW_CONVERSION.fullmatch(method):
            method = CONVERSION
        return "::".join([*parts, _CW_OPERATORS.get(method, method)])
    return None


_SIGNS = frozenset({*_MSVC_OPERATORS.values(), *_CW_OPERATORS.values()}) - {"{ctor}", "{dtor}", CONVERSION}
_WRITTEN = re.compile(r"((?:\w+::)*)(operator\b(?!\w).*|~?\w+)", re.DOTALL)


def split_name(name: str) -> tuple[str, str]:
    """The scopes and the last part of a name as C++ writes it. In `Hut::operator Town::Key*` that is
    all from `operator` on."""
    found = _WRITTEN.fullmatch(name)
    scope, _, last = (found[1][:-2], "", found[2]) if found else name.rpartition("::")
    return scope, last


def written_name(name: str) -> str:
    """A name of `neutral_name` with its operator as C++ writes it: `Hut::operator new`, `operator+`,
    `Hut::operator()`. All other names stay as they are, and so does one that is written already."""
    scope, _, last = name.rpartition("::")
    if last not in _SIGNS:
        return name
    last = f"operator {last}" if last[0].isalpha() else f"operator{last}"
    return f"{scope}::{last}" if scope else last
