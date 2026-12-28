"""Suggest missing trailing integer arguments in generated PS2 calls.

A comparison can leave the value in an argument register. This is a
candidate generator only. Require independent recompilation and verification.
"""
import re

_DECL = re.compile(r"^[\w *]+ (fn\d*_[a-f0-9]+)\(\.\.\.\);$", re.M)
_CALL = re.compile(
    r"^ +if \((?P<value>\w+(?:(?:\.|->)\w+)*) (?:[<>!=]=|[<>]) -?\d+\)"
    r" \{(?: \} else \{)?\n"
    r" +(?P<callee>fn\d*_[a-f0-9]+)\(&(?P<data>D\d*_[a-f0-9]+)"
    r"(?P<args>(?:, &?\w+(?:(?:\.|->)\w+)*)*)\);$", re.M
)
_TOKEN = re.compile(rb"%%|%[-+ #0]*[0-9]*(?:\.[0-9]+)?[diuoxXcs]")


def _needs_integer(fmt, supplied):
    if not fmt or any(c < 32 and c not in b"\t\r\n" for c in fmt):
        return False
    conversions = []
    pos = fmt.find(b"%")
    while pos >= 0:
        token = _TOKEN.match(fmt, pos)
        if not token:
            return False
        if token[0] != b"%%":
            conversions.append(token[0][-1:])
        pos = fmt.find(b"%", token.end())
    return len(conversions) == supplied + 1 and conversions[-1] != b"s"


def format_arguments(source, lookup):
    """Yield a revised source using bounded, terminated literals from lookup."""
    declared = set(_DECL.findall(source))
    if not declared:
        return

    def expand(m):
        if m["callee"] in declared and _needs_integer(
            lookup(m["data"]), m["args"].count(",")
        ):
            return m[0][:-2] + ", " + m["value"] + ");"
        return m[0]

    candidate = _CALL.sub(expand, source)
    if candidate != source:
        yield candidate
