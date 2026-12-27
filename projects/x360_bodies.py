"""The functions of an Xbox 360 source once its macros are replaced, each with its whole head: with the members that a
constructor sets before its `{`, and with its parameters where a type has parentheses too, as in `Pair<int(int)>`.

The lint of every source reads what is between the braces of a function, and takes the first parentheses for its
parameters. A number for a place in an object that stands in `Own(const Own* o) : one(...)` is as good as one in them.
"""
from __future__ import annotations

from collections.abc import Iterator

from modes.lint_facts import facts_of
from modes.lint_flow import casts
from modes.lint_text import Finding, Function, pointers_in, words_of
from projects.x360_vector_statements import BESIDE, DECLARATIONS, STATEMENTS, Statements


def casts_in(code: str) -> Iterator[Finding]:
    """Scan from the opening brace of each function, or the colon of a constructor."""
    facts = facts_of((code,))
    words = words_of(code)
    read = Statements(words)
    for brace, end in read.partner.items():
        if read.text(brace) != "{":
            continue
        start = read.start(brace)
        colon = next((at for at in read.top(start, brace) if _sets_members(read, at)), brace)
        if colon == brace and (read.scope(brace) != DECLARATIONS or read.scope(end - 1) != STATEMENTS):
            continue
        first, last = words[start].start, words[end].start + 1
        middle = words[colon].start
        function = Function("", first, code[first:middle], code[middle:last], words[colon + 1 : end])
        members = _members(read, colon) if colon != brace else {}
        yield from casts(code, function, members, facts)


def _sets_members(read: Statements, at: int) -> bool:
    before = read.text(at - 1)
    is_head = before == "try" or before == ")" and read.text(read.partner.get(at - 1, 0) - 1) not in BESIDE
    return read.text(at) == ":" and is_head


def _members(read: Statements, colon: int) -> dict[str, str]:
    """Pointer members of the class that owns this initializer, excluding parameters and nested scopes."""
    bodies = read.constructor_bodies(read.constructor(colon + 1))
    members = {}
    for brace in bodies:
        for end in range(brace + 1, read.partner.get(brace, brace)):
            if read.texts[end] != ";" or read.member_scope(end) != brace:
                continue
            head = read.top(read.start(end), end)
            declaration = " ".join(read.texts[at] for at in head) + ";"
            for name, (base, stars) in pointers_in(declaration):
                if stars:
                    members[name] = base + "*" * stars
    return members
