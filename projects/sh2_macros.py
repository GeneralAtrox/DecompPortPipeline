"""The macros of an SH-2 workspace, put into its C text, so that a rule cannot be passed by a name
that only the preprocessor turns into something else.

`sh2_c_text` judges no `#if`. So a macro may have several definitions here, and the text is given
once for each: whichever of them the compiler takes, its text was looked at. The same holds for a
name that a source file makes a macro only later, or only in some branch.
"""
from __future__ import annotations

from collections import deque
from typing import Callable, Iterable, Iterator, Mapping, NamedTuple, Sequence

from projects.sh2_branches import Branch, is_covered
from projects.sh2_c_text import CText, Directive, Token

_MAX_VARIANTS = 8
_MAX_TOKENS = 1_000_000
_LINE_NAMES = {"__LINE__", "__COUNTER__", "__INCLUDE_LEVEL__"}


class MacroError(ValueError):
    """Text that grows without end, or a macro with too many definitions to try each."""


class Macro(NamedTuple):
    params: tuple[str, ...] | None  # None for a macro without parentheses
    body: tuple[Token, ...]


Macros = Mapping[str, Sequence[Macro]]
Stands = Callable[[Token], bool]  # whether a macro's name may stand for itself at some place


def macros_of(files: Iterable[CText]) -> dict[str, list[Macro]]:
    """Every definition of each macro, in the order of `files`."""
    found: dict[str, list[Macro]] = {}
    for text in files:
        for directive in text.directives:
            if directive.name != "define" or not directive.tokens:
                continue
            name, rest = directive.tokens[0], directive.tokens[1:]
            params = None
            if rest and rest[0].text == "(" and rest[0].is_joined:
                end = next((at for at, token in enumerate(rest) if token.text == ")"), len(rest))
                params = tuple(token.text for token in rest[1:end] if token.text != ",")
                rest = rest[end + 1 :]
            macro, known = Macro(params, rest), found.setdefault(name.text, [])
            if not any(_same(macro, other) for other in known):
                known.append(macro)
    return found


def own_names(text: CText, shared: Macros) -> Stands:
    """Where the source file `text` may use a name before it is a macro, or without its being one.
    `shared` are the macros of the headers, which hold from the start until an `#undef`."""
    changes: dict[str, list[tuple[int, Branch | None]]] = {}
    for directive in text.directives:
        if directive.name in ("define", "undef") and directive.tokens:
            name = directive.tokens[0].text
            # Behind `#ifndef X` and `#define X`, X is a macro either way.
            around = {arm for arm in directive.branch if arm[0].split(" @")[0] == f"ifndef {name}"}
            around = {arm for arm in around if len(arm) == 1}
            branch = None if directive.name == "undef" else directive.branch - around
            changes.setdefault(name, []).append((directive.line, branch))

    def stands(token: Token) -> bool:
        if token.text not in changes:
            return False
        places = [Branch()] if token.text in shared else []
        for line, branch in changes[token.text]:
            if line < token.line:
                places = [] if branch is None else [*places, branch]
        return not is_covered(places, token.branch, text.groups)

    return stands


def moving_conditions(text: CText, files: Iterable[CText]) -> Iterator[Directive]:
    """Each `#if` whose value may differ from one line to another although nothing changes a macro
    that it names: by way of a macro in `files` it asks for its line, or for one that `text` changes."""
    bodies: dict[str, set[str]] = {}
    for directive in (directive for file in files for directive in file.directives):
        if directive.name == "define" and directive.tokens:
            body = {token.text for token in directive.tokens[1:] if token.kind == "name"}
            bodies.setdefault(directive.tokens[0].text, set()).update(body)
    changed = {d.tokens[0].text for d in text.directives if d.name in ("define", "undef") and d.tokens}
    for condition in text.conditions:
        if condition.name not in ("if", "elif"):
            continue
        direct = {token.text for token in condition.tokens}
        reached, waiting = set(), [*direct]
        while waiting:
            more = bodies.get(waiting.pop(), set()) - reached
            reached |= more
            waiting += more
        if (direct | reached) & _LINE_NAMES or (reached - direct) & changed:
            yield condition


def _same(one: Macro, other: Macro) -> bool:
    texts = [[token.text for token in macro.body] for macro in (one, other)]
    return one.params == other.params and texts[0] == texts[1]


def expansions(
    tokens: Sequence[Token], macros: Macros, stands: Stands | None = None
) -> Iterator[list[Token]]:
    """`tokens` with every macro replaced, once for each definition that a used macro has. If some
    names may stand for themselves, by `stands`, then also with these left as they are."""
    used, waiting = {}, [token.text for token in tokens if token.kind == "name"]
    while waiting:
        name = waiting.pop()
        if name in macros and name not in used:
            used[name] = macros[name]
            waiting += [t.text for macro in macros[name] for t in macro.body if t.kind == "name"]
    count = max((len(definitions) for definitions in used.values()), default=1)
    if count > _MAX_VARIANTS:
        names = sorted(name for name, found in used.items() if len(found) > _MAX_VARIANTS)
        raise MacroError(f"{', '.join(names)} has more than {_MAX_VARIANTS} definitions")
    for variant in range(count):
        chosen = {name: found[min(variant, len(found) - 1)] for name, found in used.items()}
        whole = _expanded(tokens, chosen)
        yield whole
        if stands and (other := _expanded(tokens, chosen, stands)) != whole:
            yield other


def _expanded(
    tokens: Sequence[Token], macros: Mapping[str, Macro], stands: Stands | None = None
) -> list[Token]:
    """As C says it: a macro is not replaced again inside its own text."""
    waiting = deque((token, frozenset()) for token in tokens)
    found: list[Token] = []
    steps = 0
    while waiting:
        steps += 1
        if steps > _MAX_TOKENS:
            raise MacroError("the macros come to too much text")
        token, hidden = waiting.popleft()
        macro = macros.get(token.text) if token.kind == "name" else None
        if macro is None or token.text in hidden or stands and stands(token):
            found.append(token)
            continue
        body = macro.body
        if macro.params is not None:
            given = _arguments(waiting)
            if given is None:
                found.append(token)
                continue
            body = _filled(macro, given, macros, stands)
        inner = hidden | {token.text}
        here = {"line": token.line, "branch": token.branch}
        waiting.extendleft((part._replace(**here), inner) for part in reversed(body))
    return found


def _arguments(waiting: deque) -> list[list[Token]] | None:
    """The arguments of a call that begins in `waiting`, which are taken out of it."""
    if not waiting or waiting[0][0].text != "(":
        return None
    depth, parts = 0, [[]]
    for at, (token, _) in enumerate(waiting):
        depth += token.text in ("(", "[", "{")
        if depth == 1 and token.text == ",":
            parts.append([])
        elif depth > 1 or token.text not in ("(", ")"):
            parts[-1].append(token)
        depth -= token.text in (")", "]", "}")
        if depth == 0:
            for _ in range(at + 1):
                waiting.popleft()
            return parts
    return None


def _filled(
    macro: Macro, given: list[list[Token]], macros: Mapping[str, Macro], stands: Stands | None
) -> list[Token]:
    """The macro's text with its arguments, each of them expanded on its own."""
    named = dict(zip(macro.params or (), given))
    ready: dict[str, list[Token]] = {}
    found: list[Token] = []
    for token, before in zip(macro.body, [None, *macro.body]):
        if token.text not in named:
            found.append(token)
        elif before is not None and before.text == "#":
            found[-1] = Token("text", '""', token.line)
        else:
            if token.text not in ready:
                ready[token.text] = _expanded(named[token.text], macros, stands)
            found += ready[token.text]
    return found
