"""Rewrites of float arithmetic that MSVC 6 compiles to other x87 code: parentheses around a call,
a widened operand, a subtraction written as an addition, and the width of a literal.

A site is one place that a rule can change. Sites are changed together first, since a source tends
to spell the same thing the same way everywhere, and then one by one. No rule makes more than `CAP`
variants, and none changes the value of a number.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from ctypes import c_float
from typing import NamedTuple

from matching.cxx_source import Node, Range, Stmt
from matching.cxx_types import TypedFunction
from matching.doctor.rewrites_flow import Edits
from matching.doctor.rewrites_unify import preserves_numbers

CAP = 12
_MAX_PAIRS = _RANKS = 4
_ARITHMETIC = frozenset("+-*/")
_REAL = re.compile(r"((?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?|\d+[eE][+-]?\d+)([fF]?)")
_INTEGER = re.compile(
    r"\b(?:int|short|long|char|bool|signed|unsigned|__int\d+|u?int\d+_t|size_t|bool32_t|BOOL)\b"
)
_DEFINE = re.compile(r"#\s*define\s+(\w+)[ \t]+(.+)")


class Site(NamedTuple):
    edits: Edits
    text: str  # sites with the same text are changed together
    rank: int = 0  # the likeliest sites have the lowest
    is_undo: bool = False  # it takes the idiom out instead of putting it in


def _plans(fn: TypedFunction, plans: Iterable[Iterable[Site]]) -> Iterator[Edits]:
    """The edits of each group of sites, without repetitions and never more than `CAP`. Of sites
    that lie in each other only the first is changed."""
    seen: set[str] = {fn.text}
    for plan in plans:
        edits: Edits = []
        for site in plan:
            if not any(a < end and start < b for a, b, _ in edits for start, end, _ in site.edits):
                edits += site.edits
        text = fn.with_edits(edits)
        if text is not None and text not in seen:
            seen.add(text)
            yield edits
        if len(seen) > CAP:
            return


def _alike(sites: list[Site]) -> list[list[Site]]:
    """The sites that share their text, where there are several, the likeliest first."""
    groups: dict[tuple[int, bool, str], list[Site]] = {}
    for site in sites:
        groups.setdefault((site.rank, site.is_undo, site.text), []).append(site)
    return [groups[key] for key in sorted(groups, key=lambda k: k[:2]) if len(groups[key]) > 1]


def _orders(sites: list[Site], pairs: list[list[Site]] | None = None) -> Iterator[list[Site]]:
    """All sites of one direction, by rank and then together; the sites alike; pairs; each site."""
    for is_undo in (False, True):
        same = [site for site in sites if site.is_undo == is_undo]
        yield from ([site for site in same if site.rank == rank] for rank in range(_RANKS))
        yield same
    yield from (*_alike(sites), *(pairs or ()))
    yield from ([site] for site in sorted(sites, key=lambda site: site.rank))


def _strip(fn: TypedFunction, lo: int, hi: int) -> Range:
    while hi - lo > 2 and fn.word(lo) == "(" and fn.close[lo] == hi - 1:
        lo, hi = lo + 1, hi - 1
    return lo, hi


def _kind_of_type(text: str) -> str | None:
    if text.endswith(("*", "[]")):
        return "pointer"
    if _INTEGER.search(text):
        return "int"
    return next((kind for kind in ("double", "float") if kind in text.split()), None)


def _kind_of_number(text: str) -> str:
    found = _REAL.fullmatch(text)
    return "int" if not found else "float" if found[2] else "double"


def _kind_of_macro(fn: TypedFunction, name: str) -> str | None:
    """What a macro stands for, if that is a number."""
    for line in fn.directives:
        if (found := _DEFINE.match(line.text)) and found[1] == name:
            value = re.sub(r"//.*|/\*.*?\*/|[()\s]", "", found[2]).lstrip("-")
            return _kind_of_number(value) if value[:1] in tuple(".0123456789") else None
    return None


def _kind(fn: TypedFunction, part: Range) -> str | None:
    """float, double, int or pointer; None where the text does not show it."""
    lo, hi = _strip(fn, *part)
    while hi - lo > 1 and fn.word(lo) in ("-", "+"):
        lo, hi = _strip(fn, lo + 1, hi)
    if fn.word(lo) in ("sizeof", "!") or hi - lo == 1 and fn.toks[lo].kind == "number":
        return _kind_of_number(fn.word(lo))
    node = next(fn.nodes(lo, hi), None)
    if node is None or (node.lo, node.hi) != (lo, hi):
        return None
    if node.kind == "cast":
        return _kind_of_type(fn.span(lo + 1, fn.close[lo]))
    if node.kind == "binary":
        kinds = [_kind(fn, side) for side in node.parts]
        order = ("pointer", "double", "float", None) if fn.word(node.op) in _ARITHMETIC else ()
        return next((kind for kind in order if kind in kinds), "int")
    if node.kind == "chain" and (known := fn.type_of(lo, hi)):
        return _kind_of_type(known)
    return _kind_of_macro(fn, fn.word(lo)) if hi - lo == 1 else None


def _float_nodes(fn: TypedFunction, operators: Iterable[str]) -> Iterator[tuple[Stmt, Node]]:
    """Arithmetic on floats, or on two values of which the text shows no type. An integer beside
    something unknown is taken for a counter or an address."""
    for stmt, node in fn.all_nodes():
        if node.kind != "binary" or fn.word(node.op) not in operators:
            continue
        is_template = fn.word(node.op + 1) in (">", ",", ")")  # `dynamic_cast<T*>(p)`
        kinds = {_kind(fn, part) for part in node.parts}
        if not is_template and "pointer" not in kinds and (kinds & {"float", "double"} or kinds == {None}):
            yield stmt, node


def _is_compound(fn: TypedFunction, part: Range) -> bool:
    return fn.atom(*part) != fn.span(*part)


def _negated(fn: TypedFunction, lo: int, hi: int) -> Range | None:
    """The `b` of `-b` or `(-b)`."""
    lo, hi = _strip(fn, lo, hi)
    is_whole = fn.word(lo) == "-" and hi - lo > 1 and not _is_compound(fn, (lo + 1, hi))
    return (lo + 1, hi) if is_whole and fn.word(lo + 1) not in ("-", "--") else None


def _twins(fn: TypedFunction, nodes: list[Node]) -> set[Node]:
    """The sums and differences whose two operands the other arm of an `if` has as well."""
    texts, found = {node: [fn.span(*part) for part in node.parts] for node in nodes}, set()
    for stmt in fn.statements():
        if stmt.kind == "if" and len(stmt.kids) == 2:
            arms = [[n for n in nodes if arm.lo <= n.lo < arm.hi] for arm in stmt.kids]
            for one, other in (arms, arms[::-1]):
                theirs = [texts[node] for node in other]
                found |= {node for node in one if texts[node] in theirs}
    return found


def _widenings(fn: TypedFunction) -> list[Site]:
    """Where the first operand could be widened or is; those in the arguments of a call first."""
    sites = []
    for stmt, node in _float_nodes(fn, _ARITHMETIC):
        lo, hi = node.parts[0]
        is_argument = any(
            fn.word(at) == "(" and fn.close[at] >= node.hi and fn.toks[at - 1].kind == "name"
            for at in range(stmt.lo + 1, node.lo)
        )
        rank = 2 * _is_compound(fn, (lo, hi)) + (not is_argument)
        if fn.is_cast(lo) and fn.span(lo + 1, fn.close[lo]) == "double":
            inner = fn.span(fn.close[lo] + 1, hi)
            sites.append(Site([fn.edit(lo, hi, inner)], inner, rank, True))
        elif fn.toks[_strip(fn, lo, hi)[0]].kind != "number" and _kind(fn, (lo, hi)) != "double":
            edit = fn.edit(lo, hi, f"(double){fn.atom(lo, hi)}")
            sites.append(Site([edit], fn.span(lo, hi), rank))
    return sites


def fp_double_widen(fn: TypedFunction) -> Iterator[Edits]:
    """`a + b` and `(double)a + b`, with the same operand widened wherever it stands."""
    sites = _widenings(fn)
    yield from _plans(fn, [*_alike(sites), *_orders(sites)])


def fp_add_neg(fn: TypedFunction) -> Iterator[Edits]:
    """`a - b` and `a + (-b)`. The arms of an `if` can only share code if both add, so differences
    with a twin in the other arm come first, by themselves and with the operand widened in both:
    either change alone can move the code further from the target than neither."""
    sites, nodes = [], [node for _, node in _float_nodes(fn, "+-")]
    twins = _twins(fn, nodes)
    for node in nodes:
        right, inner = node.parts[1], _negated(fn, *node.parts[1])
        if (fn.word(node.op) == "+") == (inner is None) or fn.word(right[0]) == "--":
            continue  # a plain sum, or `a - (-b)`
        text = f"- {fn.span(*inner)}" if inner else f"+ (-{fn.atom(*right)})"
        edits = [fn.edit(node.op, right[1], text)]
        rank = int(node not in twins)
        sites.append(Site(edits, fn.span(node.lo, node.hi), rank, inner is not None))
    paired = [site for site in sites if site.rank == 0 and not site.is_undo]
    shared = {fn.span(*node.parts[0]) for node in twins}
    wider = [g for g in _alike(_widenings(fn)) if g[0].text in shared and not g[0].is_undo]
    both = [[*paired, *group] for group in wider[:_MAX_PAIRS] if paired]
    yield from _plans(fn, [paired, *both, *_orders(sites)])


def _callee(fn: TypedFunction, lo: int, hi: int) -> str | None:
    """`f` or `p->f`, if the whole operand is a call of it."""
    at, bracket = lo, lo
    while at < hi:
        if fn.word(at) in ("(", "[") and at > lo:
            bracket = at
        elif fn.toks[at].kind != "name" and fn.word(at) not in (".", "->", "::"):
            return None
        at = fn.step(at)
    is_call = fn.word(bracket) == "(" and fn.close[bracket] == hi - 1
    return fn.span(lo, bracket) if is_call and fn.word(lo) != "sizeof" else None


def fp_paren_call(fn: TypedFunction) -> Iterator[Edits]:
    """`f(x) + y` and `(f(x)) + y`, for functions and macros before methods. The parentheses keep
    MSVC 6 from regrouping the sum, so the call's stack is cleaned up at another place."""
    sites = []
    for _, node in _float_nodes(fn, _ARITHMETIC):
        for lo, hi in node.parts:
            inner = _strip(fn, lo, hi)
            if name := _callee(fn, *inner):
                text, rank = fn.span(*inner), int(not name.isidentifier())
                edit = fn.edit(lo, hi, f"({text})" if inner == (lo, hi) else text)
                sites.append(Site([edit], name, rank, inner != (lo, hi)))
    sites.sort(key=lambda site: (site.rank, site.edits[0][0]))
    pairs = [[a, b] for a, b in zip(sites, sites[1:]) if a.rank == b.rank][:_MAX_PAIRS]
    yield from _plans(fn, _orders(sites, pairs))


def _is_exact(digits: str) -> bool:
    return c_float(float(digits)).value == float(digits)


def fp_lit_suffix(fn: TypedFunction) -> Iterator[Edits]:
    """`2.0f` and `2.0`, and `x / 2` and `x / 2.0f` for an `x` known to be a float. A number that a
    float cannot hold, such as 0.1, would get another value, and is left alone."""
    sites = []
    for at in range(fn.body_at, fn.end_at):
        found = _REAL.fullmatch(fn.word(at)) if fn.toks[at].kind == "number" else None
        if found and _is_exact(found[1]):
            text = found[1] if found[2] else found[1] + "f"
            sites.append(Site([fn.edit(at, at + 1, text)], fn.word(at), is_undo=not found[2]))
    for _, node in _float_nodes(fn, "/"):
        lo, hi = node.parts[1]
        found = re.fullmatch(r"([1-9]\d*)(\.0*[fF])?", fn.span(lo, hi))
        if found and _is_exact(found[1]) and _kind(fn, node.parts[0]) in ("float", "double"):
            text = found[1] if found[2] else f"{found[1]}.0f"
            sites.append(Site([fn.edit(lo, hi, text)], found[0], 1, bool(found[2])))
    yield from _plans(fn, _orders(sites))


def fp_paren_expr(fn: TypedFunction) -> Iterator[Edits]:
    """Make grouping explicit, or rotate homogeneous floating sums and products."""
    sites = []
    real = ("float", "double")
    result = _kind_of_type(fn.span(fn.first, fn.name_at))
    blocked = []
    nodes = list(_float_nodes(fn, "+-*"))
    for _, node in nodes:
        op = fn.word(node.op)
        neg = _negated(fn, *node.parts[1])
        if (op == "-" and not neg or op == "+" and neg or
                any(_callee(fn, *_strip(fn, *part)) for part in node.parts)):
            blocked.append((node.lo, node.hi))

    def overlaps(lo, hi):
        return any(a < hi and lo < b for a, b in blocked)

    for stmt, node in nodes:
        op = fn.word(node.op)
        if _kind(fn, (node.lo, node.hi)) not in real:
            continue
        if overlaps(node.lo, node.hi):
            continue
        if stmt.kind != "return" and fn.word(node.lo - 1) == "=":
            text = fn.span(node.lo, node.hi)
            sites.append(Site([fn.edit(node.lo, node.hi, f"({text})")], text, 2))
        for index, side in enumerate(node.parts):
            lo, hi = _strip(fn, *side)
            child = next(fn.nodes(lo, hi), None)
            if not child or child.kind != "binary" or fn.word(child.op) not in "+-*":
                continue
            if _kind(fn, side) not in real or any(_callee(fn, *_strip(fn, *p)) for p in child.parts):
                continue
            text = fn.span(lo, hi)
            if side == (lo, hi):
                sites.append(Site([fn.edit(lo, hi, f"({text})")], text, 1))
            if op not in "+*" or fn.word(child.op) != op:
                continue
            parts = list(node.parts)
            parts[index:index + 1] = child.parts
            if not all(_kind(fn, part) in real for part in parts):
                continue
            a, b, c = (fn.span(*part) for part in parts)
            rotated = f"({a} {op} {b}) {op} {c}" if index else f"{a} {op} ({b} {op} {c})"
            sites.append(Site([fn.edit(node.lo, node.hi, rotated)], rotated))
    if result in real:
        for stmt in fn.statements():
            if stmt.kind != "return" or stmt.hi <= stmt.lo + 2:
                continue
            lo, hi = stmt.lo + 1, stmt.hi - 1
            if not overlaps(lo, hi) and _strip(fn, lo, hi) == (lo, hi) and not _callee(fn, lo, hi):
                text = fn.span(lo, hi)
                sites.append(Site([fn.edit(lo, hi, f"({text})")], text, 2))
    for edits in _plans(fn, _orders(sites)):
        if preserves_numbers(fn, edits):
            yield edits
