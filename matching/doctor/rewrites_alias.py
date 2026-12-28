"""Rewrites that give a value its type under a name of its own before it is used: a pointer cast that
is kept in a typed local, and a reference that stands for a parameter.

Both only move where MSVC 6 computes an address or a load. What is written in between is not looked
at: a variant is a guess that counts for nothing until its code is the target's. Each makes at most
`CAP` variants of a function, the likeliest first.
"""
from __future__ import annotations

import itertools
from collections.abc import Iterable, Iterator
from typing import NamedTuple

from matching.cxx_source import ASSIGNMENTS, BUILTIN, Range, Stmt
from matching.cxx_types import TypedFunction
from matching.doctor.rewrites_flow import Edits

CAP = 4
_NAMED_CASTS = frozenset(("static_cast", "reinterpret_cast", "const_cast"))
_POSTFIX = (".", "->", "[")
_CHANGES = frozenset((*ASSIGNMENTS, "++", "--"))
_NO_PLACES = frozenset("NULL nullptr new delete sizeof operator true false".split())


def around(fn: TypedFunction, stmt: Stmt, before: str, changed: Edits) -> Edits:
    """`before` put in front of a statement that is changed too, in a scope of their own."""
    if stmt.kind == "decl":
        return [fn.before(stmt.lo, before + " "), *changed]
    end = fn.toks[stmt.hi - 1].end
    return [fn.before(stmt.lo, "{ " + before + " "), *changed, (end, end, " }")]


def _capped(groups: Iterable[Iterable[Edits]]) -> Iterator[Edits]:
    """The likeliest variant of each group, then the next of each, and never more than `CAP`."""
    turns = itertools.chain.from_iterable(itertools.zip_longest(*groups))
    return itertools.islice((edits for edits in turns if edits is not None), CAP)


def _can_declare(fn: TypedFunction, block: Stmt, index: int) -> bool:
    """Whether a variable may be declared before the block's statement `index`: no `case` and no
    `goto` from further up may jump over it."""
    place = block.kids[index].lo
    for before, label in zip((None, *block.kids), block.kids):
        if label.kind != "label" or label.lo < place:
            continue
        name = fn.word(before.hi if before else block.lo + 1)  # a label's own range is its colon
        if name in ("case", "default"):
            return False
        if any(fn.word(at) == "goto" and fn.word(at + 1) == name for at in range(fn.body_at, place)):
            return False
    return True


# --- a cast in a local ------------------------------------------------------------------------


class _Cast(NamedTuple):
    """`lo` to `hi` is what a name can stand for: the cast, with parentheses that only hold it."""

    stmt: Stmt
    lo: int
    hi: int
    kind: str
    text: str
    operand: Range


def _chain(fn: TypedFunction, at: int, hi: int) -> Range | None:
    """`a->b[i].c` from `at` on, if it is a place that is only read."""
    if at >= hi or fn.toks[at].kind != "name" or fn.word(at) in _NO_PLACES:
        return None
    end = at + 1
    while end < hi and fn.word(end) in _POSTFIX:
        end = fn.close[end] + 1 if fn.word(end) == "[" else end + 2
    is_changed = fn.word(end) in _CHANGES or any(
        fn.word(i) in _CHANGES or fn.word(i) == "(" for i in range(at, end)
    )
    if end > hi or is_changed or fn.word(end) in ("(", "::") or fn.word(end - 1) == "this":
        return None
    return at, end


def _cast_at(fn: TypedFunction, stmt: Stmt, at: int, hi: int) -> _Cast | None:
    """`(T*)place`, `(T*)(place)` or `static_cast<T*>(place)` that starts at `at`."""
    if is_named := fn.word(at) in _NAMED_CASTS and fn.word(at + 1) == "<":
        first = at + 2
        last = next((i for i in range(first, hi) if fn.word(i) == ">"), hi)
        if fn.word(last + 1) != "(":
            return None
    elif fn.is_cast(at):
        first, last = at + 1, fn.close[at]
    else:
        return None
    start, kind = last + 1, fn.span(first, last)
    if not kind.endswith("*"):
        return None
    if fn.word(start) == "(":
        inside, end = (start + 1, fn.close[start]), fn.close[start] + 1
        operand = _chain(fn, *inside)
        if operand != inside or not is_named and fn.word(end) in _POSTFIX:
            return None
    else:
        if (operand := _chain(fn, start, hi)) is None:
            return None
        end = operand[1]
    lo, text = at, fn.span(at, end)
    before = fn.toks[lo - 2] if lo > 1 else None
    is_call = before is None or before.kind == "name" or before.text in (")", "]", ">")
    if fn.word(lo - 1) == "(" and fn.close.get(lo - 1) == end and not is_call:
        lo, end = lo - 1, end + 1
    return _Cast(stmt, lo, end, kind, text, operand)


def _casts(fn: TypedFunction) -> list[list[_Cast]]:
    """The casts that are the same in one block, most often used first. One that is the whole value
    of a local has its name already, and a loop's condition is computed each time."""
    groups: dict[tuple[int, str], list[_Cast]] = {}
    for stmt, (lo, hi) in fn.expressions():
        if stmt.kind in ("for", "while", "do"):
            continue
        for at in range(lo, hi):
            cast = _cast_at(fn, stmt, at, hi)
            if cast and not (stmt.kind == "decl" and (cast.lo, cast.hi) == (lo, hi)):
                groups.setdefault((_block_of(fn, stmt).lo, cast.text), []).append(cast)
    return sorted(groups.values(), key=len, reverse=True)


def _block_of(fn: TypedFunction, stmt: Stmt) -> Stmt:
    return [b for b in fn.blocks() if b.lo < stmt.lo and stmt.hi <= b.hi][-1]


def _dissolved(fn: TypedFunction, cast: _Cast, held: str, name: str) -> Edits | None:
    """The cast's local instead of the one that is made of it, whose value goes to its only use."""
    declared = fn.declared(cast.stmt)
    if len(declared) != 1 or declared[0][1].endswith("&"):
        return None
    local, _, (lo, hi) = declared[0]
    uses = [at for at in fn.uses(local) if at >= cast.stmt.hi]
    if len(uses) != 1 or fn.word(uses[0] - 1) in ("&", "++", "--") or fn.word(uses[0] + 1) in _CHANGES:
        return None
    start, whole = fn.toks[lo].start, fn.span(lo, hi)
    first, last = fn.toks[cast.lo].start - start, fn.toks[cast.hi - 1].end - start
    value = whole[:first] + name + whole[last:]
    is_argument = fn.word(uses[0] - 1) in ("(", ",") and fn.word(uses[0] + 1) in (")", ",")
    if fn.atom(lo, hi) != whole and not is_argument:
        value = f"({value})"
    return [fn.edit(cast.stmt.lo, cast.stmt.hi, held), fn.edit(uses[0], uses[0] + 1, value)]


def cast_member_hoist(fn: TypedFunction) -> Iterator[Edits]:
    """`const T* held = (const T*)place;` right before the statement that casts the place, or at the
    top of its block. Where that statement only makes a local for one use, `held` replaces it."""
    return _capped(_held_casts(fn, casts) for casts in _casts(fn))


def _held_casts(fn: TypedFunction, casts: list[_Cast]) -> Iterator[Edits]:
    first, name = casts[0], fn.fresh("held")
    block, held = _block_of(fn, first.stmt), f"{first.kind} {name} = {first.text};"
    index = next((i for i, kid in enumerate(block.kids) if kid == first.stmt), None)
    if index is None or not _can_declare(fn, block, index):  # an arm without braces, or a `case`
        if first.stmt.kind != "decl":
            same = [fn.edit(one.lo, one.hi, name) for one in casts if one.stmt == first.stmt]
            yield around(fn, first.stmt, held, same)
        return
    if len(casts) == 1 and (edits := _dissolved(fn, first, held, name)):
        yield edits
    changed = [fn.edit(one.lo, one.hi, name) for one in casts]
    yield [fn.before(first.stmt.lo, held + " "), *changed]
    own = {local for kid in block.kids[:index] for local, *_ in fn.declared(kid)}
    if index and own.isdisjoint(map(fn.word, range(*first.operand))) and _can_declare(fn, block, 0):
        yield [fn.before(block.kids[0].lo, held + " "), *changed]


# --- a parameter behind a reference -----------------------------------------------------------


def _objects(fn: TypedFunction) -> Iterator[tuple[str, str]]:
    """The name of each parameter that is an object or a reference to one, and its type as it is
    declared, `const` included."""
    declared = {name for stmt in fn.statements() for name, *_ in fn.declared(stmt)}
    for lo, hi in fn.split(fn.params_at + 1, fn.close[fn.params_at], ","):
        for name, kind, _ in fn._declarators(lo, hi):
            at = next(i for i in range(hi - 1, lo - 1, -1) if fn.word(i) == name)
            is_object = not kind.endswith(("*", "]")) and not set(kind.rstrip("&").split()) <= BUILTIN
            if is_object and at > lo and name not in declared:
                yield name, fn.span(lo, at).removesuffix("&").rstrip()


def param_ref_alias(fn: TypedFunction) -> Iterator[Edits]:
    """`const T& ref = param;` before the first of several uses of the parameter's members in a
    block, or at the top of the function. The outermost block comes first."""
    return _capped(_aliases(fn, *one) for one in _objects(fn))


def _aliases(fn: TypedFunction, param: str, kind: str) -> Iterator[Edits]:
    alias = f"{kind}& {(name := fn.fresh('ref'))} = {param}; "
    members = [at for at in fn.uses(param) if fn.word(at + 1) == "."]
    for block in fn.blocks():
        uses = [at for at in members if block.lo < at < block.hi]
        if len(uses) < 2:
            continue
        changed = [fn.edit(at, at + 1, name) for at in uses]
        first = next(i for i, kid in enumerate(block.kids) if kid.lo <= uses[0] < kid.hi)
        for index in dict.fromkeys((first, 0) if block is fn.body else (first,)):
            if _can_declare(fn, block, index):
                yield [fn.before(block.kids[index].lo, alias), *changed]
