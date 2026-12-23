"""Rewrites of how a function reads, keeps and stores values: operand and declaration order, stores,
conversions, loads kept in a local, `this` in a local, and stores through a reference."""
from __future__ import annotations

import itertools
from typing import Iterator

from matching.cxx_source import ASSIGNMENTS, Node, Range, Stmt
from matching.cxx_types import TypedFunction
from matching.rewrites_flow import MIRRORED, Edits

COMMUTATIVE = frozenset("+ * & | ^ == !=".split())
_MAX_RUN = 8


def around(fn: TypedFunction, stmt: Stmt, before: str, changed: Edits) -> Edits:
    """`before` put in front of a statement that is changed too, in a scope of their own."""
    if stmt.kind == "decl":
        return [fn.before(stmt.lo, before + " "), *changed]
    end = fn.toks[stmt.hi - 1].end
    return [fn.before(stmt.lo, "{ " + before + " "), *changed, (end, end, " }")]


def assignment(fn: TypedFunction, stmt: Stmt) -> tuple[Range, str, Range] | None:
    """(place, operator, value) of a statement that is one assignment."""
    if stmt.kind != "expr":
        return None
    at = stmt.lo
    while at < stmt.hi - 1:
        if fn.word(at) in ASSIGNMENTS:
            return (stmt.lo, at), fn.word(at), (at + 1, stmt.hi - 1)
        at = fn.step(at)
    return None


def reg_swap(fn: TypedFunction) -> Iterator[Edits]:
    """The order of the operands, and of the declarations of locals."""
    for _, node in fn.all_nodes():
        if node.kind == "binary" and (op := fn.word(node.op)) in COMMUTATIVE | MIRRORED.keys():
            left, right = (fn.atom(*part) for part in node.parts)
            yield [fn.edit(node.lo, node.hi, f"{right} {MIRRORED.get(op, op)} {left}")]
    yield from decl_order(fn)
    for stmt in fn.statements():
        if parts := assignment(fn, stmt):
            place, op, value = fn.span(*parts[0]), parts[1], fn.atom(*parts[2])
            if op != "=" and op[:-1] in "+*&|^":
                yield [fn.edit(stmt.lo, stmt.hi, f"{place} = {place} {op[:-1]} {value};")]
                yield [fn.edit(stmt.lo, stmt.hi, f"{place} = {value} {op[:-1]} {place};")]


def decl_order(fn: TypedFunction) -> Iterator[Edits]:
    """Each run of declarations in another order; and split from their first values."""
    for block in fn.blocks():
        for run in _runs(block, lambda stmt: stmt.kind == "decl"):
            yield from _reordered(fn, run)
        for stmt in block.kids:
            names = fn.declared(stmt)
            if len(names) == 1 and names[0][2][1] > names[0][2][0] and "&" not in names[0][1]:
                name, kind, value = names[0]
                if "[]" not in kind and fn.word(stmt.lo) not in ("static", "const"):
                    text = f"{kind} {name}; {name} = {fn.span(*value)};"
                    yield [fn.edit(stmt.lo, stmt.hi, text)]


def _runs(block: Stmt, wanted) -> Iterator[list[Stmt]]:
    for is_wanted, group in itertools.groupby(block.kids, wanted):
        run = list(group)
        if is_wanted and len(run) > 1:
            yield run[:_MAX_RUN]


def _reordered(fn: TypedFunction, run: list[Stmt]) -> Iterator[Edits]:
    """Neighbours exchanged first, then one statement moved further."""
    texts = [fn.span(stmt.lo, stmt.hi) for stmt in run]
    seen = {tuple(texts)}
    moves = sorted(itertools.permutations(range(len(run)), 2), key=lambda m: abs(m[0] - m[1]))
    for source, place in moves:
        order = texts[:]
        order.insert(place, order.pop(source))
        if tuple(order) not in seen:
            seen.add(tuple(order))
            yield [fn.edit(stmt.lo, stmt.hi, text) for stmt, text in zip(run, order)]


def store_run(fn: TypedFunction) -> Iterator[Edits]:
    """Neighbouring stores in another order, or a store's value computed before the others."""
    stores = {}
    for block in fn.blocks():
        for run in _runs(block, lambda stmt: (p := assignment(fn, stmt)) and p[1] == "="):
            yield from _reordered(fn, run)
            stores[run[0].lo] = run
    for run in stores.values():
        for stmt in run[1:]:
            place, _, value = assignment(fn, stmt)
            if (kind := fn.type_of(*place)) and value[1] - value[0] > 1:
                name = fn.fresh("value")
                early = f"{kind} {name} = {fn.span(*value)};"
                yield [fn.before(run[0].lo, early + " "), fn.edit(*value, name)]


# --- values kept in a local -------------------------------------------------------------------


def _hoists(fn: TypedFunction, stmt: Stmt, node: Node, kind: str) -> Iterator[Edits]:
    name = fn.fresh("temp")
    text = f"{kind} {name} = {fn.span(node.lo, node.hi)};"
    if stmt.kind not in ("for", "while", "do"):  # a loop's condition is computed each time
        yield around(fn, stmt, text, [fn.edit(node.lo, node.hi, name)])


def sink_locals(fn: TypedFunction, wanted: str = "") -> Iterator[Edits]:
    """A local that is set once is replaced by its value."""
    for stmt in fn.statements():
        names = fn.declared(stmt)
        if len(names) != 1 or names[0][2][1] <= names[0][2][0]:
            continue
        name, kind, value = names[0]
        uses = [at for at in fn.uses(name) if at >= stmt.hi]
        changed = any(
            fn.word(at + 1) in (*ASSIGNMENTS, "++", "--") or fn.word(at - 1) in ("++", "--", "&")
            for at in uses
        )
        if uses and not changed and wanted in fn.span(*value) and "&" not in kind:
            text = fn.atom(*value)
            if fn.is_cast(value[0]) and len(uses) == 1 and fn.word(uses[0] + 1) in (".", "->", "["):
                text = f"({text})"
            yield [fn.edit(stmt.lo, stmt.hi, ""), *(fn.edit(at, at + 1, text) for at in uses)]


def ftol(fn: TypedFunction) -> Iterator[Edits]:
    """A conversion to an integer done before its statement, or a float kept in a local first."""
    for stmt, node in fn.all_nodes():
        if node.kind != "cast":
            continue
        kind = fn.span(node.lo + 1, fn.close[node.lo])
        if kind in ("int", "long", "short", "unsigned int", "unsigned long", "unsigned"):
            yield from _hoists(fn, stmt, node, kind)
            for wider in ("float", "double"):
                name = fn.fresh("real")
                text = f"{wider} {name} = {fn.span(*node.parts[0])};"
                yield around(fn, stmt, text, [fn.edit(*node.parts[0], name)])
    yield from sink_locals(fn, "(int)")
    yield from sink_locals(fn)


def hoisted_load(fn: TypedFunction) -> Iterator[Edits]:
    """A member read once and kept in a local, from the start or from its first use; and the
    reverse, a local replaced by reading the member each time."""
    chains: dict[str, list[Range]] = {}
    for _, node in fn.all_nodes():
        if node.kind != "chain":
            continue
        # Each prefix of `p->n->a` that is itself a value.
        for hi in range(node.lo + 1, node.hi + 1):
            if hi < node.hi and fn.word(hi) not in (".", "->", "["):
                continue
            if any(fn.word(i) in ("(", "[") and fn.close[i] >= hi for i in range(node.lo, hi)):
                continue
            is_member = hi - node.lo > 1 or fn.is_implicit_member(node.lo)
            if (is_member or fn.word(node.lo) in fn.globals) and fn.word(hi) != "(":
                if (node.lo, hi) not in (places := chains.setdefault(fn.span(node.lo, hi), [])):
                    places.append((node.lo, hi))
    declared = {name for stmt in fn.statements() for name, *_ in fn.declared(stmt)}
    for text, places in sorted(chains.items(), key=lambda item: -len(item[1])):
        kind = fn.type_of(*places[0])
        if not kind or "[]" in kind:
            continue
        name = fn.fresh("held")
        reads = [p for p in places if fn.word(p[1]) not in (*ASSIGNMENTS, "++", "--")]
        first = fn.body.kids[0] if fn.body.kids else None
        if not reads or not first:
            continue
        early = f"{kind} {name} = {text};"
        lo, hi = places[0]
        if not any(fn.word(at) in declared for at in range(lo, hi)):
            yield [fn.before(first.lo, early + " "), *(fn.edit(*place, name) for place in reads)]
        for block in fn.blocks():
            for index, stmt in enumerate(block.kids):
                inside = [p for p in reads if stmt.lo <= p[0] and p[1] <= block.hi]
                if index and inside and inside[0][0] < stmt.hi:
                    yield [fn.before(stmt.lo, early + " "), *(fn.edit(*p, name) for p in inside)]
                    break
    yield from sink_locals(fn)


# --- `this` and references --------------------------------------------------------------------


def self_this(fn: TypedFunction) -> Iterator[Edits]:
    """`T* self = this;`, with every member reached through it, or only some; and the reverse."""
    if not fn.scope or not fn.body.kids:
        return
    for stmt in fn.statements():
        for name, kind, value in fn.declared(stmt):
            if fn.span(*value) == "this":
                yield [
                    fn.edit(stmt.lo, stmt.hi, ""),
                    *(fn.edit(at, at + 1, "this") for at in fn.uses(name) if at >= stmt.hi),
                ]
                return
    owner, name = fn.scope[-1], fn.fresh("self")
    explicit = [at for at in range(fn.body_at, fn.end_at) if fn.word(at) == "this"]
    implicit = [at for at in range(fn.body_at, fn.end_at) if fn.is_implicit_member(at)]
    everywhere = [(at, fn.edit(at, at + 1, name)) for at in explicit]
    everywhere += [(at, fn.before(at, f"{name}->")) for at in implicit]
    calls = [item for item in everywhere if fn.word(item[0] + 1) == "("]
    data = [item for item in everywhere if fn.word(item[0] + 1) != "("]
    start = fn.before(fn.body.kids[0].lo, f"{owner}* {name} = this; ")
    for group in (everywhere, data, calls, [i for i in everywhere if i[0] in explicit]):
        if group:
            yield [start, *(edit for _, edit in group)]
    for stmt in fn.body.kids[1:]:  # only from some statement on
        if late := [edit for at, edit in everywhere if at >= stmt.lo]:
            yield [fn.before(stmt.lo, f"{owner}* {name} = this; "), *late]


def store_via_ref(fn: TypedFunction) -> Iterator[Edits]:
    """`T& ref = place; ref = value;` for a store, and the reverse. The reference can also last to
    the end of the block, or stand for the whole object that is stored to."""
    for stmt in fn.statements():
        for name, kind, value in fn.declared(stmt):
            if kind.endswith("&"):
                text = fn.span(*value)
                uses = [at for at in fn.uses(name) if at >= stmt.hi]
                yield [fn.edit(stmt.lo, stmt.hi, ""), *(fn.edit(at, at + 1, text) for at in uses)]
    declared = {name for stmt in fn.statements() for name, *_ in fn.declared(stmt)}
    for block in fn.blocks():
        for stmt in block.kids:
            parts = assignment(fn, stmt)
            kind = fn.type_of(*parts[0]) if parts else None
            is_place = parts and (parts[0][1] - parts[0][0] > 1 or fn.is_implicit_member(stmt.lo))
            if not kind or not is_place or "[]" in kind:
                continue
            place, name = fn.span(*parts[0]), fn.fresh("ref")
            start = f"{kind}& {name} = {place};"
            yield around(fn, stmt, start, [fn.edit(*parts[0], name)])
            pointer = f"{kind}* {name} = &{place};"
            yield around(fn, stmt, pointer, [fn.edit(*parts[0], f"*{name}")])
            if not any(fn.word(at) in declared for at in range(*parts[0])):
                yield [fn.before(fn.body.kids[0].lo, start + " "), fn.edit(*parts[0], name)]
            if (parts[0][1] - 2 > parts[0][0]) and fn.word(parts[0][1] - 2) in (".", "->"):
                whole = parts[0][0], parts[0][1] - 2
                owner = fn.type_of(*whole)
                if owner and fn.word(whole[1]) == "." and "*" not in owner:
                    text = fn.span(*whole)
                    same = [
                        (at, at + whole[1] - whole[0])
                        for at in range(stmt.lo, block.hi - (whole[1] - whole[0]))
                        if fn.word(at - 1) not in (".", "->", "::")
                        and fn.span(at, at + whole[1] - whole[0]) == text
                    ]
                    yield [
                        fn.before(stmt.lo, f"{owner}& {name} = {text}; "),
                        *(fn.edit(*p, name) for p in same),
                    ]
