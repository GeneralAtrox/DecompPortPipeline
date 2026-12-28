"""Rewrites of how a function reads, keeps and stores values: operand and declaration order, stores,
conversions, loads kept in a local, `this` in a local, and stores through a reference."""
from __future__ import annotations

import itertools
from typing import Iterator

from matching.cxx_source import ASSIGNMENTS, Node, Range, Stmt
from matching.cxx_types import TypedFunction
from matching.doctor.rewrites_alias import around, cast_member_hoist, param_ref_alias
from matching.doctor.rewrites_flow import MIRRORED, Edits

COMMUTATIVE = frozenset("+ * & | ^ == !=".split())
_MAX_RUN = 8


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
            elif op == "=" and parts[0][1] == stmt.lo + 1 and fn.toks[stmt.lo].kind == "name":
                node = next(fn.nodes(*parts[2]), None)
                kind = fn.type_of(*parts[0])
                if (kind and (kind.endswith("*") or set(kind.split()) <= {
                        "signed", "unsigned", "char", "int", "short", "long", "float", "double"
                    }) and node and node.kind == "binary" and fn.word(node.op) == "+"
                        and fn.span(*node.parts[0]) == place
                        and (node.lo, node.hi) == parts[2]):
                    yield [fn.edit(stmt.lo, stmt.hi, f"{place} += {fn.span(*node.parts[1])};")]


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


def _chains(fn: TypedFunction) -> dict[str, list[Range]]:
    """Where the function names each member or global: every prefix of `p->n->a` that is itself a
    value, by its text."""
    chains: dict[str, list[Range]] = {}
    for _, node in fn.all_nodes():
        if node.kind != "chain":
            continue
        for hi in range(node.lo + 1, node.hi + 1):
            if hi < node.hi and fn.word(hi) not in (".", "->", "["):
                continue
            if any(fn.word(i) in ("(", "[") and fn.close[i] >= hi for i in range(node.lo, hi)):
                continue
            is_member = hi - node.lo > 1 or fn.is_implicit_member(node.lo)
            if (is_member or fn.word(node.lo) in fn.globals) and fn.word(hi) != "(":
                if (node.lo, hi) not in (places := chains.setdefault(fn.span(node.lo, hi), [])):
                    places.append((node.lo, hi))
    return chains


def hoisted_load(fn: TypedFunction) -> Iterator[Edits]:
    """A member read once and kept in a local, from the start or from its first use; and the
    reverse, a local replaced by reading the member each time. A member that is cast first."""
    yield from cast_member_hoist(fn)
    chains = _chains(fn)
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


def _places(fn: TypedFunction) -> dict[str, tuple[str, list[Range]]]:
    """The type and the uses of each member, element, `*p` or `(*p)->a` that is named twice."""
    found = {text: (fn.type_of(*uses[0]), uses) for text, uses in _chains(fn).items()}
    for at in range(fn.body_at, fn.end_at - 1):  # `*p`, but no product and no declaration
        before, kind = fn.toks[at - 1], fn.type_of(at + 1, at + 2) if fn.word(at) == "*" else None
        is_value = before.kind in ("name", "number") and before.text != "return"
        is_whole = fn.word(at + 2) not in (".", "->", "[", "(", "++", "--")
        if kind and kind.endswith("*") and is_whole and not is_value and before.text not in ")]*":
            found.setdefault(fn.span(at, at + 2), (kind[:-1], []))[1].append((at, at + 2))
            if before.text == "(" and fn.word(at + 2) == ")" and fn.word(at + 3) in (".", "->"):
                owner = kind[:-1].removesuffix("*" if fn.word(at + 3) == "->" else "&")
                member = fn.classes.get(owner, {}).get(fn.word(at + 4), "()")
                if member != "()":
                    place = at - 1, at + 5
                    found.setdefault(fn.span(*place), (member, []))[1].append(place)
    return {
        text: (kind, sorted(uses)) for text, (kind, uses) in found.items()
        if kind and "[]" not in kind and len(uses) > 1
    }  # fmt: skip


def _is_moved(fn: TypedFunction, place: Range, lo: int, hi: int) -> bool:
    """Whether a name by which the place is found gets another value, or is declared, between two
    tokens: a reference would stay at the old place."""
    if place[1] - place[0] == 1:  # the name is the place itself
        return False
    names = {
        fn.word(at) for at in range(*place)
        if fn.toks[at].kind == "name" and fn.word(at - 1) not in (".", "->")
    }  # fmt: skip
    return any(name in names for s in fn.statements() if lo <= s.lo < hi
               for name, *_ in fn.declared(s)) or any(
        fn.word(at) in names and fn.word(at - 1) not in (".", "->", "::") and (
            fn.word(at + 1) in ASSIGNMENTS and fn.word(at - 1) != "*"  # not `*p = 1`
            or fn.word(at + 1) in ("++", "--")
            or fn.word(at - 1) in ("++", "--") and fn.word(at + 1) not in (".", "->", "[")
        )
        for at in range(lo, hi)
    )  # fmt: skip


def ref_hoist(fn: TypedFunction) -> Iterator[Edits]:
    """`{ T& ref = place; ... }` around the statements that name a place more than once: the address
    is computed first, as for the parameter of a function that was put in, without inventing one.
    One place at a time, from its first use to its last or to the end of the block, then all."""
    places = _places(fn)
    for block in fn.blocks():
        whole: list[tuple[str, str, list[Range]]] = []
        for text, (kind, uses) in places.items():
            uses = [use for use in uses if block.lo < use[0] < block.hi]
            touched = [s for s in block.kids if any(s.lo <= use[0] < s.hi for use in uses)]
            if len(uses) < 2:
                continue
            first, last = touched[0], touched[-1]
            if _is_moved(fn, uses[0], first.lo, last.hi):
                continue
            whole.append((text, kind, uses))
            name = fn.fresh("ref")
            start = f"{kind}& {name} = {text}; "
            changed = [fn.edit(*use, name) for use in uses]
            if not any(s.kind == "decl" for s in block.kids if first.lo <= s.lo <= last.lo):
                end = fn.toks[last.hi - 1].end
                yield [fn.before(first.lo, "{ " + start), *changed, (end, end, " }")]
            yield [fn.before(first.lo, start), *changed]
        # Only the longest of `p->n` and `p->n->a`, whose uses lie in each other.
        whole = [
            one for one in whole
            if not any(a[0] <= one[2][0][0] and one[2][0][1] <= a[1]
                       for other in whole if other is not one for a in other[2])
        ]  # fmt: skip
        if len(whole) > 1:
            whole.sort(key=lambda one: one[2][0])
            first = next(s for s in block.kids if s.lo <= whole[0][2][0][0] < s.hi)
            names = [fn.fresh(f"ref_{index}_") for index in range(len(whole))]
            for order in (whole, whole[::-1]):
                given = dict(zip((one[0] for one in whole), names))
                start = " ".join(f"{kind}& {given[text]} = {text};" for text, kind, _ in order)
                changed = [fn.edit(*use, given[text]) for text, _, uses in whole for use in uses]
                yield [fn.before(first.lo, start + " "), *changed]


def store_via_ref(fn: TypedFunction) -> Iterator[Edits]:
    """`T& ref = place; ref = value;` for a store, and the reverse. The reference can also last to
    the end of the block, or stand for the whole object that is stored to, or for a place that is
    named more than once, or for a parameter whose members are."""
    yield from param_ref_alias(fn)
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
    yield from ref_hoist(fn)
