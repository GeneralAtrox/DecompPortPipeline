"""Orders that a compiler takes from the source: x87 operands, `.bss`, and CodeWarrior's pool.

Each function returns source variants in a fixed order. They are proposals for `BatchCompiler`.
"""
from __future__ import annotations

import itertools
from collections.abc import Collection, Iterator, Sequence
from dataclasses import dataclass

from matching.cxx_source import SourceText
from matching.doctor.bss_msvc import BssDecl, diagnose_bss_order_mismatch
from matching.doctor.rewrites_ppc import const_slab
from matching.symbol_names import find_function

MWCC_PRAGMAS = (
    ("peephole off",), ("schedule off",), ("peephole off", "schedule off"),
    ("peephole on",), ("schedule on",), ("fp_contract off",), ("fp_contract on",),
    ("opt_common_subs off",), ("optimization_level 1",), ("optimization_level 2",),
    ("optimization_level 3",),
)  # fmt: skip


def x87_scope_variants(source: str, symbol: str, limit: int = 64) -> list[str]:
    """Scopes and dead stores before x87 code.

    MSVC 6 sorts the operands of `a * b` by symbol numbers, which it hands out in the order of the
    first uses and takes back at the end of a scope. A pair of braces, or a dead store before the
    first use of a local, can move the numbers of what comes after it.
    """
    fn = find_function(source, symbol)
    found: list[str] = []

    def add(edits) -> None:
        text = fn.with_edits(edits)
        if text is not None and text != source and text not in found:
            found.append(text)

    for block in fn.blocks():
        # A declaration in new braces would be out of reach for what follows.
        kids = [stmt for stmt in block.kids if stmt.kind not in ("decl", "label")]
        for size in (1, 2, 3):
            for first, last in zip(kids, kids[size - 1 :]):
                run = [stmt for stmt in block.kids if first.lo <= stmt.lo <= last.lo]
                if len(run) == size:
                    add([fn.edit(first.lo, last.hi, f"{{ {fn.span(first.lo, last.hi)} }}")])
        for stmt in kids:
            name = fn.fresh("_dp_dead")
            for kind, value in (("long", "0"), ("float", "0.0f")):
                add([fn.before(stmt.lo, f"{kind} {name} = {value}; ")])
    return found[:limit]


# --- .bss -------------------------------------------------------------------------------------


@dataclass(frozen=True)
class BssOrder:
    """`mentions` is the order in which the unit has to name its variables for the first time."""

    solvable: bool
    mentions: tuple[str, ...] = ()
    reason: str = ""
    declarations_only: bool = False


def solve_bss_order(target_order: Sequence[str], fixed_mentions: Sequence[str] = ()) -> BssOrder:
    """MSVC 6 lays uninitialised variables out in the reverse of their first mentions (for units
    that use a precompiled header). `target_order` is by address. `fixed_mentions` are named in this
    order by code that cannot change, and before anything that can."""
    if len(set(target_order)) != len(target_order):
        raise ValueError("a variable is listed twice")
    if unknown := set(fixed_mentions) - set(target_order):
        raise ValueError(f"not in the target's .bss: {sorted(unknown)}")
    wanted = tuple(reversed(target_order))
    for index, name in enumerate(dict.fromkeys(fixed_mentions)):
        if wanted[index] != name:
            text = f"{name} is mentioned as number {index + 1}, but that has to be {wanted[index]}"
            return BssOrder(False, reason=text)
    return BssOrder(True, wanted)


def solve_msvc_bss_order(decls: Sequence[BssDecl], target_order: Sequence[str], *,
                         compiler: str, c_mode: bool, pch: bool) -> BssOrder:
    """Return only declaration moves proven by the model. Other changes remain advisory."""
    options = dict(compiler=compiler, c_mode=c_mode, pch=pch)
    diagnosis = diagnose_bss_order_mismatch(decls, target_order, **options)
    current = tuple(d.name for d in decls)
    if diagnosis.matches:
        return BssOrder(True, current, declarations_only=True)
    if set(current) == set(target_order) and not any(d.function for d in decls):
        by_name = {d.name: d for d in decls}
        for names in (tuple(target_order), tuple(reversed(target_order))):
            trial = [by_name[n] for n in names]
            if diagnose_bss_order_mismatch(trial, target_order, **options).matches:
                return BssOrder(True, names, declarations_only=True)
    return BssOrder(False, reason=", ".join(diagnosis.proposals) or "no declaration-only solution")


def bss_variants(source: str, order: BssOrder, *, mode_a: bool = False) -> list[str]:
    """Mode A only moves existing definitions. Keep the legacy mention probe for experiments."""
    if not order.solvable:
        raise ValueError(f"there is no such order: {order.reason}")
    if not order.mentions:
        return []
    mode_a = mode_a or order.declarations_only
    text, places = SourceText(source), {}
    at = start = 0
    while at < len(text.toks):
        if text.word(at) == ";":
            words = [text.word(i) for i in range(start, at)]
            names = [word for word in words if word in order.mentions]
            if words[-2:] == ["=", "0"] and mode_a:
                words = words[:-2]
            if len(names) == 1 and not {"=", "(", "extern", ","} & set(words):
                places[names[0]] = (start, at + 1)
        if text.word(at) in (";", "{"):
            start = text.step(at)
        at = text.step(at)
    if set(places) != set(order.mentions):
        missing = sorted(set(order.mentions) - set(places))
        raise ValueError(f"the source does not define {missing} one by one")
    slots = sorted(places.values())
    moved = text.with_edits(
        text.edit(*slot, text.span(*places[name])) for slot, name in zip(slots, order.mentions)
    )
    if mode_a:
        return [moved] if moved and moved != source else []
    declared = " ".join(f"extern {text.span(*places[name])}" for name in order.mentions)
    uses = " ".join(f"(void)&{name};" for name in order.mentions)
    first = text.toks[slots[0][0]].start
    helper = f"{declared}\ninline void _dp_mention_order() {{ {uses} }}\n"
    helped = source[:first] + helper + source[first:]
    return [one for one in (moved, helped) if one and one != source]


# --- CodeWarrior ------------------------------------------------------------------------------


def mwcc_pool_variants(source: str, symbol: str, limit: int = 64) -> list[str]:
    """Pragmas around the function, and the constants before it in another order; then both."""
    fn = find_function(source, symbol)

    def with_pragmas(text: str, pragmas: Collection[str]) -> str:
        target = find_function(text, symbol)
        start, end = target.toks[target.first].start, target.toks[target.end_at - 1].end
        names = [pragma.split()[0] for pragma in pragmas]
        before = "".join(f"#pragma {pragma}\n" for pragma in pragmas)
        after = "".join(f"\n#pragma {name} reset" for name in reversed(names))
        return f"{text[:start]}\n{before}{text[start:end]}{after}\n{text[end:]}"

    orders = [text for edits in const_slab(fn) if (text := fn.with_edits(edits))]

    def all_of_them() -> Iterator[str]:
        yield from (with_pragmas(source, pragmas) for pragmas in MWCC_PRAGMAS)
        yield from orders
        yield from (with_pragmas(text, some) for text in orders for some in MWCC_PRAGMAS)

    return list(itertools.islice(dict.fromkeys(all_of_them()), limit))
