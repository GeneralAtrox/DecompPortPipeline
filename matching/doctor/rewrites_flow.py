"""Rewrites of what a function decides: truth values, branches, the order of exits, minimum,
maximum and both at once. Each rule yields lists of edits, the likeliest first, and never a guess about a type."""
from __future__ import annotations

from typing import Iterator

from matching.cxx_source import Edit, Node, Range, Stmt
from matching.cxx_types import TypedFunction

Edits = list[Edit]
OPPOSITE = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}
MIRRORED = {"==": "==", "!=": "!=", "<": ">", ">": "<", "<=": ">=", ">=": "<="}
_TRUTH = {"1": True, "true": True, "TRUE": True, "0": False, "false": False, "FALSE": False}
# How a type's own truth values are written; every other type has 1 and 0.
_TRUTH_WORDS = {
    "bool": ("true", "false"), "bool32_t": ("true", "false"), "BOOL": ("TRUE", "FALSE"),
}  # fmt: skip


def top(fn: TypedFunction, part: Range) -> Node | None:
    return next(fn.nodes(*part), None)


def negated(fn: TypedFunction, part: Range) -> str:
    """The opposite of a condition, written with the opposite comparison where there is one."""
    node = top(fn, part)
    if node and node.kind == "binary" and fn.word(node.op) in OPPOSITE:
        left, right = (fn.span(*p) for p in node.parts)
        return f"{left} {OPPOSITE[fn.word(node.op)]} {right}"
    if node and node.kind == "not":
        inner = node.parts[0]
        whole = fn.word(inner[0]) == "(" and fn.close.get(inner[0]) == inner[1] - 1
        return fn.span(inner[0] + 1, inner[1] - 1) if whole else fn.span(*inner)
    return f"!{fn.atom(*part)}"


def _returned(fn: TypedFunction, stmt: Stmt) -> str | None:
    """The value that a statement returns, if that is all it does."""
    if stmt.kind == "block" and len(stmt.kids) == 1:
        stmt = stmt.kids[0]
    return fn.span(stmt.lo + 1, stmt.hi - 1) if stmt.kind == "return" else None


def _truth_pair(yes: str | None, no: str | None) -> bool | None:
    """True for (1, 0), False for (0, 1)."""
    pair = _TRUTH.get(yes or ""), _TRUTH.get(no or "")
    return pair[0] if None not in pair and pair[0] != pair[1] else None


def _is_condition(fn: TypedFunction, part: Range) -> bool:
    node = top(fn, part)
    return bool(node) and (
        node.kind == "not" or node.kind == "binary" and fn.word(node.op) in (*OPPOSITE, "&&", "||")
    )


def exits(fn: TypedFunction) -> Iterator[tuple[Stmt, Stmt, Stmt, int]]:
    """(condition's statement, then, otherwise, end) of `if (c) return a; [else] return b;`."""
    for block in fn.blocks():
        for index, stmt in enumerate(block.kids):
            if stmt.kind != "if":
                continue
            if len(stmt.kids) == 2:
                yield stmt, stmt.kids[0], stmt.kids[1], stmt.hi
            elif index + 1 < len(block.kids) and block.kids[index + 1].kind == "return":
                yield stmt, stmt.kids[0], block.kids[index + 1], block.kids[index + 1].hi


def _result_truth(fn: TypedFunction) -> tuple[str, str, str]:
    """The type a function returns a truth value in, and that type's true and false."""
    declared = fn.span(fn.first, fn.name_at).split()
    kind = next((word for word in _TRUTH_WORDS if word in declared), "int")
    return kind, *_TRUTH_WORDS.get(kind, ("1", "0"))


def bool_result(fn: TypedFunction) -> Iterator[Edits]:
    """`if (c) return 1; return 0;`, `return c;`, `c ? 1 : 0`, `!!x`, `x != 0`, and a flag. The
    flag and its values are of the function's own type."""
    result, yes, no = _result_truth(fn)

    def spellings(cond: str, opposite: str) -> list[str]:
        flag = fn.fresh("result")
        return [
            f"return {cond};",
            f"return ({cond}) ? {yes} : {no};",
            f"if ({cond}) return {yes}; return {no};",
            f"if ({opposite}) return {no}; return {yes};",
            f"{result} {flag} = {no}; if ({cond}) {flag} = {yes}; return {flag};",
            f"{result} {flag} = {yes}; if ({opposite}) {flag} = {no}; return {flag};",
            f"{result} {flag}; if ({cond}) {flag} = {yes}; else {flag} = {no}; return {flag};",
            f"return !!({cond});",
            f"return !({opposite});",
        ]

    for stmt, then, other, end in exits(fn):
        truth = _truth_pair(_returned(fn, then), _returned(fn, other))
        if truth is not None:
            pair = fn.span(*stmt.cond), negated(fn, stmt.cond)
            for text in spellings(*(pair if truth else pair[::-1])):
                yield [fn.edit(stmt.lo, end, f"{{ {text} }}")]
    for block in fn.blocks():  # int r = 0; if (c) r = 1; return r;
        for first, stmt, last in zip(block.kids, block.kids[1:], block.kids[2:]):
            names = fn.declared(first)
            if stmt.kind != "if" or len(stmt.kids) != 1 or len(names) != 1:
                continue
            (name, _, value), arm = names[0], fn.inner(stmt.kids[0]).replace(" ", "").rstrip(";")
            if _returned(fn, last) != name or not arm.startswith(f"{name}="):
                continue
            truth = _truth_pair(arm.partition("=")[2], fn.span(*value))
            if truth is not None:
                pair = fn.span(*stmt.cond), negated(fn, stmt.cond)
                for text in spellings(*(pair if truth else pair[::-1])):
                    yield [fn.edit(first.lo, last.hi, f"{{ {text} }}")]
    for stmt in fn.statements():
        if stmt.kind == "return" and stmt.hi - stmt.lo > 2:
            part = stmt.lo + 1, stmt.hi - 1
            node = top(fn, part)
            truth = node and node.kind == "ternary" and _truth_pair(
                *(fn.span(*p) for p in node.parts[1:])
            )
            if truth is not None and node and node.kind == "ternary":
                pair = fn.span(*node.parts[0]), negated(fn, node.parts[0])
                texts = spellings(*(pair if truth else pair[::-1]))
            elif _is_condition(fn, part):
                texts = spellings(fn.span(*part), negated(fn, part))
            else:
                continue
            for text in texts:
                yield [fn.edit(stmt.lo, stmt.hi, f"{{ {text} }}")]
    yield from setcc(fn)


def setcc(fn: TypedFunction) -> Iterator[Edits]:
    """Another spelling of one truth value inside an expression."""
    whole = {(s.lo + 1, s.hi - 1) for s in fn.statements() if s.kind == "return"}
    for _, node in fn.all_nodes():
        yes, no = _result_truth(fn)[1:] if (node.lo, node.hi) in whole else ("1", "0")
        if node.kind == "ternary" and (
            truth := _truth_pair(*(fn.span(*p) for p in node.parts[1:]))
        ) is not None:
            cond = node.parts[0]
            texts = [fn.atom(*cond) if truth else f"({negated(fn, cond)})"]
            texts.append(f"!!{fn.atom(*cond)}" if truth else f"!{fn.atom(*cond)}")
        elif node.kind == "binary" and fn.word(node.op) in ("!=", "=="):
            if fn.span(*node.parts[1]) not in ("0", "NULL"):
                continue
            left, is_set = fn.atom(*node.parts[0]), fn.word(node.op) == "!="
            texts = [f"({left} ? {yes if is_set else no} : {no if is_set else yes})", f"{'!!' if is_set else '!'}{left}"]
        elif node.kind == "not":
            text = fn.atom(*node.parts[0])
            texts = [f"({text} == 0)", f"({text} ? {no} : {yes})"]
        else:
            continue
        for text in texts:
            yield [fn.edit(node.lo, node.hi, text)]


def const_fold(fn: TypedFunction) -> Iterator[Edits]:
    """Signedness of a comparison, a bound moved by one, `&` for `&&`."""
    for _, node in fn.all_nodes():
        if node.kind != "binary":
            continue
        op, (left, right) = fn.word(node.op), node.parts
        a, b = fn.atom(*left), fn.atom(*right)
        if op in ("<", ">", "<=", ">="):
            yield [fn.edit(node.lo, node.hi, f"(unsigned int){a} {op} (unsigned int){b}")]
            yield [fn.edit(node.lo, node.hi, f"(int){a} {op} (int){b}")]
            if b.isdigit():
                near = {"<": ("<=", -1), "<=": ("<", 1), ">": (">=", 1), ">=": (">", -1)}[op]
                yield [fn.edit(node.lo, node.hi, f"{a} {near[0]} {int(b) + near[1]}")]
        elif op in ("&&", "||") and _is_condition(fn, left) and _is_condition(fn, right):
            yield [fn.edit(node.lo, node.hi, f"({a} {op[0]} {b})")]
        elif op in ("&", "|") and _is_condition(fn, left) and _is_condition(fn, right):
            yield [fn.edit(node.lo, node.hi, f"({a} {op * 2} {b})")]
    yield from setcc(fn)


def _leaves(stmt: Stmt) -> bool:
    last = stmt.kids[-1] if stmt.kind == "block" and stmt.kids else stmt
    return last.kind == "return"


def exit_order(fn: TypedFunction) -> Iterator[Edits]:
    """Which way a branch goes, and which code comes last."""
    for block in fn.blocks():
        for index, stmt in enumerate(block.kids):
            if stmt.kind != "if":
                continue
            cond, opposite = fn.span(*stmt.cond), negated(fn, stmt.cond)
            then, rest = fn.inner(stmt.kids[0]), block.kids[index + 1 :]
            if len(stmt.kids) == 2:
                other = fn.inner(stmt.kids[1])
                swapped = f"if ({opposite}) {{ {other} }} else {{ {then} }}"
                yield [fn.edit(stmt.lo, stmt.hi, swapped)]
                if _leaves(stmt.kids[0]):
                    yield [fn.edit(stmt.lo, stmt.hi, f"if ({cond}) {{ {then} }} {other}")]
                if _leaves(stmt.kids[1]):
                    yield [fn.edit(stmt.lo, stmt.hi, f"if ({opposite}) {{ {other} }} {then}")]
            elif _leaves(stmt.kids[0]) and rest:
                after = fn.span(rest[0].lo, rest[-1].hi)
                swapped = f"if ({opposite}) {{ {after} }} {then}"
                yield [fn.edit(stmt.lo, rest[-1].hi, swapped)]
                yield [fn.edit(stmt.lo, rest[-1].hi, f"if ({cond}) {{ {then} }} else {{ {after} }}")]
                one, two = _returned(fn, stmt.kids[0]), _returned(fn, rest[0])
                if one and two:
                    yield [fn.edit(stmt.lo, rest[0].hi, f"return ({cond}) ? {one} : {two};")]
            elif len(rest) == 1 and rest[0].kind == "return":
                # What the last return says is said early, and the guarded code comes after it.
                last = fn.span(rest[0].lo, rest[0].hi)
                yield [fn.edit(stmt.lo, rest[0].hi, f"if ({opposite}) {last} {then} {last}")]
            node = top(fn, stmt.cond)
            if node and node.kind == "binary" and fn.word(node.op) == "&&" and len(stmt.kids) == 1:
                one, two = (fn.span(*p) for p in node.parts)
                yield [fn.edit(stmt.lo, stmt.hi, f"if ({one}) {{ if ({two}) {{ {then} }} }}")]
            elif node and node.kind == "binary" and fn.word(node.op) == "||" and len(stmt.kids) == 1:
                one, two = (fn.span(*p) for p in node.parts)
                chain = f"if ({one}) {{ {then} }} else if ({two}) {{ {then} }}"
                yield [fn.edit(stmt.lo, stmt.hi, chain)]
    for _, node in fn.all_nodes():
        if node.kind == "ternary":
            cond, one, two = node.parts
            text = f"({negated(fn, cond)}) ? {fn.span(*two)} : {fn.span(*one)}"
            yield [fn.edit(node.lo, node.hi, text)]


# --- minimum and maximum ----------------------------------------------------------------------


def _chosen(op: str, left: str, right: str, yes: str, no: str) -> bool | None:
    """True for a minimum, False for a maximum, of `left op right ? yes : no`."""
    if op not in ("<", ">", "<=", ">=") or {left, right} != {yes, no} or left == right:
        return None
    return (op[0] == "<") == (yes == left)


def _choices(a: str, b: str, is_min: bool) -> list[tuple[str, str, str]]:
    """(condition, value, other value): every way to compare, the strict ones first."""
    less, more = ("<", ">") if is_min else (">", "<")
    return [
        (f"{x} {op}{equal} {y}", yes, no)
        for equal in ("", "=")
        for x, y in ((a, b), (b, a))
        for op, yes, no in ((less, x, y), (more, y, x))
    ]


def minmax(fn: TypedFunction) -> Iterator[Edits]:
    """All spellings of a minimum or maximum; MSVC 6 compiles most of them differently."""
    yield from clamp(fn)  # first: a clamp has a minimum in it, which alone does not cure it
    for stmt, node in fn.all_nodes():
        if node.kind != "ternary" or not (test := top(fn, node.parts[0])) or test.kind != "binary":
            continue
        a, b, yes, no = (fn.span(*p) for p in (*test.parts, *node.parts[1:]))
        is_min = _chosen(fn.word(test.op), a, b, yes, no)
        if is_min is None:
            continue
        for cond, one, two in _choices(a, b, is_min):
            yield [fn.edit(node.lo, node.hi, f"{cond} ? {one} : {two}")]
        if stmt.kind == "return" and (node.lo, node.hi) == (stmt.lo + 1, stmt.hi - 1):
            for cond, one, two in _choices(a, b, is_min):
                yield [fn.edit(stmt.lo, stmt.hi, f"{{ if ({cond}) return {one}; return {two}; }}")]
                if two in fn.locals:
                    text = f"{{ if ({cond}) {two} = {one}; return {two}; }}"
                    yield [fn.edit(stmt.lo, stmt.hi, text)]
    for stmt in fn.statements():  # if (b < a) a = b;
        test = top(fn, stmt.cond) if stmt.kind == "if" and len(stmt.kids) == 1 else None
        if not test or test.kind != "binary":
            continue
        name, _, value = fn.inner(stmt.kids[0]).rstrip("; ").partition("=")
        name, value = name.strip(), value.strip()
        a, b = (fn.span(*p) for p in test.parts)
        is_min = _chosen(fn.word(test.op), a, b, value, name)
        if is_min is None:
            continue
        for cond, one, two in _choices(a, b, is_min):
            yield [fn.edit(stmt.lo, stmt.hi, f"{name} = {cond} ? {one} : {two};")]
            if two == name:
                yield [fn.edit(stmt.lo, stmt.hi, f"if ({cond}) {name} = {one};")]
    for stmt, then, other, end in exits(fn):
        test = top(fn, stmt.cond)
        one, two = _returned(fn, then), _returned(fn, other)
        if test and test.kind == "binary" and one and two:
            a, b = (fn.span(*p) for p in test.parts)
            is_min = _chosen(fn.word(test.op), a, b, one, two)
            for cond, yes, no in _choices(a, b, is_min) if is_min is not None else ():
                yield [fn.edit(stmt.lo, end, f"return {cond} ? {yes} : {no};")]


# --- a value kept between two bounds ----------------------------------------------------------

Tree = str | tuple[str, str, str, "Tree", "Tree"]  # a value, or (operator, left, right, yes, no)


def _set(fn: TypedFunction, stmt: Stmt) -> tuple[str, Range] | None:
    """(place, value) of a statement that does nothing but `place = value;`."""
    if stmt.kind == "block" and len(stmt.kids) == 1:
        stmt = stmt.kids[0]
    at = stmt.lo
    while stmt.kind == "expr" and at < stmt.hi - 1:
        if fn.word(at) == "=":
            return fn.span(stmt.lo, at), (at + 1, stmt.hi - 1)
        at = fn.step(at)
    return None


def _tested(fn: TypedFunction, cond: Range, yes: Tree | None, no: Tree | None) -> Tree | None:
    test = top(fn, cond)
    if not test or test.kind != "binary" or yes is None or no is None:
        return None
    return fn.word(test.op), *(fn.span(*part) for part in test.parts), yes, no


def _value_tree(fn: TypedFunction, part: Range) -> Tree | None:
    node = top(fn, part)
    if not node or node.kind != "ternary":
        return fn.span(*part)
    return _tested(fn, node.parts[0], *(_value_tree(fn, arm) for arm in node.parts[1:]))


def _branch_tree(fn: TypedFunction, stmt: Stmt, place: str) -> Tree | None:
    """What a chain of `if` leaves in `place`."""
    if stmt.kind == "block" and len(stmt.kids) == 1:
        return _branch_tree(fn, stmt.kids[0], place)
    if stmt.kind == "if":
        arms = [_branch_tree(fn, kid, place) for kid in stmt.kids]
        return _tested(fn, stmt.cond, *arms, *[place] * (2 - len(arms)))
    done = _set(fn, stmt)
    return _value_tree(fn, done[1]) if done and done[0] == place else None


def _bounds(tree: Tree | None) -> tuple[str, str, str] | None:
    """(value, lower bound, upper bound) if that is what the tree makes, however it is written."""
    if tree is None or isinstance(tree, str) or tree[0] not in ("<", ">", "<=", ">="):
        return None
    op, left, right, yes, no = tree
    if isinstance(yes, str) == isinstance(no, str):
        return None
    bound, inner = (yes, no) if isinstance(yes, str) else (no, yes)
    if bound not in (left, right) or not all(isinstance(part, str) for part in inner):
        return None
    value = left if bound == right else right
    # The outer test alone picks the lesser or the greater of the two, the inner one the other.
    is_min = _chosen(op, left, right, *((bound, value) if bound is yes else (value, bound)))
    is_inner_min = _chosen(*inner)
    other = inner[2] if inner[1] == value else inner[1]
    if is_min is None or is_inner_min is not (not is_min) or value not in inner[1:3]:
        return None
    return (value, other, bound) if is_min else (value, bound, other)


def _clamps(value: str, low: str, high: str) -> list[tuple[str, str, str, str, str]]:
    """(condition, value, condition, value, value otherwise): each order of the tests and arms."""
    found = []
    for equal in ("", "="):
        under, over = f"{value} <{equal} {low}", f"{value} >{equal} {high}"
        found += [(under, low, over, high, value), (over, high, under, low, value)]
    return found


def _nested(value: str, low: str, high: str) -> list[str]:
    """The clamp as one expression, the usual `v > lo ? (v < hi ? v : hi) : lo` first."""
    found = []
    for equal in ("", "="):
        above, below = f"{value} >{equal} {low}", f"{value} <{equal} {high}"
        found.append(f"{above} ? ({below} ? {value} : {high}) : {low}")
        found.append(f"{below} ? ({above} ? {value} : {low}) : {high}")
    for one, first, two, second, last in _clamps(value, low, high):
        found.append(f"{one} ? {first} : ({two} ? {second} : {last})")
    return found


def clamp(fn: TypedFunction) -> Iterator[Edits]:
    """`v = v > lo ? (v < hi ? v : hi) : lo;`, whose three arms meet in one x87 register, and the
    `if (v < lo) v = lo; else if (v > hi) v = hi;` that stores each. Also of a returned value."""
    inner = {kid.lo for stmt in fn.statements() if stmt.kind == "if" for kid in stmt.kids}
    for stmt in fn.statements():
        place, tree = "", None
        if stmt.kind == "return" and stmt.hi - stmt.lo > 2:
            tree = _value_tree(fn, (stmt.lo + 1, stmt.hi - 1))
        elif stmt.kind == "expr" or stmt.kind == "if" and stmt.lo not in inner:
            place = next((done[0] for one in stmt.walk() if (done := _set(fn, one))), "")
            tree = _branch_tree(fn, stmt, place)
        if not (bounds := _bounds(tree)):
            continue
        start = f"{place} =" if place else "return"
        texts = [f"{start} {text};" for text in _nested(*bounds)]
        for one, first, two, second, last in _clamps(*bounds):
            rest = f" else {start} {last};" if place != last else ""
            texts.append(f"if ({one}) {start} {first}; else if ({two}) {start} {second};{rest}")
        yield from ([fn.edit(stmt.lo, stmt.hi, f"{{ {text} }}")] for text in texts)
