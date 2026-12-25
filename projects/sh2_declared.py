"""What the C of an SH-2 game declares and defines, read from its tokens."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Collection, Iterator, NamedTuple, Sequence

from projects.sh2_c_text import Token

TYPE_WORDS = ("struct", "union", "enum")
BASE_TYPES = {"void", "char", "short", "int", "long", "float", "double", "signed", "unsigned",
               "__signed__", "__signed", "__complex__"}  # fmt: skip
QUALIFIERS = {"static", "extern", "auto", "register", "typedef", "const", "volatile", "inline",
               "__inline__", "__inline", "__const", "__const__", "__volatile__", "__volatile",
               "__extension__", "__restrict", "__restrict__"}  # fmt: skip
STATEMENTS = {"return", "else", "case", "goto", "do", "if", "while", "for", "switch", "default",
               "break", "continue"}  # fmt: skip
TYPEOF = ("typeof", "__typeof__", "__typeof")
OPERATORS = {"sizeof", *TYPEOF, "__alignof__", "__alignof"}
KEYWORDS = BASE_TYPES | QUALIFIERS | STATEMENTS | OPERATORS | set(TYPE_WORDS)
OPEN, CLOSE = ("(", "[", "{"), (")", "]", "}")


class Declared(NamedTuple):
    name: Token
    is_function: bool


@dataclass
class Names:
    """The names that some files give at file level."""

    types: set[str] = field(default_factory=set)
    function_types: set[str] = field(default_factory=set)  # `typedef int F(int);`
    functions: set[str] = field(default_factory=set)
    variables: set[str] = field(default_factory=set)

    def add(self, tokens: Sequence[Token]) -> None:
        self.types |= {name.text for name in typedefs(tokens)}
        self.function_types |= function_types(tokens, self.function_types)
        for head, _ in file_level(tokens, self.types):
            if head[0].text != "typedef":
                for name, is_function in declared(head, self.types, self.function_types):
                    (self.functions if is_function else self.variables).add(name.text)


def without_attributes(tokens: Sequence[Token]) -> list[Token]:
    """`tokens` without `__attribute__((...))`, which may stand in front of any name."""
    kept, depth, is_attribute = [], 0, False
    for token in tokens:
        if token.text in ("__attribute__", "__attribute"):
            is_attribute, depth = True, 0
        elif is_attribute:
            depth += (token.text == "(") - (token.text == ")")
            is_attribute = depth > 0
        else:
            kept.append(token)
    return kept


def behind(tokens: Sequence[Token], at: int) -> int:
    """The place behind the bracket that opens at `at`."""
    depth = 0
    for index in range(at, len(tokens)):
        depth += (tokens[index].text in OPEN) - (tokens[index].text in CLOSE)
        if depth == 0:
            return index + 1
    return len(tokens)


def text_at(tokens: Sequence[Token], at: int) -> str:
    return tokens[at].text if at < len(tokens) else ""


# Types


def opened(tokens: Sequence[Token], at: int) -> list[Token] | None:
    """The names between the `struct` at `at` and its `{`, or None if it opens none. Any name but
    the tag is a macro: `struct PACKED Actor {`. `struct Actor f(int a) {` begins a function, and so
    does `struct Actor (f)(int a) {`."""
    names, at = [], at + 1
    first = at + 1
    while at < len(tokens):
        if tokens[at].text == "{":
            is_function = len(names) > 1 or bool(names) and _is_function(tokens[first:at])
            return None if is_function and tokens[at - 1].text == ")" else names
        if tokens[at].text == "(":
            at = behind(tokens, at)
        elif tokens[at].kind == "name":
            names.append(tokens[at])
            at += 1
        else:
            return None
    return None


def _is_function(brackets: Sequence[Token]) -> bool:
    """Whether what stands behind `struct Actor` declares a function: `(f)(int a)`, `(*f(int a))(int)`
    or `(f(int a))`. Else it belongs to a macro or an attribute, as in `struct ALIGNED(4) {`."""
    if text_at(brackets, 0) != "(":
        return False
    if behind(brackets, 0) < len(brackets):
        return True
    at = 1
    while text_at(brackets, at) in ("(", "*", *QUALIFIERS):
        at += 1
    is_name = at < len(brackets) and brackets[at].kind == "name"
    at += 1
    while text_at(brackets, at) == ")":
        at += 1
    return is_name and text_at(brackets, at) == "(" and brackets[at + 1].kind != "number"


def tags(tokens: Sequence[Token], known: Collection[str] = ()) -> Iterator[Token]:
    """The tag of each struct, union and enum that is defined. Where several names could be it,
    those in `known` are, or else the last."""
    for at, token in enumerate(tokens):
        if token.text in TYPE_WORDS and (names := opened(tokens, at)):
            yield from [name for name in names if name.text in known] or names[-1:]


def typedefs(tokens: Sequence[Token]) -> Iterator[Token]:
    for statement in _typedef_statements(tokens):
        for name, _ in declared(statement):
            yield name


def function_types(tokens: Sequence[Token], known: Collection[str] = ()) -> set[str]:
    """Types with which a function is declared without parentheses: `typedef int F(int); F f;`."""
    found = set(known)
    for statement in _typedef_statements(tokens):
        found |= {name.text for name, is_function in declared(statement, (), found) if is_function}
    return found


def _typedef_statements(tokens: Sequence[Token]) -> Iterator[Sequence[Token]]:
    for at, token in enumerate(tokens):
        if token.text == "typedef":
            end = at + 1
            while end < len(tokens) and tokens[end].text != ";":
                end = behind(tokens, end) if tokens[end].text in OPEN else end + 1
            yield tokens[at:end]


# Declarations


def declared(
    statement: Sequence[Token], types: Collection[str] = (), functional: Collection[str] = ()
) -> list[Declared]:
    """Every name that a statement without its `;` declares, and whether it is a function. A
    pointer to a function is none. `types` are known typedefs, `functional` those of functions."""
    is_typedef = bool(statement) and statement[0].text == "typedef"
    at, _ = specifiers(statement, types, is_typedef)
    head = statement[: next((i for i, token in enumerate(statement[:at]) if token.text == "{"), at)]
    gives_function = any(token.text in functional for token in head)  # and not only a member
    found, part, depth, is_value = [], [], 0, False
    for token in [*statement[at:], None]:
        if token is None or depth == 0 and token.text == ",":
            if name := _declarator(part):
                is_plain = not any(token.text in ("*", "[") for token in part)
                found.append(name._replace(is_function=name.is_function or gives_function and is_plain))
            part, is_value = [], False
            continue
        is_value |= depth == 0 and token.text == "="
        depth += (token.text in OPEN) - (token.text in CLOSE)
        if not is_value:
            part.append(token)
    return found


def specifiers(
    tokens: Sequence[Token], types: Collection[str], needs_type: bool = False
) -> tuple[int, bool]:
    """Where the first declarator starts, and whether anything in front of it says that the
    statement declares something."""
    at, has_type, is_declaration = 0, False, False
    while at < len(tokens):
        word, after = tokens[at], text_at(tokens, at + 1)
        if word.text in QUALIFIERS:
            at, is_declaration = at + 1, True
        elif word.text in TYPE_WORDS:
            has_type = is_declaration = True
            if opened(tokens, at) is None:
                at += 2
                continue
            while tokens[at].text != "{":
                at = behind(tokens, at) if tokens[at].text == "(" else at + 1
            at = behind(tokens, at)
        elif word.text in TYPEOF and after == "(":
            at, has_type, is_declaration = behind(tokens, at + 1), True, True
        elif word.text in BASE_TYPES:
            at, has_type, is_declaration = at + 1, True, True
        elif word.kind != "name":
            break
        elif at + 1 < len(tokens) and tokens[at + 1].kind == "name":
            at, has_type, is_declaration = at + 1, True, True  # a type, or a macro behind one
        elif has_type:
            break
        elif word.text in types or needs_type or after == "*":
            at, has_type, is_declaration = at + 1, True, True
        elif after == "(" and text_at(tokens, behind(tokens, at + 1)) in ("(", "["):
            at, has_type, is_declaration = at + 1, True, True  # `T (name)(int)`
        else:
            break  # C89 takes `name(...)` alone as a function that returns int
    return at, is_declaration


def _declarator(part: Sequence[Token]) -> Declared | None:
    """The name in `*(name)(int)`, and whether what stands around it makes it a function."""
    outer, at = [], 0
    while at < len(part):
        token = part[at]
        if token.text == "(":
            outer.append(at)
        elif token.kind == "name" and token.text not in QUALIFIERS:
            if at + 1 == len(part) or part[at + 1].kind != "name":
                break
        elif token.text != "*" and token.kind != "name":
            return None
        at += 1
    else:
        return None
    name, inner, after = part[at], at, at + 1
    while text_at(part, after) == ")" and outer:
        start = outer.pop()
        if any(token.text == "*" for token in part[start + 1 : inner]):
            return Declared(name, False)
        inner, after = start, after + 1
    return Declared(name, text_at(part, after) == "(")


def function_of(head: Sequence[Token], types: Collection[str] = ()) -> Token | None:
    """The function that a statement at file level declares first."""
    return next((name for name, is_function in declared(head, types) if is_function), None)


def file_level(
    tokens: Sequence[Token], types: Collection[str] = ()
) -> list[tuple[list[Token], list[Token] | None]]:
    """Each statement outside functions without its `;`, and each function with its body. Only the
    types of K&R parameters keep theirs, in front of the body."""
    found: list[tuple[list[Token], list[Token] | None]] = []
    statement, head, body, depth = [], [], [], 0
    for token in tokens:
        if depth:
            depth += (token.text == "{") - (token.text == "}")
            body.append(token)
            if depth == 0 and head and _may_have_body(head) and function_of(head, types):
                found.append((head, body))
                statement = []
            elif depth == 0:
                statement = [*head, *body]  # a type or an initial value; its `;` follows
        elif token.text == "{":
            head, body, depth = statement, [token], 1
            start = None if statement else _old_style(found, types)
            if start is not None:
                for part, _ in found[start:]:
                    head += [*part, part[-1]._replace(kind="mark", text=";")]
                del found[start:]
        elif token.text == ";":
            found += [(statement, None)] if statement else []
            statement = []
        else:
            statement.append(token)
    if depth and head:
        return [*found, (head, body)]  # a macro may have the bracket that is missing
    return [*found, (statement, None)] if statement else found


def _may_have_body(head: Sequence[Token]) -> bool:
    """Whether a `{` behind `head` can begin a function, and not a type or a value: those stand in
    a bracket, behind a `=`, or behind `struct` and its name."""
    depth = 0
    for token in head:
        depth += (token.text in OPEN) - (token.text in CLOSE)
        if depth == 0 and token.text == "=":
            return False
    at = len(head) - 1
    while at > 0 and head[at].kind == "name" and head[at].text not in TYPE_WORDS:
        at -= 1
    return depth == 0 and head[at].text not in TYPE_WORDS


def _old_style(
    found: Sequence[tuple[list[Token], list[Token] | None]], types: Collection[str]
) -> int | None:
    """Which of the last statements begins a K&R definition: `int f(x, g) int x; int g(int); {`.
    Only there the type of a parameter follows the function without a `;`."""
    for at in range(len(found) - 1, -1, -1):
        part, body = found[at]
        if body is not None:
            return None
        if name := function_of(part, types):
            end = next(i for i, token in enumerate(part) if token is name) + 1
            while text_at(part, end) in (")", "(", "["):
                end = end + 1 if part[end].text == ")" else behind(part, end)
            if end < len(part) and part[end].kind == "name":
                return at
    return None
