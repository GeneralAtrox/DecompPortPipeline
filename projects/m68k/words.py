"""What the words of a Mega Drive routine must not say: a pointer into the host's memory, or a variable
that outlives a call.

The text that is read here has no macros left. A rule asks for what little the kit needs, and refuses
the rest: `ram[...]` and `rom[...]` are bytes and nothing else, no cast makes a pointer, and a call
names its function.
"""
from __future__ import annotations

import re
from typing import Iterator, Mapping

from modes.mode_a.lint_text import CONTROL, Word, closing, words_of

Found = Iterator[tuple[int, str, str]]  # the offset, the rule and the text
_QUALIFIERS = frozenset({"const", "volatile", "restrict"})
_BARE = frozenset(  # `size_t` is known to Visual C++ without a header
    "void char short int long signed unsigned float double size_t u8 s8 u16 s16 u32 s32 u64 s64 M68k".split()
)
_TAGS = frozenset({"struct", "enum", "union"})
AGGREGATES = ("struct", "union")
WORDS = frozenset("char short int long signed unsigned size_t void float double".split())  # of types
BESIDE = frozenset("static const volatile register extern auto inline restrict typedef".split())
_LITERAL_BEHIND = ("return", "sizeof", "else", "do")
_ASSIGNS = frozenset("= += -= *= /= %= &= |= ^= <<= >>= ++ --".split())
_VALUE = re.compile(r"[\w$.'\"]+")
_NO_VALUE = CONTROL | {"case", "goto"}
_CONDITIONS = ("if", "while", "for", "switch")
_NAME = re.compile(r"[A-Za-z_]\w*")
_BANNED = {
    "union": "a union, which shows the host's byte order",
    "extern": "extern",
    "volatile": "volatile, which nothing of the console's memory needs here",
    "typeof": "typeof, which hides a type",
    "asm": "assembler of the host",
    "float": "a floating-point number, which the MC68000 does not have",
    "double": "a floating-point number, which the MC68000 does not have",
}
_CAST = "raw host pointer cast"
_ARRAYS = ("ram", "rom")


def openers_of(words: list[Word]) -> dict[int, int]:
    """For each closing bracket the place of the one that it closes."""
    found, pending = {}, []
    for at, word in enumerate(words):
        if word.text in ("(", "[", "{"):
            pending.append(at)
        elif word.text in (")", "]", "}") and pending:
            found[at] = pending.pop()
    return found


def types_of(words: list[Word]) -> frozenset[str]:
    """The names of types, also those that the text defines."""
    texts, openers = [word.text for word in words], openers_of(words)
    typedefs = [at for at, text in enumerate(texts) if text == "typedef"]  # which may stand behind the type
    whole = (texts[start_of_declaration(texts, openers, at) : end_of_declaration(words, at)] for at in typedefs)
    return _BARE.union(*map(names_declared, whole))


def end_of_declaration(words: list[Word], at: int) -> int:
    """The place of the semicolon that ends the declaration at `at`."""
    while at < len(words) and words[at].text != ";":
        at = closing(words, at) if words[at].text in ("(", "[", "{") else at
        at += 1
    return min(at, len(words))


def parts_of(texts: list[str], separator: str = ",") -> list[list[str]]:
    """The words between separators that stand in no bracket."""
    found, depth = [[]], 0
    for text in texts:
        depth += (text in ("(", "[", "{")) - (text in (")", "]", "}"))
        if text == separator and not depth:
            found.append([])
        else:
            found[-1].append(text)
    return found


def end_of(texts: list[str], at: int) -> int:
    """Where the bracket at `at` closes."""
    return closing([Word(text, 0) for text in texts], at)


def end_of_type(texts: list[str]) -> int:
    """Where the type of a declaration ends and its first name or `*` starts."""
    at, has_type = 0, False
    while at < len(texts):
        text = texts[at]
        if text in _TAGS:
            at += 1 + (at + 1 < len(texts) and texts[at + 1] != "{")
            at = end_of(texts, at) if texts[at : at + 1] == ["{"] else at - 1
            has_type = True
        elif text not in BESIDE and text not in WORDS:
            if has_type or not _NAME.fullmatch(text):
                break
            has_type = True
        has_type |= text in WORDS
        at += 1
    return at


def names_declared(texts: list[str]) -> set[str]:
    """The names that a declaration gives to variables, functions or types. A tag is none of them."""
    at, found = end_of_type(texts), set()
    for part in parts_of(texts[at:]) if at else ():
        while part and (part[0] in ("*", "(") or part[0] in BESIDE):
            part = part[1:]
        if part and _NAME.fullmatch(part[0]):
            found.add(part[0])
    return found


def constants_of(texts: list[str]) -> set[str]:
    """The names that each `enum { ... }` in a text defines, and nothing of the values it gives them."""
    found = set()
    for at, text in enumerate(texts):
        opener = at + 1 + (texts[at + 1 : at + 2] != ["{"])
        if text == "enum" and texts[opener : opener + 1] == ["{"]:
            found |= {part[0] for part in parts_of(texts[opener + 1 : end_of(texts, opener)]) if part}
    return found


def start_of_declaration(texts: list[str], openers: Mapping[int, int], at: int) -> int:
    """Where the declaration starts that `at` is a part of: its `=`, say, or its `typedef`."""
    colons: list[int] = []  # of labels, unless a `?` comes before them
    while at > 0 and texts[at - 1] not in (";", "{", "("):
        at -= 1
        if texts[at] == ":":
            colons.append(at)
        elif texts[at] == "?" and colons:
            colons.pop()
        elif texts[at] in (")", "]"):
            at = openers.get(at, 0)
        elif texts[at] == "}":
            first = openers.get(at, 0)
            before = texts[max(first - 2, 0) : first]
            is_type = any(one in _TAGS for one in before)
            if not is_type and before[-1:] != ["="] and not (
                before[-1:] == [")"] and is_literal(texts, openers.get(first - 1, 0))
            ):
                at += 1  # the end of a block or of a function
                break
            at = first
    return colons[0] + 1 if colons else at


def is_literal(texts: list[str], first: int) -> bool:
    """Whether the parenthesis at `first`, with a brace behind it, is no function's and no condition's."""
    return first > 0 and (texts[first - 1] in _LITERAL_BEHIND or not _NAME.fullmatch(texts[first - 1]))


def memory_faults(code: str) -> Found:
    words = words_of(code)
    texts, openers, types = [word.text for word in words], openers_of(words), types_of(words)
    texts += [""] * 3
    for at, word in enumerate(words):
        text = word.text
        before = texts[at - 1] if at else ""
        rule = None
        if text in _BANNED:
            rule = _BANNED[text]
        elif text in _ARRAYS and before not in (".", "->"):
            rule = _of_array(words, texts, openers, at, types)
        elif text == "*":
            behind = at + 1
            while texts[behind] in _QUALIFIERS:
                behind += 1
            if texts[behind] in (")", "["):
                rule = _CAST
        elif text == "void":
            behind = at + 1
            while texts[behind] in _QUALIFIERS:
                behind += 1
            if texts[behind] != ")" and not (_NAME.fullmatch(texts[behind]) and texts[behind + 1] == "("):
                rule = "a pointer without a type"
        elif text == "typedef":
            if _has_pointer(words[at : end_of_declaration(words, at)]):
                rule = "a type that is a pointer"
        elif text == "(" and before in (")", "]") and not _is_cast_or_control(texts, openers, at - 1, types):
            rule = "a pointer to a function, or a call that does not name it"
        elif text == "m68k" and texts[at + 1] != "." or text == "m68k" and texts[at + 2] in ("cyc", "ipl", "stopped"):
            rule = "the kit's own state"
        if rule:
            yield word.start, "m68k-memory", f"{rule}: {' '.join(texts[max(at - 3, 0) : at + 5]).strip()}"


def _of_array(words: list[Word], texts: list[str], openers: dict[int, int], at: int, types: frozenset[str]) -> str | None:
    """`ram` or `rom` at `at`: only a byte of it may be used, and one of `rom` only read."""
    name, into = texts[at], f"{_CAST} into ram[] or rom[]"
    if texts[at + 1] != "[":
        return into
    first, last = at - 1, closing(words, at + 1) + 1
    while first >= 0 and texts[first] == "(" and _is_group(texts, first):
        first -= 1
        last += texts[min(last, len(words))] == ")"
    before = texts[first] if first >= 0 else ""
    if before == "&" and not _is_value(texts, openers, first - 1, types):
        return into
    if name == "rom" and (before in ("++", "--") or texts[min(last, len(words))] in _ASSIGNS):
        return "a write to rom[]"
    return None


def _is_group(texts: list[str], at: int) -> bool:
    """Whether the parenthesis at `at` only holds a value together, and is not that of a call."""
    before = texts[at - 1] if at else ""
    return not _NAME.fullmatch(before) or before in ("return", "sizeof", "case")


def _is_value(texts: list[str], openers: dict[int, int], at: int, types: frozenset[str]) -> bool:
    """Whether a value ends at `at`, so that `&` behind it joins two of them."""
    if at < 0:
        return False
    if texts[at] == ")":
        first = openers.get(at, 0)
        before = texts[first - 1] if first else ""
        if before == "sizeof" or _NAME.fullmatch(before) and before not in _NO_VALUE:
            return True  # a size, or a call, which may have no arguments
        return before not in _CONDITIONS and not _is_type(texts[first + 1 : at], types)
    return texts[at] in ("]", "++", "--") or bool(_VALUE.fullmatch(texts[at])) and texts[at] not in _NO_VALUE


def _is_type(inside: list[str], types: frozenset[str]) -> bool:
    """Whether a parenthesis holds the name of a type, and so is a cast. An empty one is taken for that."""
    first = next((one for one in inside if one not in _QUALIFIERS), "")
    return first in _TAGS or all(one in types | _QUALIFIERS or one == "*" for one in inside)


def _is_cast_or_control(texts: list[str], openers: dict[int, int], close: int, types: frozenset[str]) -> bool:
    """Whether what closes at `close` is a cast, or the condition of an `if` and the like."""
    if texts[close] != ")" or close not in openers:
        return False
    first = openers[close]
    inside = texts[first + 1 : close]
    if first and texts[first - 1] in _CONDITIONS:
        return True
    if first and _NAME.fullmatch(texts[first - 1]) and texts[first - 1] not in ("return", "case", "else", "do"):
        return False
    return bool(inside) and all(one in types | _QUALIFIERS for one in inside)


def _has_pointer(words: list[Word]) -> bool:
    depth = 0
    for word in words:
        depth += (word.text == "{") - (word.text == "}")
        if not depth and word.text in ("*", "("):
            return True
    return False


# --- state ------------------------------------------------------------------------------------


def _bare(texts: list[str]) -> list[str]:
    """The words outside of all brackets. Of each group its opening bracket stays."""
    kept, depth = [], 0
    for text in texts:
        if text in (")", "]", "}"):
            depth -= 1
        elif not depth:
            kept.append(text)
        if text in ("(", "[", "{"):
            depth += 1
    return kept


def declarations_of(words: list[Word]) -> Iterator[tuple[int, list[str], bool]]:
    """(offset, words, is a function's body) of all that stands outside of functions."""
    at = 0
    while at < len(words):
        first = at
        while at < len(words) and words[at].text != ";":
            if words[at].text == "{" and at > first and words[at - 1].text == ")":
                break
            at = closing(words, at) if words[at].text in ("(", "[", "{") else at
            at += 1
        part = [word.text for word in words[first:at]]
        is_body = at < len(words) and words[at].text == "{"
        if part:
            yield words[first].start, part, is_body
        at = closing(words, at) + 1 if is_body else at + 1


def _is_constant(texts: list[str]) -> bool:
    """A declaration up to its first value: `const` has to be said of the variable itself."""
    head = texts[: texts.index("=")] if "=" in texts else texts
    others = {word for comma, word in zip(texts, texts[1:]) if comma == ","}
    return "const" in head and not {"*", "("} & (set(head) | others)


def state_faults(code: str, own: set[str]) -> Found:
    """All state is the console's, or a loaded one would not bring it back."""
    words = words_of(code)
    for start, texts, is_body in declarations_of(words):
        bare = _bare(texts)
        head = bare[: bare.index("=")] if "=" in bare else bare
        shown = " ".join(head)[:80]
        if "typedef" in bare or not is_body and _is_only_a_type(bare):
            continue
        if "(" in head:
            name = head[head.index("(") - 1] if head.index("(") else "("
            if name not in own:
                yield start, "m68k-call", f"{name} is declared, but not in this file"
            if "," in head or "=" in bare or not is_body and texts[-1] != ")":
                yield start, "m68k-state", f"more than one thing is declared: {shown}"
            elif not is_body and texts[-2] == "(":
                yield start, "m68k-call", f"{name} is declared without its parameters: write (void)"
        elif not _is_constant(bare):
            yield start, "m68k-state", f"a variable outside of functions: {shown}"
        elif "static" not in head:
            yield start, "m68k-state", f"a table that other files can see, so make it static: {shown}"
    yield from _kept_in_functions(words)


def _is_only_a_type(bare: list[str]) -> bool:
    """`enum { ... }`, `struct Name { ... }` or `struct Name`, and no variable behind it."""
    if not bare or bare[0] not in _TAGS:
        return False
    rest = bare[2:] if len(bare) > 1 and _NAME.fullmatch(bare[1]) else bare[1:]
    return rest in ([], ["{"])


def _kept_in_functions(words: list[Word]) -> Found:
    depth = 0
    for at, word in enumerate(words):
        depth += (word.text == "{") - (word.text == "}")
        if word.text != "static" or not depth:
            continue
        first = at
        while first and words[first - 1].text not in (";", "{", "}", ":", "(", ")"):
            first -= 1
        if not _is_constant(_bare([one.text for one in words[first : end_of_declaration(words, at)]])):
            yield word.start, "m68k-state", "a variable that outlives its function"
