"""The body of a draft under the prototype that the function really has.

The decompiler wrote the body for its own parameters, mostly `uint32_t`. Each gets the declared name,
and where the type is another one too, its uses are cast back to what the draft took it for: otherwise
`town + 0x754` would step over that many towns.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping

from core.header_members import KEYWORDS
from core.symbol_types import Type
from matching.starter_signature import Parameter, Prototype, parameter_list

WRITTEN = (  # a name whose address is taken, or that gets another value
    r"(?<![\w)\]])\s*&\s*{name}\b(?!\s*(?:\[|->))|(?:\+\+|--)\s*{name}\b|\b{name}\s*(?:\+\+|--)"
    r"|(?<![*\w])\s*\b{name}\s*(?:[-+*/|&^%]|<<|>>)?=(?!=)"
)
_COMMENTS = re.compile(r"(?:\s*(?://[^\n]*(?:\n|$)|/\*.*?\*/))*\s*", re.DOTALL)
_USE = r"(?<![\w.])(?<!->)(?:{names})\b"
_WORDS = re.compile(r"(?<![\w.])(?<!->)[A-Za-z_]\w*")
_RETURN = re.compile(r"\breturn\b\s*([^;]+);")
_EFFECT = re.compile(r"(?!sizeof\b)\b[A-Za-z_~]\w*\s*\(|(?<![=!<>])=(?!=)|\+\+|--")
OBJECT = "result"  # the local variable for an object that is given back
_SLOT = re.compile(r"\bstack_[0-9a-f]+\b")
_LOW_BYTE = re.compile(r"\((?:[^()]|\([^()]*\))* & 0xffffff00\) \| (?=\S)")  # all of it that a `bool` has
_FLOATS = frozenset({"float", "double", "long double"})
_TWO_WORDS = frozenset({"double", "long double", "long long", "unsigned long long"})
_UNNAMED = re.compile(r"param_(\d+)")


def split_head(code: str) -> tuple[str, str, str]:
    """The comments ahead of a function, its head and its body from the brace on. A comment may have
    braces of its own."""
    start = _COMMENTS.match(code).end()
    head, brace, body = code[start:].partition("{")
    return code[:start], head, brace + body


def _plain(kind: Type) -> Type:
    return kind[2] if isinstance(kind, tuple) and kind[0] == "Q" else kind


def _places(prototype: Prototype, count: int, has_words: bool) -> list[tuple[int, int]]:
    """For each of the draft's `count` parameters, which one of the prototype it is, and which word of
    it. -1 is the address of an object that is given back. With `has_words` each is a word on the stack,
    of which a `double` has two, and an object by value has as many as are left over."""
    kinds = [_plain(one.kind) for one in prototype.parameters]
    sizes = [2 if has_words and kind in _TWO_WORDS else 1 for kind in kinds]
    over = count - sum(sizes)
    found = [(-1, 0)] if prototype.gives_object and over > 0 else []
    over -= len(found)
    objects = [at for at, kind in enumerate(kinds) if isinstance(kind, tuple) and kind[0] == "C"]
    if over > 0 and objects:
        share, rest = divmod(over, len(objects))
        if rest or len({repr(kinds[at]) for at in objects}) > 1:  # which has how many is not known
            sizes = sizes[: objects[0] + 1]
        else:
            sizes = [size + share * (at in objects) for at, size in enumerate(sizes)]
    return found + [(at, word) for at, size in enumerate(sizes) for word in range(size)]


def _seen_as(kind: str, one: Parameter, word: int = 0) -> str:
    """How the draft's value of the type `kind` is had from the parameter, `@` being its name. Only `@`
    where the two are the same, or are numbers that turn into each other."""
    if word:
        return f"*(({kind}*)&@ + {word})"
    declared, is_address = re.sub(r"\s+", "", one.before + one.after), "*" in kind
    if not kind or declared == re.sub(r"\s+", "", kind):
        return "@"
    if one.before.rstrip().endswith("&"):
        return f"({kind})&@"
    if "*" in one.before or one.after.startswith("["):
        return f"({kind})@"
    held = _plain(one.kind)
    is_float = held in _FLOATS or re.sub(r"\bconst\b\s*", "", one.before).strip() in _FLOATS
    if is_float and kind not in _FLOATS or isinstance(held, tuple):
        return f"*({kind}*)&@"  # the draft has its bits; so with a class or an enumeration
    return f"({kind})@" if is_address else "@"


def _returns(body: str, prototype: Prototype) -> str:
    """What the draft gives back, in the type that the function has."""
    result = prototype.result
    is_nothing = not result or result.split()[0] == "void" and "*" not in result

    def given(match: re.Match) -> str:
        value = match[1].strip()
        if is_nothing:
            return f"{{ {value}; return; }}" if _EFFECT.search(value) else "return;"
        if result == "bool" and (above := _LOW_BYTE.match(value)) and not _EFFECT.search(above[0]):
            return f"return {value[above.end() :]};"
        if prototype.gives_object:
            return f"return {OBJECT};" if OBJECT in body else f"return *({result}*)({value});"
        if value.startswith(f"({result})"):
            return match[0]
        if result.endswith("&"):
            return f"return *({result[:-1].rstrip()}*)({value});"
        is_cast = result.endswith("*") or prototype.gives_enum
        return f"return ({result})({value});" if is_cast else match[0]

    return _RETURN.sub(given, body)


def with_prototype(
    code: str, prototype: Prototype, local_names: Mapping[str, str], kinds: tuple[str, ...],
    name_for: Callable[[str], str],
) -> str:  # fmt: skip
    """The draft with this head. `kinds` are the types that a reference symbol gives the parameters,
    which name those that the headers do not. A value that only the draft takes for a parameter, such as
    the second word of a class that is one, becomes a local variable without a value."""
    comments, head, body = split_head(code)
    for old, new in local_names.items():
        head, body = (re.sub(rf"\b{re.escape(old)}\b", new, text) for text in (head, body))
    draft = [one for one in parameter_list(head.partition("(")[2].rpartition(")")[0]) if not one.text.endswith("this")]
    has_this = prototype.is_member and not re.search(r"\bthis\b", head)
    places = _places(prototype, len(draft), bool(_SLOT.search(head)))
    places += [(len(prototype.parameters), 0)] * (len(draft) - len(places))  # those that are none
    drafts = [(one.name, f"{one.before}{'*' * bool(one.after)}", *at) for at, one in zip(places, draft)]
    known = {name for name, *_ in drafts}
    for number in dict.fromkeys(_UNNAMED.findall(body)):  # used, but not in the head
        if f"param_{number}" not in known:
            drafts.append((f"param_{number}", "int", max(int(number) - 1 - has_this, 0), 0))
    names = {name for name, *_ in drafts if name}
    taken = set(_WORDS.findall(body)) - names | KEYWORDS | {OBJECT}

    def fresh(stem: str) -> str:
        name, number = stem, 2
        while name in taken:
            name, number = f"{stem}{number}", number + 1
        taken.add(name)
        return name

    parameters = []
    for at, one in enumerate(prototype.parameters):
        if one.before == "...":
            parameters.append(one)
            continue
        own_name = "" if _UNNAMED.fullmatch(one.name) else one.name  # headers have such names too
        kind = kinds[at] if at < len(kinds) else one.before + one.after
        parameters.append(Parameter(one.before, fresh(own_name or name_for(kind)), one.after, one.kind))
    uses, locals_, own = {}, [], re.sub(r"(->|\.)\s*\w+", r"\1_", body)
    for name, kind, at, word in drafts:
        if not name or not re.search(_USE.format(names=name), body):
            continue
        if at < 0:
            uses[name] = f"({kind})&{OBJECT}"
            locals_.append(f"{re.sub(r'^const ', '', prototype.result)} {OBJECT};")
            continue
        if at >= len(parameters) or parameters[at].before == "...":
            uses[name] = fresh(name_for(kind))
            locals_.append(f"{kind} {uses[name]};")
            continue
        uses[name] = seen = _seen_as(kind, parameters[at], word).replace("@", parameters[at].name)
        if seen != parameters[at].name and re.search(WRITTEN.format(name=name), own):
            uses[name] = fresh(name_for(kind))
            locals_.append(f"{kind} {uses[name]} = {seen};")

    def used(match: re.Match) -> str:
        seen, behind = uses[match[0]], match.string[match.end() :].lstrip()
        is_plain = seen.isidentifier() or not behind.startswith(("[", "->", ".", "("))
        return seen if is_plain else f"({seen})"

    if uses:
        body = re.sub(_USE.format(names="|".join(map(re.escape, uses))), used, body)
    if locals_:
        body = body.replace("{", "{" + "".join(f"\n  {line}" for line in locals_), 1)
    shown = Prototype(prototype.result, prototype.name, tuple(parameters), prototype.behind).head
    gap = head[len(head.rstrip()) :] or " "
    return f"{comments}{shown}{gap}{_returns(body, prototype)}"
