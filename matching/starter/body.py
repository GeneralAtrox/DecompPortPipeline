"""The body of a draft under the prototype that the function really has.

The decompiler wrote the body for its own parameters, mostly `uint32_t`. Each gets the declared name,
and where the type is another one too, its uses are cast back to what the draft took it for: otherwise
`town + 0x754` would step over that many towns. Comments and literals are no code, and stay as they are.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import replace

from core.headers.members import KEYWORDS
from matching.code_aside import _NOTES, masked, restored
from matching.starter.declarator import Parameter, parameter_list
from matching.starter.places import NOTHING, RESULT, THIS, Draft, places, plain
from matching.starter.signature import Prototype

WRITTEN = (  # a name whose address is taken, or that gets another value
    r"(?<![\w)\]])\s*&\s*{name}\b(?!\s*(?:\[|->))|(?:\+\+|--)\s*{name}\b|\b{name}\s*(?:\+\+|--)"
    r"|(?<![*\w])\s*\b{name}\s*(?:[-+*/|&^%]|<<|>>)?=(?!=)"
)
_COMMENTS = re.compile(rf"(?:\s*{_NOTES.pattern})*\s*")
_USE = r"(?<![\w.])(?<!->)(?:{names})\b"
_WORDS = re.compile(r"(?<![\w.])(?<!->)[A-Za-z_]\w*")
_RETURN = re.compile(r"\breturn\b\s*([^;]+);")
_EFFECT = re.compile(r"(?!sizeof\b)\b[A-Za-z_~]\w*\s*\(|(?<![=!<>])=(?!=)|\+\+|--")
OBJECT = "result"  # the local variable for an object that is given back
_LOW_BYTE = re.compile(r"\((?:[^()]|\([^()]*\))* & 0xffffff00\) \| (?=\S)")  # all of it that a `bool` has
_FLOATS = frozenset({"float", "double", "long double"})
_UNNAMED = re.compile(r"param_\d+")
_UNNAMED_USE = re.compile(r"\bparam_\d+\b")


def split_head(code: str) -> tuple[str, str, str]:
    """The comments ahead of a function, its head and its body from the brace on, all of them `masked`."""
    start = _COMMENTS.match(code).end()
    head, brace, body = code[start:].partition("{")
    return code[:start], head, brace + body


def draft_parameters(head: str) -> tuple[str, list[Parameter]]:
    """What is ahead of a draft's parameters, and these. An `operator()` has parentheses in its name."""
    end, depth = head.rfind(")"), 0
    for at in range(end, -1, -1):
        depth += (head[at] == ")") - (head[at] == "(")
        if not depth:
            listed = parameter_list(head[at + 1 : end])
            return head[:at], [_with_this(one) for one in listed]
    return head, []


def _with_this(one: Parameter) -> Parameter:
    """`this` is a keyword, and no name of a parameter anywhere but in a draft."""
    found = re.fullmatch(r"(.*[\s*&])this", one.before)
    return replace(one, before=found[1].rstrip(), name="this") if found else one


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
    if "*" in one.before or one.after.startswith(("[", "(")):
        return f"({kind})@"
    held = plain(one.kind)
    is_float = held in _FLOATS or re.sub(r"\bconst\b\s*", "", one.before).strip() in _FLOATS
    if is_float and kind not in _FLOATS or isinstance(held, tuple):
        return f"*({kind}*)&@"  # the draft has its bits; so with a class or an enumeration
    return f"({kind})@" if is_address else "@"


def _returns(body: str, prototype: Prototype, place: str) -> str:
    """What the draft gives back, in the type that the function has. `place` is the local variable that
    stands for the object, if there is one."""
    result, given_type = prototype.result, prototype.given
    is_nothing = not result or result.split()[0] == "void" and "*" not in result

    def given(match: re.Match) -> str:
        value = match[1].strip()
        if not _NOTES.sub("", value).strip():
            return match[0]
        if is_nothing:
            notes = "".join(_NOTES.findall(value))
            return f"{{ {value}; return; }}" if _EFFECT.search(value) else f"{notes}return;"
        if result == "bool" and (above := _LOW_BYTE.match(value)) and not _EFFECT.search(above[0]):
            return f"return {value[above.end() :]};"
        if place and _EFFECT.search(value):
            return f"{{ {value}; return {place}; }}"
        if prototype.gives_object:
            return f"return {place};" if place else f"return *({result}*)({value});"
        if value.startswith(f"({given_type})"):
            return match[0]
        if result.endswith("&"):
            return f"return *({result[:-1].rstrip()}*{prototype.after})({value});"
        is_cast = "*" in result or prototype.gives_enum
        return f"return ({given_type})({value});" if is_cast else match[0]

    return _RETURN.sub(given, body)


def with_prototype(
    code: str, prototype: Prototype, local_names: Mapping[str, str], kinds: tuple[str, ...],
    name_for: Callable[[str], str], arch: str = "x86_32",
) -> str:  # fmt: skip
    """The draft with this head. `kinds` are the types that a reference symbol gives the parameters,
    which name those that the headers do not. A value that only the draft takes for a parameter, such as
    a register in which nothing is given, becomes a local variable without a value."""
    code, aside = masked(code)
    comments, head, body = split_head(code)
    ahead, listed = draft_parameters(head)
    draft = Draft(ahead, listed)
    known, body_words = set(draft.names), set(_WORDS.findall(body))
    more = [name for name in dict.fromkeys(_UNNAMED_USE.findall(body)) if name not in known]
    typed = [(one.name, f"{one.before}{'*' * bool(one.after)}") for one in listed] + [(name, "int") for name in more]
    drafts = [(name, kind, *place) for (name, kind), place in zip(typed, places(draft, prototype, more, arch))]
    if not prototype.is_member and "this" in body_words - known:
        drafts.append(("this", "void*", NOTHING, 0))
    drafts = [(local_names.get(name, name), *rest) for name, *rest in drafts if (name, rest[1]) != ("this", THIS)]
    for old, new in local_names.items():
        body = re.sub(rf"\b{re.escape(old)}\b", new, body)
    names = {name for name, *_ in drafts if name}
    taken = set(_WORDS.findall(body)) - names | KEYWORDS

    def fresh(stem: str) -> str:
        name, number = stem, 2
        while name in taken:
            name, number = f"{stem}{number}", number + 1
        taken.add(name)
        return name

    place = fresh(OBJECT) if prototype.gives_object else ""
    parameters = []
    for at, one in enumerate(prototype.parameters):
        if one.before == "...":
            parameters.append(one)
            continue
        own_name = "" if _UNNAMED.fullmatch(one.name) else one.name  # headers have such names too
        kind = kinds[at] if at < len(kinds) else one.before + one.after
        parameters.append(Parameter(one.before, fresh(own_name or name_for(kind)), one.after, one.kind))
    uses, locals_, is_placed, own = {}, [], False, re.sub(r"(->|\.)\s*\w+", r"\1_", body)
    for name, kind, at, word in drafts:
        if not name or not re.search(_USE.format(names=name), body):
            continue
        if at is NOTHING:
            uses[name] = fresh(name_for(kind))
            locals_.append(f"{kind} {uses[name]};")
            continue
        if at == THIS:
            is_same, seen = False, f"({kind})this"
        elif at == RESULT:
            is_same, seen, is_placed = False, f"({kind})&{place}", True
            locals_.append(f"{re.sub(r'^const ', '', prototype.result)} {place};")
        else:
            seen = _seen_as(kind, parameters[at], word).replace("@", parameters[at].name)
            is_same = seen == parameters[at].name
        uses[name] = seen
        if not is_same and re.search(WRITTEN.format(name=name), own):
            uses[name] = fresh("cursor" if at == THIS else name_for(kind))
            locals_.append(f"{kind} {uses[name]} = {seen};")

    def used(match: re.Match) -> str:
        seen, behind = uses[match[0]], match.string[match.end() :].lstrip()
        is_plain = seen.isidentifier() or not behind.startswith(("[", "->", ".", "("))
        return seen if is_plain else f"({seen})"

    if uses:
        body = re.sub(_USE.format(names="|".join(map(re.escape, uses))), used, body)
    if locals_:
        body = body.replace("{", "{" + "".join(f"\n  {line}" for line in locals_), 1)
    shown = replace(prototype, parameters=tuple(parameters)).head
    gap = head[len(head.rstrip()) :] or " "
    return restored(f"{comments}{shown}{gap}{_returns(body, prototype, place if is_placed else '')}", aside)
